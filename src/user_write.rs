//! The `entra user` commands that change a person: `disable`, `enable`,
//! `revoke-sessions`, `reset-password`, `set-manager`, `remove-manager`,
//! `update`, `add-licence`, `remove-licence`, `create`, `delete`, `restore`
//! and `invite`; and two lists that go with them, `deleted` and `guests`.
//!
//! Each change reads the person, refuses what it must not change, shows
//! what it is about to do, asks for confirmation, and then sends one request
//! through `GraphClient`, which never repeats it. `--no-write` refuses every
//! change before any account lookup, prompt or network call, and none of
//! them moves to another account when the first is refused.

use std::io::Write;

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::change::{confirm, sent, unknown, ChangeReport, Confirm, Gate, Needs, Sent, WriteFlags};
use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, GraphClient, WriteOutcome};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

const REMEDY: &str = "Have an administrator grant it, then run 'entra auth refresh --users-write' (or sign in again with 'entra auth login --directory --users-write'). The signed-in account must also hold a role that manages users, such as User Administrator; changing an administrator's account needs Privileged Authentication Administrator or Global Administrator";

const USER_KEY_HELP: &str = "The person's sign-in name, email address or object id; never a name";

/// Where an invited guest lands after accepting, unless `--redirect-url`
/// says otherwise.
const DEFAULT_REDIRECT: &str = "https://myapplications.microsoft.com";

#[derive(Debug, Clone, Default, Args)]
pub struct Properties {
    #[arg(long, value_name = "TEXT", help = "Display name")]
    pub display_name: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Given name")]
    pub given_name: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Surname")]
    pub surname: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Job title")]
    pub job_title: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Department")]
    pub department: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Company name")]
    pub company: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Office location")]
    pub office: Option<String>,
    #[arg(long, value_name = "TEXT", help = "Employee id")]
    pub employee_id: Option<String>,
    #[arg(
        long,
        value_name = "CC",
        help = "Usage location as a two-letter country code, such as GB; a licence needs one"
    )]
    pub usage_location: Option<String>,
}

impl Properties {
    /// The Graph properties to send, in a fixed order. An empty value
    /// clears the property.
    fn graph(&self) -> Result<Map<String, Value>> {
        let given = [
            ("displayName", &self.display_name),
            ("givenName", &self.given_name),
            ("surname", &self.surname),
            ("jobTitle", &self.job_title),
            ("department", &self.department),
            ("companyName", &self.company),
            ("officeLocation", &self.office),
            ("employeeId", &self.employee_id),
            ("usageLocation", &self.usage_location),
        ];
        let mut map = Map::new();
        for (name, value) in given {
            let Some(value) = value else { continue };
            let value = value.trim();
            if value.chars().any(char::is_control) || value.len() > 256 {
                return Err(EntraError::message(format!(
                    "the value for {name} holds a control character or is longer than 256 bytes"
                )));
            }
            if name == "displayName" && value.is_empty() {
                return Err(EntraError::message("a display name cannot be empty"));
            }
            if name == "usageLocation"
                && !(value.is_empty()
                    || value.len() == 2 && value.chars().all(|c| c.is_ascii_alphabetic()))
            {
                return Err(EntraError::message(
                    "--usage-location takes a two-letter country code, such as GB",
                ));
            }
            let value = if name == "usageLocation" {
                value.to_ascii_uppercase()
            } else {
                value.to_owned()
            };
            map.insert(
                name.to_owned(),
                if value.is_empty() {
                    Value::Null
                } else {
                    Value::from(value)
                },
            );
        }
        Ok(map)
    }
}

#[derive(Debug, Clone, Args)]
pub struct CreateUser {
    #[arg(
        long,
        value_name = "SIGN-IN-NAME",
        help = "The new person's sign-in name, such as alex@example.com, on a domain of the tenant"
    )]
    pub upn: String,
    #[command(flatten)]
    pub properties: Properties,
    #[arg(
        long,
        value_name = "ALIAS",
        help = "Mail alias; the part of the sign-in name before @ unless given"
    )]
    pub mail_nickname: Option<String>,
    #[arg(long, help = "Create the account disabled")]
    pub disabled: bool,
    #[command(flatten)]
    pub flags: WriteFlags,
}

impl CreateUser {
    /// The mail alias the request carries: the one given, else the part
    /// of the sign-in name before `@` without what an alias cannot hold.
    fn alias(&self) -> String {
        match &self.mail_nickname {
            Some(alias) => alias.clone(),
            None => self
                .upn
                .trim()
                .split('@')
                .next()
                .unwrap_or_default()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Subcommand)]
pub enum UserChange {
    #[command(
        about = "Stop a person signing in (changes the directory)",
        long_about = "\
Disable a person's account, so they can no longer sign in. Sessions they \
already have last until their tokens expire; end those with 'entra user \
revoke-sessions'. Nothing else about the person changes, and 'entra user \
enable' undoes it.

This changes the directory. The command reads the person, shows what it is \
about to do and asks you to type yes; --yes skips the question and --dry-run \
sends nothing. The request is sent once and never repeated. --no-write \
refuses the command.

It refuses a person synchronised from on-premises Active Directory, whose \
account is disabled there, and it refuses your own account.

Needs the --users-write sign-in and a role such as User Administrator.",
        after_help = "\
Examples:
  entra user disable alex@example.com --dry-run
  entra user disable alex@example.com && entra user revoke-sessions alex@example.com"
    )]
    Disable {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Let a disabled person sign in again (changes the directory)",
        long_about = "\
Enable a person's account. The same confirmation, --yes, --dry-run and \
--no-write as 'entra user disable'. It refuses a person synchronised from \
on-premises Active Directory; unlike 'disable' it does not refuse your own \
account, which enabling cannot lock out."
    )]
    Enable {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "End a person's sessions everywhere (changes the directory)",
        long_about = "\
Make every refresh token and session cookie of a person invalid, so each \
application asks them to sign in again. Access tokens already issued last \
until they expire, usually within an hour. It does not stop the person \
signing in again; 'entra user disable' does that.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes. It works for a person synchronised \
from on-premises too.",
        after_help = "\
Examples:
  entra user revoke-sessions alex@example.com"
    )]
    RevokeSessions {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Give a person a temporary password (changes the directory)",
        long_about = "\
Set a new, random password that the person must change when they next sign \
in, and print it once. The password is not stored or logged anywhere by \
this tool; pass it to the person over a channel you trust.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes. It refuses a person synchronised from \
on-premises Active Directory, and your own account.

In JSON and --plain the password is the field temporaryPassword."
    )]
    ResetPassword {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Set a person's manager (changes the directory)",
        long_about = "\
Set who a person reports to, replacing any manager they have. Where a \
human-resources system feeds the directory, change the manager there \
instead, or the next synchronisation puts the old one back.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes. It refuses a person synchronised from \
on-premises Active Directory."
    )]
    SetManager {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[arg(
            value_name = "MANAGER",
            help = "The manager's sign-in name, email address or object id"
        )]
        manager: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Remove a person's manager (changes the directory)",
        long_about = "\
Remove the record of who a person reports to. The same confirmation, --yes, \
--dry-run, --no-write and refusals as 'entra user set-manager'."
    )]
    RemoveManager {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Change a person's directory properties (changes the directory)",
        long_about = "\
Change the properties named by the options and leave every other property \
alone. An empty value, such as --job-title \"\", clears the property.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes. It refuses a person synchronised from \
on-premises Active Directory, whose properties are changed there, except to \
set --usage-location on its own.",
        after_help = "\
Examples:
  entra user update alex@example.com --job-title \"Analyst\" --department Finance
  entra user update alex@example.com --usage-location GB"
    )]
    Update {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        properties: Properties,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Assign a licence to a person (changes the directory)",
        long_about = "\
Assign one of the tenant's licences to a person, with every service plan \
on. Name the licence as 'entra licences list' shows it, or by SKU id. The \
person needs a usage location; set one with 'entra user update'. Nothing is sent when the person \
already has the licence directly with every plan on.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes. A licence costs money.",
        after_help = "\
Examples:
  entra licences list
  entra user add-licence alex@example.com O365_BUSINESS_ESSENTIALS"
    )]
    AddLicence {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[arg(value_name = "LICENCE", help = "The licence name or SKU id")]
        sku: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Take a licence away from a person (changes the directory)",
        long_about = "\
Remove one directly assigned licence from a person. Data in the services of \
that licence, such as a mailbox, is kept for a time and then deleted. A \
licence the person has only through a group is refused: change the group \
instead. Nothing is sent when the person does not have the licence.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes."
    )]
    RemoveLicence {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[arg(value_name = "LICENCE", help = "The licence name or SKU id")]
        sku: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Create a person in the cloud directory (changes the directory)",
        long_about = "\
Create a member account with a random temporary password, which the person \
must change when they first sign in, and print that password once. The \
password is not stored or logged anywhere by this tool.

This changes the directory. The command checks that the sign-in name is \
free, shows what it is about to do and asks you to type yes; --yes skips the \
question and --dry-run sends nothing. The request is sent once and never \
repeated. --no-write refuses the command.

Where a human-resources system or on-premises Active Directory feeds the \
directory, create the person there instead.",
        after_help = "\
Examples:
  entra user create --upn alex@example.com --display-name \"Alex Example\" --usage-location GB"
    )]
    Create(CreateUser),
    #[command(
        about = "Delete a person (changes the directory)",
        long_about = "\
Delete a person's account. Microsoft Entra keeps it for 30 days, during \
which 'entra user restore' brings it back with its group memberships and \
licences; after that it is gone, with the person's mailbox and files.

This changes the directory. The command reads the person, shows what it is \
about to do and asks you to type the person's sign-in name; --yes skips the \
question and --dry-run sends nothing. The request is sent once and never \
repeated. --no-write refuses the command.

It refuses a person synchronised from on-premises Active Directory, and \
your own account."
    )]
    Delete {
        #[arg(value_name = "USER", help = USER_KEY_HELP)]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Restore a deleted person (changes the directory)",
        long_about = "\
Restore a person deleted in the last 30 days. Find the object id with \
'entra user deleted'.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes."
    )]
    Restore {
        #[arg(value_name = "ID", help = "The deleted person's object id")]
        key: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Invite a guest from another organisation (changes the directory)",
        long_about = "\
Invite someone outside the organisation as a guest. Microsoft Entra creates \
a guest account and, unless --no-email is given, sends the invitation. The \
link that redeems the invitation is printed, so you can send it yourself.

This changes the directory, with the same confirmation, --yes, --dry-run and \
--no-write as the other user changes.",
        after_help = "\
Examples:
  entra user invite alex@partner.example --display-name \"Alex Partner\""
    )]
    Invite {
        #[arg(value_name = "EMAIL", help = "The guest's email address")]
        email: String,
        #[arg(long, value_name = "TEXT", help = "The guest's display name")]
        display_name: Option<String>,
        #[arg(
            long,
            value_name = "URL",
            help = "Where the guest lands after accepting; their application list unless given"
        )]
        redirect_url: Option<String>,
        #[arg(long, help = "Do not have Microsoft Entra send the invitation email")]
        no_email: bool,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "List the deleted people who can still be restored",
        long_about = "\
List the people deleted in the last 30 days, which Microsoft Entra still \
keeps and 'entra user restore' can bring back. This only reads."
    )]
    Deleted,
    #[command(
        about = "List guests, with whether each has accepted the invitation",
        long_about = "\
List every guest account with its invitation state: PendingAcceptance until \
the guest redeems the invitation, then Accepted. --pending keeps the guests \
who have not accepted, oldest invitation first. This only reads.",
        after_help = "\
Examples:
  entra user guests --pending"
    )]
    Guests {
        #[arg(long, help = "Only guests who have not accepted the invitation")]
        pending: bool,
    },
}

/// Refuses a key that is empty or a name, before sign-in.
fn check_key(key: &str, who: &str) -> Result<()> {
    if key.trim().is_empty() {
        return Err(EntraError::message(format!(
            "{who} is empty; pass a sign-in name, email address or object id"
        )));
    }
    if is_name_key(key) {
        return Err(EntraError::message(format!(
            "{:?} is neither an address nor an object id. A command that changes a person takes a sign-in name, email address or object id, never a name",
            sanitize(key)
        )));
    }
    odata_literal(key)?;
    Ok(())
}

impl UserChange {
    /// Checks the arguments before sign-in.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Disable { key, .. }
            | Self::Enable { key, .. }
            | Self::RevokeSessions { key, .. }
            | Self::ResetPassword { key, .. }
            | Self::RemoveManager { key, .. }
            | Self::Delete { key, .. } => check_key(key, "the person"),
            Self::SetManager { key, manager, .. } => {
                check_key(key, "the person")?;
                check_key(manager, "the manager")
            }
            Self::Update {
                key, properties, ..
            } => {
                check_key(key, "the person")?;
                if properties.graph()?.is_empty() {
                    return Err(EntraError::message(
                        "nothing to change; name at least one property, such as --job-title",
                    ));
                }
                Ok(())
            }
            Self::AddLicence { key, sku, .. } | Self::RemoveLicence { key, sku, .. } => {
                check_key(key, "the person")?;
                if !sku.chars().any(|c| c.is_ascii_graphic()) {
                    return Err(EntraError::message(
                        "the licence is empty; pass a name from 'entra licences list' or a SKU id",
                    ));
                }
                odata_literal(sku)?;
                Ok(())
            }
            Self::Create(create) => {
                check_address(&create.upn, "--upn")?;
                let properties = create.properties.graph()?;
                if !properties.contains_key("displayName") {
                    return Err(EntraError::message("a new person needs --display-name"));
                }
                check_alias(&create.alias())
            }
            Self::Restore { key, .. } => {
                if Uuid::parse_str(key.trim()).is_err() {
                    return Err(EntraError::message(
                        "a deleted person is restored by object id; list deleted people with 'entra user deleted'",
                    ));
                }
                Ok(())
            }
            Self::Invite {
                email,
                display_name,
                redirect_url,
                ..
            } => {
                check_address(email, "the guest's email address")?;
                if let Some(name) = display_name {
                    if name.trim().is_empty() || name.chars().any(char::is_control) {
                        return Err(EntraError::message(
                            "--display-name is empty or holds a control character",
                        ));
                    }
                }
                if let Some(url) = redirect_url {
                    let parsed = url::Url::parse(url)
                        .map_err(|_| EntraError::message("--redirect-url is not a URL"))?;
                    if parsed.scheme() != "https" {
                        return Err(EntraError::message(
                            "--redirect-url must start with https://",
                        ));
                    }
                }
                Ok(())
            }
            Self::Deleted | Self::Guests { .. } => Ok(()),
        }
    }

    /// What `--no-write` and `--no-input` need to know; `None` for the two
    /// lists, which only read.
    pub fn gate(&self) -> Option<Gate> {
        let (command, effect, flags) = match self {
            Self::Disable { flags, .. } => ("user disable", "disables an account", flags),
            Self::Enable { flags, .. } => ("user enable", "enables an account", flags),
            Self::RevokeSessions { flags, .. } => {
                ("user revoke-sessions", "ends a person's sessions", flags)
            }
            Self::ResetPassword { flags, .. } => {
                ("user reset-password", "sets a person's password", flags)
            }
            Self::SetManager { flags, .. } => {
                ("user set-manager", "sets a person's manager", flags)
            }
            Self::RemoveManager { flags, .. } => {
                ("user remove-manager", "removes a person's manager", flags)
            }
            Self::Update { flags, .. } => ("user update", "changes a person's properties", flags),
            Self::AddLicence { flags, .. } => ("user add-licence", "assigns a licence", flags),
            Self::RemoveLicence { flags, .. } => {
                ("user remove-licence", "removes a licence", flags)
            }
            Self::Create(create) => ("user create", "creates a person", &create.flags),
            Self::Delete { flags, .. } => ("user delete", "deletes a person", flags),
            Self::Restore { flags, .. } => ("user restore", "restores a deleted person", flags),
            Self::Invite { flags, .. } => ("user invite", "invites a guest", flags),
            Self::Deleted | Self::Guests { .. } => return None,
        };
        Some(Gate {
            command,
            effect,
            flags: *flags,
        })
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::Deleted => Some(columns::USERS_DELETED),
            Self::Guests { .. } => Some(columns::GUESTS),
            _ => None,
        }
    }
}

/// A sign-in name or email address: one `@` with text on both sides, and
/// nothing a directory would refuse outright.
fn check_address(address: &str, what: &str) -> Result<()> {
    let address = address.trim();
    let well_formed = address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.contains('.') && !domain.contains('@')
    });
    if !well_formed
        || address.len() > 113
        || address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "\"<>\\,;:()[]".contains(c))
    {
        return Err(EntraError::message(format!(
            "{what} must be an address such as alex@example.com"
        )));
    }
    Ok(())
}

fn check_alias(alias: &str) -> Result<()> {
    let fits = !alias.is_empty()
        && alias.len() <= 64
        && alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if fits {
        Ok(())
    } else {
        Err(EntraError::message(
            "the mail alias takes up to 64 letters, digits, dots, hyphens and underscores; when the part of --upn before @ does not fit, pass --mail-nickname",
        ))
    }
}

const LOCATION_CAN_BE_SYNCHRONISED: &str = "The account is synchronised from on-premises Active Directory. If your organisation synchronises the usage location too, the next synchronisation can replace this value.";

/// What is read of a person before a change is sent.
const PERSON_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "userPrincipalName",
    "accountEnabled",
    "onPremisesSyncEnabled",
    "userType",
    "usageLocation",
];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Person {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    user_principal_name: Option<String>,
    #[serde(default)]
    account_enabled: Option<bool>,
    /// `None` when the answer left the property out; Graph returns null
    /// for a cloud account, so an absent one says nothing.
    #[serde(default, deserialize_with = "crate::model::present")]
    on_premises_sync_enabled: Option<Option<bool>>,
    #[serde(default)]
    usage_location: Option<String>,
}

impl Person {
    pub(crate) fn uuid(&self) -> Result<Uuid> {
        Uuid::parse_str(&self.id).map_err(|_| {
            EntraError::message("Graph returned the person without a usable object id")
        })
    }

    pub(crate) fn name(&self) -> &str {
        self.display_name.as_deref().unwrap_or_default()
    }

    pub(crate) fn sign_in(&self) -> &str {
        self.user_principal_name.as_deref().unwrap_or_default()
    }

    /// The person as a human reads them, sanitised.
    pub(crate) fn label(&self) -> String {
        let (name, sign_in) = (sanitize(self.name()), sanitize(self.sign_in()));
        match (name.is_empty(), sign_in.is_empty()) {
            (false, false) => format!("{name} <{sign_in}> (user {})", self.id),
            (false, true) => format!("{name} (user {})", self.id),
            (true, false) => format!("<{sign_in}> (user {})", self.id),
            (true, true) => format!("user {}", self.id),
        }
    }

    pub(crate) fn report(&self, action: &'static str) -> ChangeReport {
        ChangeReport::new(action)
            .field("userId", self.id.clone())
            .text("displayName", self.name())
            .field("userPrincipalName", self.sign_in())
    }

    pub(crate) fn refuse(&self, reason: &'static str) -> EntraError {
        EntraError::NotWritable {
            name: self.name().to_owned(),
            id: self.id.clone(),
            reason,
        }
    }

    fn is_synchronised(&self) -> bool {
        self.on_premises_sync_enabled == Some(Some(true))
    }

    /// Refuses a person whose account is mastered on-premises.
    pub(crate) fn cloud_only(&self) -> Result<()> {
        match self.on_premises_sync_enabled {
            Some(Some(true)) => Err(self.refuse(
                "the account is synchronised from on-premises Active Directory and is changed there",
            )),
            Some(_) => Ok(()),
            None => Err(self.refuse(
                "Graph did not say whether the account is synchronised from on-premises Active Directory",
            )),
        }
    }
}

/// Reads the person a change names: by object id, or by sign-in name or
/// address through the same lookup the read commands use.
pub(crate) async fn person(graph: &GraphClient, key: &str) -> Result<Person> {
    let id = match Uuid::parse_str(key.trim()) {
        Ok(id) => id,
        Err(_) => {
            let found = graph.get_user(key.trim()).await?;
            Uuid::parse_str(&found.id).map_err(|_| {
                EntraError::message("Graph returned the person without a usable object id")
            })?
        }
    };
    let mut found: Person = graph.get_user_properties(id, PERSON_FIELDS).await?;
    // Every later check, the confirmation and the request rest on this id.
    if !found.id.eq_ignore_ascii_case(&id.to_string()) {
        return Err(EntraError::message(
            "Graph answered the read of this person with another object, or with one that has no object id. Nothing was sent",
        ));
    }
    found.id = id.to_string();
    Ok(found)
}

/// How well one assignment of a licence works, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Works {
    /// In error or disabled: it gives the person nothing.
    Not,
    /// With some plans off, or with an error beside what works.
    InPart,
    InFull,
}

/// How a person holds one licence. `assignedLicenses` says whether they have
/// it and `licenseAssignmentStates` how it reached them. The two can
/// disagree: a tenant showed licences held without any state row, and rows
/// in error for licences not held.
#[derive(Debug, Default)]
struct Held {
    assigned: bool,
    directly: Option<Works>,
    /// The best of the groups that give it.
    through_group: Option<Works>,
}

impl Held {
    /// The person has the licence, and no assignment that works explains it.
    fn unexplained(&self) -> bool {
        self.assigned && !self.some_works()
    }

    /// An assignment works, and yet the licence is not listed as theirs.
    fn unlisted(&self) -> bool {
        !self.assigned && self.some_works()
    }

    fn some_works(&self) -> bool {
        self.directly.max(self.through_group) > Some(Works::Not)
    }
}

/// One way a licence reached a person: `assignedByGroup` is null for a direct
/// assignment and the group's id for an inherited one.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LicenceState {
    #[serde(default)]
    sku_id: Option<String>,
    #[serde(default, deserialize_with = "crate::model::present")]
    assigned_by_group: Option<Option<String>>,
    #[serde(default)]
    disabled_plans: Option<Vec<Value>>,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignedLicence {
    #[serde(default)]
    sku_id: Option<String>,
}

/// Reads how the person holds the licence now. An answer that does not say
/// is refused, not taken for "not held".
async fn held(graph: &GraphClient, who: &Person, sku_id: Uuid) -> Result<Held> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Answer {
        #[serde(default)]
        id: String,
        #[serde(default)]
        assigned_licenses: Option<Vec<AssignedLicence>>,
        #[serde(default)]
        license_assignment_states: Option<Vec<LicenceState>>,
    }
    const NOT_SAID: &str = "Graph did not say which licences the person holds";
    let answer: Answer = graph
        .get_user_properties(
            who.uuid()?,
            &["id", "assignedLicenses", "licenseAssignmentStates"],
        )
        .await?;
    let (Some(assigned), Some(states), true) = (
        answer.assigned_licenses,
        answer.license_assignment_states,
        answer.id.eq_ignore_ascii_case(&who.id),
    ) else {
        return Err(who.refuse(NOT_SAID));
    };
    let is_id = |text: &str| Uuid::parse_str(text).ok();
    let mut held = Held::default();
    for licence in assigned {
        let Some(sku) = licence.sku_id.as_deref().and_then(is_id) else {
            return Err(who.refuse(NOT_SAID));
        };
        held.assigned |= sku == sku_id;
    }
    for row in states {
        let Some(sku) = row.sku_id.as_deref().and_then(is_id) else {
            return Err(who.refuse(NOT_SAID));
        };
        if sku != sku_id {
            continue;
        }
        let (Some(by_group), Some(plans_off), Some(state)) =
            (row.assigned_by_group, row.disabled_plans, row.state)
        else {
            return Err(who.refuse(NOT_SAID));
        };
        if by_group.as_deref().is_some_and(|id| is_id(id).is_none()) {
            return Err(who.refuse(NOT_SAID));
        }
        let works = match state.to_ascii_lowercase().as_str() {
            "active" if plans_off.is_empty() => Works::InFull,
            "active" | "activewitherror" => Works::InPart,
            "error" | "disabled" => Works::Not,
            _ => return Err(who.refuse(NOT_SAID)),
        };
        let way = if by_group.is_some() {
            &mut held.through_group
        } else {
            &mut held.directly
        };
        *way = (*way).max(Some(works));
    }
    Ok(held)
}

/// Refuses a change to the account the command itself is signed in with.
pub(crate) async fn not_self(
    graph: &GraphClient,
    person: &Person,
    reason: &'static str,
) -> Result<()> {
    if graph.signed_in_id().await? == person.uuid()? {
        return Err(person.refuse(reason));
    }
    Ok(())
}

/// A random password of 20 characters from letters, digits and four
/// symbols, with at least one of each kind. The randomness is the
/// operating system's.
fn temporary_password() -> Result<String> {
    // 64 characters, so every byte maps to one with equal chance. Letters
    // and digits that are easily confused (I, O, l, 0, 1) are left out.
    const ALPHABET: &[u8; 64] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!+=#";
    loop {
        let mut bytes = [0u8; 20];
        getrandom::fill(&mut bytes).map_err(|error| {
            EntraError::message(format!("could not draw a random password: {error}"))
        })?;
        let password: String = bytes
            .iter()
            .map(|byte| ALPHABET[usize::from(*byte) % 64] as char)
            .collect();
        let has = |test: fn(&char) -> bool| password.chars().any(|c| test(&c));
        if has(char::is_ascii_uppercase)
            && has(char::is_ascii_lowercase)
            && has(char::is_ascii_digit)
            && has(|c| !c.is_ascii_alphanumeric())
        {
            return Ok(password);
        }
    }
}

const PASSWORD_NOTE: &str =
    "The person must change it when they next sign in. It is shown this once and stored nowhere.";

/// Runs one user change, or one of the two lists, under the client's one
/// identity.
pub async fn run_user_change(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    change: &UserChange,
    asker: &mut dyn Confirm,
) -> Result<()> {
    match change {
        UserChange::Deleted => deleted(writer, output, graph).await,
        UserChange::Guests { pending } => guests(writer, output, graph, *pending).await,
        UserChange::Disable { key, flags } => {
            set_enabled(&mut writer, output, graph, key, false, *flags, asker).await
        }
        UserChange::Enable { key, flags } => {
            set_enabled(&mut writer, output, graph, key, true, *flags, asker).await
        }
        UserChange::RevokeSessions { key, flags } => {
            let who = person(graph, key).await?;
            let id = who.uuid()?;
            let mut report = who.report("revoke-sessions");
            let plan = format!("end every session of {}", who.label());
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(
                asker,
                *flags,
                &plan,
                "Each application asks them to sign in again.",
                "yes",
                "yes",
            )?;
            let needs = Needs {
                attempt: "revoke a person's sessions",
                scope: "User.RevokeSessions.All",
                remedy: REMEDY,
            };
            match sent(graph.revoke_sign_in_sessions(id).await, needs)? {
                // Graph answers `{"value": true}`. False is its own word
                // that the sessions were not ended, and anything else,
                // such as an answer cut short, does not say.
                Sent::Done(answer) => match answer.get("value").and_then(Value::as_bool) {
                    Some(true) => {}
                    Some(false) => {
                        return Err(EntraError::message(format!(
                            "Graph answered that it did not end the sessions of user {id}. Running the same command again is safe"
                        )));
                    }
                    None => {
                        return Err(unknown(
                            format!("revoke the sessions of user {id}"),
                            "Graph accepted the request and its answer did not say whether the sessions were ended".into(),
                            "Running the same command again is safe",
                        ));
                    }
                },
                Sent::Unknown(reason) => {
                    return Err(unknown(
                        format!("revoke the sessions of user {id}"),
                        reason,
                        "Running the same command again is safe",
                    ))
                }
            }
            report.set("outcome", "revoked");
            report.write(
                writer,
                output,
                &format!("Ended every session of {}. Access tokens already issued last until they expire, usually within an hour.", who.label()),
            )
        }
        UserChange::ResetPassword { key, flags } => {
            let who = person(graph, key).await?;
            let id = who.uuid()?;
            who.cloud_only()?;
            not_self(graph, &who, "it is the account this command is signed in with; change your own password when you sign in").await?;
            let mut report = who.report("reset-password");
            let plan = format!(
                "replace the password of {} with a temporary one",
                who.label()
            );
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(
                asker,
                *flags,
                &plan,
                "The password they use now stops working.",
                "yes",
                "yes",
            )?;
            let password = temporary_password()?;
            let needs = Needs {
                attempt: "reset a person's password",
                scope: "User-PasswordProfile.ReadWrite.All",
                remedy: REMEDY,
            };
            let outcome = graph.set_temporary_password(id, &password).await;
            match sent(without_password(outcome, &password), needs)? {
                Sent::Done(_) => {}
                Sent::Unknown(reason) => {
                    return Err(unknown(
                        format!("reset the password of user {id}"),
                        reason,
                        "The password may or may not have changed, and the new one is not shown. Running the same command again is safe and sets another",
                    ))
                }
            }
            report.set("outcome", "reset");
            report.set("temporaryPassword", password.clone());
            report.write(
                writer,
                output,
                &format!(
                    "Reset the password of {}.\nTemporary password: {password}\n{PASSWORD_NOTE}",
                    who.label()
                ),
            )
        }
        UserChange::SetManager {
            key,
            manager,
            flags,
        } => {
            let who = person(graph, key).await?;
            let id = who.uuid()?;
            who.cloud_only()?;
            let boss = person(graph, manager).await?;
            let boss_id = boss.uuid()?;
            if boss_id == id {
                return Err(EntraError::message(
                    "a person cannot be their own manager; nothing was sent",
                ));
            }
            let mut report = who
                .report("set-manager")
                .field("managerId", boss.id.clone())
                .text("managerDisplayName", boss.name())
                .field("managerUserPrincipalName", boss.sign_in());
            let plan = format!("make {} the manager of {}", boss.label(), who.label());
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(asker, *flags, &plan, "", "yes", "yes")?;
            settle(
                graph.set_manager(id, boss_id).await,
                "set a person's manager",
                format!("set the manager of user {id} to {boss_id}"),
            )?;
            report.set("outcome", "set");
            report.write(
                writer,
                output,
                &format!("{} is now the manager of {}.", boss.label(), who.label()),
            )
        }
        UserChange::RemoveManager { key, flags } => {
            let who = person(graph, key).await?;
            let id = who.uuid()?;
            who.cloud_only()?;
            let mut report = who.report("remove-manager");
            let plan = format!("remove the manager of {}", who.label());
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(asker, *flags, &plan, "", "yes", "yes")?;
            settle(
                graph.remove_manager(id).await,
                "remove a person's manager",
                format!("remove the manager of user {id}"),
            )?;
            report.set("outcome", "removed");
            report.write(
                writer,
                output,
                &format!("{} now has no manager.", who.label()),
            )
        }
        UserChange::Update {
            key,
            properties,
            flags,
        } => {
            let who = person(graph, key).await?;
            let id = who.uuid()?;
            let properties = properties.graph()?;
            // Microsoft leaves the usage location of a synchronised account
            // to the cloud unless the organisation synchronises it.
            let synchronised = who.is_synchronised();
            if synchronised {
                let sets_location = properties
                    .get("usageLocation")
                    .is_some_and(Value::is_string);
                if properties.len() != 1 || !sets_location {
                    return Err(who.refuse(
                        "the account is synchronised from on-premises Active Directory and is changed there; only --usage-location, on its own and not empty, can be set here",
                    ));
                }
            } else {
                who.cloud_only()?;
            }
            let names: Vec<&str> = properties.keys().map(String::as_str).collect();
            let mut report = who
                .report("update")
                .field("properties", Value::from(names.clone()))
                .field("values", Value::Object(properties.clone()));
            let plan = format!(
                "change {}{}",
                who.label(),
                described(&properties, &[]).replacen(", with ", ": ", 1)
            );
            let note = if synchronised {
                report.set("warning", LOCATION_CAN_BE_SYNCHRONISED);
                LOCATION_CAN_BE_SYNCHRONISED
            } else {
                ""
            };
            let noted = if synchronised {
                format!(" {note}")
            } else {
                String::new()
            };
            if flags.dry_run {
                return report.write(
                    writer,
                    output,
                    &format!("Would {plan}.{noted} Nothing was sent."),
                );
            }
            confirm(asker, *flags, &plan, note, "yes", "yes")?;
            settle(
                graph.update_user(id, &properties).await,
                "change a person's properties",
                format!("update user {id}"),
            )?;
            report.set("outcome", "updated");
            report.write(
                writer,
                output,
                &format!("Changed {} of {}.{noted}", names.join(", "), who.label()),
            )
        }
        UserChange::AddLicence { key, sku, flags } => {
            licence(&mut writer, output, graph, key, sku, true, *flags, asker).await
        }
        UserChange::RemoveLicence { key, sku, flags } => {
            licence(&mut writer, output, graph, key, sku, false, *flags, asker).await
        }
        UserChange::Create(create) => create_user(writer, output, graph, create, asker).await,
        UserChange::Delete { key, flags } => {
            let who = person(graph, key).await?;
            let id = who.uuid()?;
            who.cloud_only()?;
            not_self(
                graph,
                &who,
                "it is the account this command is signed in with",
            )
            .await?;
            let mut report = who.report("delete");
            let plan = format!("delete {}", who.label());
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(
                asker,
                *flags,
                &plan,
                "They lose access at once. Microsoft Entra keeps the account for 30 days.",
                who.sign_in(),
                "the person's sign-in name",
            )?;
            let needs = Needs {
                attempt: "delete a person",
                scope: "User.ReadWrite.All",
                remedy: REMEDY,
            };
            if let Sent::Unknown(reason) = sent(graph.delete_user(id).await, needs)? {
                // Reading by object id does not lag, so it settles a delete.
                let gone = matches!(
                    graph.get_user_properties::<Person>(id, &["id"]).await,
                    Err(EntraError::UserNotFound { .. })
                );
                if !gone {
                    return Err(unknown(
                        format!("delete user {id}"),
                        reason,
                        "Read the person with 'entra user get' before trying again",
                    ));
                }
                report.set("confirmedByReading", true);
            }
            report.set("outcome", "deleted");
            report.write(
                writer,
                output,
                &format!(
                    "Deleted {}. Microsoft Entra keeps a deleted person for 30 days; 'entra user restore {id}' brings them back.",
                    who.label()
                ),
            )
        }
        UserChange::Restore { key, flags } => {
            let id = Uuid::parse_str(key.trim())
                .map_err(|_| EntraError::message("a deleted person is restored by object id"))?;
            let mut who: Person = graph.get_deleted_user(id, PERSON_FIELDS).await?;
            // What is confirmed and reported is this answer; what is
            // restored is the id asked for. They must be one object.
            if !who.id.eq_ignore_ascii_case(&id.to_string()) {
                return Err(EntraError::message(
                    "Graph answered the read of this deleted person with another object, or with one that has no object id. Nothing was sent",
                ));
            }
            who.id = id.to_string();
            who.user_principal_name = who
                .user_principal_name
                .map(|name| without_deleted_prefix(&who.id, &name));
            let mut report = who.report("restore");
            let plan = format!("restore the deleted {}", who.label());
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(asker, *flags, &plan, "", "yes", "yes")?;
            let needs = Needs {
                attempt: "restore a deleted person",
                scope: "User.ReadWrite.All",
                remedy: REMEDY,
            };
            if let Sent::Unknown(reason) = sent(graph.restore_deleted(id).await, needs)? {
                let back = graph
                    .get_user_properties::<Person>(id, &["id"])
                    .await
                    .is_ok_and(|found| found.id.eq_ignore_ascii_case(&id.to_string()));
                if !back {
                    return Err(unknown(
                        format!("restore user {id}"),
                        reason,
                        "Read the person with 'entra user get': when they are found, the restore worked. Running the same command again is safe",
                    ));
                }
                report.set("confirmedByReading", true);
            }
            report.set("outcome", "restored");
            report.write(writer, output, &format!("Restored {}.", who.label()))
        }
        UserChange::Invite {
            email,
            display_name,
            redirect_url,
            no_email,
            flags,
        } => {
            let email = email.trim();
            let redirect = redirect_url.as_deref().unwrap_or(DEFAULT_REDIRECT);
            let mut report = ChangeReport::new("invite")
                .field("invitedUserEmailAddress", email)
                .field("inviteRedirectUrl", redirect)
                .field("sendInvitationMessage", !no_email);
            if let Some(name) = display_name {
                report = report.field("invitedUserDisplayName", name.trim());
            }
            let shown = sanitize(email);
            let plan = format!(
                "invite {shown} as a guest{}{}, sending them to {} once they accept",
                match display_name {
                    Some(name) => format!(" named {:?}", sanitize(name.trim())),
                    None => String::new(),
                },
                if *no_email {
                    ", without an invitation email"
                } else {
                    ", and have Microsoft Entra email the invitation"
                },
                sanitize(redirect)
            );
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(
                asker,
                *flags,
                &plan,
                "A guest account is created at once, before they accept.",
                "yes",
                "yes",
            )?;
            let mut body = Map::new();
            body.insert("invitedUserEmailAddress".into(), Value::from(email));
            body.insert("inviteRedirectUrl".into(), Value::from(redirect));
            body.insert("sendInvitationMessage".into(), Value::from(!no_email));
            if let Some(name) = display_name {
                body.insert("invitedUserDisplayName".into(), Value::from(name.trim()));
            }
            let needs = Needs {
                attempt: "invite a guest",
                scope: "User.Invite.All",
                remedy: REMEDY,
            };
            let outcome = graph.invite_guest(&Value::Object(body)).await;
            // A 403 that names no missing permission is the tenant's own
            // rule on who may invite whom, as a live tenant answered.
            let outcome = match outcome {
                WriteOutcome::Refused(error)
                    if error.metadata().1 == 403 && !error.is_permission() =>
                {
                    return Err(error.context(
                        "Graph refused the invitation, so nothing was changed. The tenant's external collaboration settings decide who may invite guests and from which domains; see External Identities in the Entra admin centre",
                    ));
                }
                other => other,
            };
            let answer = match sent(outcome, needs)? {
                Sent::Done(answer) => answer,
                Sent::Unknown(reason) => {
                    return Err(unknown(
                        "invite a guest".into(),
                        reason,
                        "Look for the guest with 'entra user guests --pending' before inviting them again",
                    ))
                }
            };
            let text = |pointer: &str| {
                answer
                    .pointer(pointer)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            let (guest, link) = (text("/invitedUser/id"), text("/inviteRedeemUrl"));
            // The report promises the guest and the link, and the link is
            // the only way in when no email is sent, so an answer without
            // either is not a success.
            if Uuid::parse_str(&guest).is_err() || link.trim().is_empty() {
                return Err(unknown(
                    "invite a guest".into(),
                    "Graph accepted the request and its answer did not hold the guest or the invitation link".into(),
                    "Look for the guest with 'entra user guests --pending' before inviting them again",
                ));
            }
            report.set("outcome", "invited");
            report.set("userId", guest.clone());
            report.set("inviteRedeemUrl", link.clone());
            report.write(
                writer,
                output,
                &format!(
                    "Invited {shown} as a guest (user {}).\nInvitation link: {}",
                    sanitize(&guest),
                    sanitize(&link)
                ),
            )
        }
    }
}

/// Makes an outcome of a change that is safe to send again into `Ok` or an
/// error. `ids` describes the change with object ids only.
fn settle(outcome: crate::graph::WriteOutcome, attempt: &'static str, ids: String) -> Result<()> {
    let needs = Needs {
        attempt,
        scope: "User.ReadWrite.All",
        remedy: REMEDY,
    };
    match sent(outcome, needs)? {
        Sent::Done(_) => Ok(()),
        Sent::Unknown(reason) => Err(unknown(
            ids,
            reason,
            "Read the person with 'entra user get' to see whether it took effect. Running the same command again is safe",
        )),
    }
}

async fn set_enabled(
    writer: &mut impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    key: &str,
    enabled: bool,
    flags: WriteFlags,
    asker: &mut dyn Confirm,
) -> Result<()> {
    let (action, verb, done) = if enabled {
        ("enable", "enable", "enabled")
    } else {
        ("disable", "disable", "disabled")
    };
    let who = person(graph, key).await?;
    let id = who.uuid()?;
    who.cloud_only()?;
    if !enabled {
        not_self(
            graph,
            &who,
            "it is the account this command is signed in with, and disabling it would lock you out",
        )
        .await?;
    }
    let mut report = who.report(action);
    if who.account_enabled == Some(enabled) {
        report.set("outcome", "unchanged");
        return report.write(
            writer,
            output,
            &format!("{} is already {done}. Nothing was sent.", who.label()),
        );
    }
    let plan = format!("{verb} the account of {}", who.label());
    if flags.dry_run {
        return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
    }
    let note = if enabled {
        "They can sign in again."
    } else {
        "They can no longer sign in. Sessions they have now last until their tokens expire."
    };
    confirm(asker, flags, &plan, note, "yes", "yes")?;
    let needs = Needs {
        attempt: if enabled {
            "enable an account"
        } else {
            "disable an account"
        },
        scope: "User.EnableDisableAccount.All",
        remedy: REMEDY,
    };
    if let Sent::Unknown(reason) = sent(graph.set_account_enabled(id, enabled).await, needs)? {
        // Reading by object id does not lag, so it settles the change.
        let now: Result<Person> = graph
            .get_user_properties(id, &["id", "accountEnabled"])
            .await;
        let settled = now.is_ok_and(|person| {
            person.id.eq_ignore_ascii_case(&id.to_string())
                && person.account_enabled == Some(enabled)
        });
        if !settled {
            return Err(unknown(
                format!("{verb} user {id}"),
                reason,
                "Read the person with 'entra user get' to see the account state. Running the same command again is safe",
            ));
        }
        report.set("confirmedByReading", true);
    }
    report.set("outcome", done);
    let sentence = if enabled {
        format!("Enabled the account of {}.", who.label())
    } else {
        format!(
            "Disabled the account of {}. To end the sessions they have now, run 'entra user revoke-sessions {id}'.",
            who.label()
        )
    };
    report.write(writer, output, &sentence)
}

/// Whether every unit the tenant pays for is in use, as far as the counts
/// say. Several subscriptions can carry one product, so they are added up.
/// A count Graph left out reads as 0, so no paid units proves nothing.
fn used_up(skus: &[crate::model::SubscribedSku], sku_id: Uuid) -> bool {
    let id = sku_id.to_string();
    let (used, paid) = skus
        .iter()
        .filter(|sku| sku.sku_id.eq_ignore_ascii_case(&id))
        .fold((0u64, 0u64), |(used, paid), sku| {
            (
                used.saturating_add(sku.consumed_units),
                paid.saturating_add(sku.prepaid_units.enabled),
            )
        });
    paid > 0 && used >= paid
}

#[allow(clippy::too_many_arguments)]
async fn licence(
    writer: &mut impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    key: &str,
    sku: &str,
    add: bool,
    flags: WriteFlags,
    asker: &mut dyn Confirm,
) -> Result<()> {
    let who = person(graph, key).await?;
    let id = who.uuid()?;
    let skus = graph.list_subscribed_skus().await?;
    // A SKU id must be one the tenant subscribes to; a name is resolved.
    let sku_id = match Uuid::parse_str(sku.trim()) {
        Ok(id) if skus
            .iter()
            .any(|known| known.sku_id.eq_ignore_ascii_case(&id.to_string())) =>
        {
            id
        }
        Ok(id) => {
            return Err(EntraError::message(format!(
                "the tenant subscribes to no licence with the SKU id {id}; run 'entra licences list' to see the names and ids"
            )))
        }
        Err(_) => crate::cli::resolve_sku(&skus, sku)?,
    };
    let name = skus
        .iter()
        .find(|known| known.sku_id.eq_ignore_ascii_case(&sku_id.to_string()))
        .map(|known| sanitize(&known.sku_part_number))
        .unwrap_or_default();
    let held = held(graph, &who, sku_id).await?;
    let action = if add { "add-licence" } else { "remove-licence" };
    let mut report = who
        .report(action)
        .field("skuId", sku_id.to_string())
        .field("skuPartNumber", name.clone());
    // Two lists that contradict each other prove nothing about what a
    // removal takes away or what an addition costs.
    if held.unlisted() {
        return Err(who.refuse(
            "Graph reports a working assignment of this licence but does not list the licence as theirs; look at their licences in the Microsoft 365 admin center, or try again later",
        ));
    }
    if !add && held.unexplained() {
        let failed = held.directly.is_some() || held.through_group.is_some();
        return Err(who.refuse(if failed {
            "the person has this licence, but no assignment of it that Graph reports works, so what gives it to them is not known; look at their licences in the Microsoft 365 admin center, or try again later"
        } else {
            "the person has this licence, but Graph does not say whether directly or through a group; look at their licences in the Microsoft 365 admin center, or try again later"
        }));
    }
    if !add && held.directly.is_none() {
        match held.through_group {
            None => {}
            Some(Works::Not) => {
                return Err(who.refuse(
                    "the person does not have this licence, but a group tries to give it to them and that assignment does not work; remove them from the group, or the licence from the group",
                ))
            }
            Some(_) => {
                return Err(who.refuse(
                    "the person has this licence only through a group; remove them from the group, or the licence from the group",
                ))
            }
        }
    }
    let nothing_to_do = if add {
        held.directly == Some(Works::InFull)
    } else {
        held.directly.is_none()
    };
    if nothing_to_do {
        report.set("outcome", "unchanged");
        let sentence = if add {
            format!("{} already has the licence {name}.", who.label())
        } else {
            format!("{} does not have the licence {name}.", who.label())
        };
        return report.write(writer, output, &format!("{sentence} Nothing was sent."));
    }
    if add && who.usage_location.as_deref().unwrap_or_default().is_empty() {
        return Err(who.refuse(
            "the person has no usage location, which a licence needs; set one with 'entra user update <USER> --usage-location <CC>'",
        ));
    }
    let plan = if add {
        format!("assign the licence {name} to {}", who.label())
    } else {
        format!("take the licence {name} away from {}", who.label())
    };
    // What the operator should know. In the report as well, because --yes
    // asks no question.
    let mut warnings: Vec<&str> = Vec::new();
    if add && held.unexplained() {
        warnings.push(
            "They had it already, and Graph does not say what gives it to them; this turns every plan on.",
        );
    }
    match held.directly.filter(|_| add) {
        Some(Works::Not) => warnings.push(
            "A direct assignment of it was there already and did not work; this replaces it, with every plan on.",
        ),
        Some(_) => warnings.push(
            "They had it already, with some of its service plans off or an error; this turns every plan on.",
        ),
        None => {}
    }
    match (add, held.through_group) {
        (_, None) => {}
        (true, Some(Works::InFull)) => warnings.push("They also have it through a group."),
        (false, Some(Works::InFull)) => warnings
            .push("They also have it through a group, with every service plan on, and keep it that way."),
        (true, Some(Works::InPart)) => warnings.push(
            "They also have it through a group, with some of its service plans off or an error.",
        ),
        (false, Some(Works::InPart)) => warnings.push(
            "They also have it through a group, but with some of its service plans off or an error, so they can lose services.",
        ),
        (true, Some(Works::Not)) => {
            warnings.push("A group tries to give it to them too, but that assignment does not work.")
        }
        (false, Some(Works::Not)) => warnings.push(
            "A group tries to give it to them too, but that assignment does not work, so they can lose services.",
        ),
    }
    let lasting = warnings.join(" ");
    if add && !held.assigned && used_up(&skus, sku_id) {
        warnings.push(
            "Every unit of this licence the tenant pays for is in use, so Graph may refuse it.",
        );
    }
    let warning = warnings.join(" ");
    if !warning.is_empty() {
        report.set("warning", warning.clone());
    }
    let after = |text: &str| {
        if text.is_empty() {
            String::new()
        } else {
            format!(" {text}")
        }
    };
    if flags.dry_run {
        return report.write(
            writer,
            output,
            &format!("Would {plan}.{} Nothing was sent.", after(&warning)),
        );
    }
    let note = if add && !held.assigned {
        "It uses one of the tenant's paid licences."
    } else if !add && held.through_group != Some(Works::InFull) {
        "Their data in the services of that licence is kept for a time and then deleted."
    } else {
        ""
    };
    let note = format!("{note}{}", after(&warning));
    let note = note.trim_start();
    confirm(asker, flags, &plan, note, "yes", "yes")?;
    let (adding, removing): (&[Uuid], &[Uuid]) = if add {
        (&[sku_id], &[])
    } else {
        (&[], &[sku_id])
    };
    let needs = Needs {
        attempt: if add {
            "assign a licence"
        } else {
            "remove a licence"
        },
        scope: "LicenseAssignment.ReadWrite.All",
        remedy: REMEDY,
    };
    match sent(graph.assign_licences(id, adding, removing).await, needs)? {
        Sent::Done(_) => {}
        Sent::Unknown(reason) => {
            return Err(unknown(
                format!("{action} {sku_id} for user {id}"),
                reason,
                "See who holds the licence with 'entra licences holders --sku <SKU>' before trying again",
            ))
        }
    }
    report.set("outcome", if add { "assigned" } else { "removed" });
    // Whether a unit was free is settled now.
    if lasting.is_empty() {
        report.unset("warning");
    } else {
        report.set("warning", lasting.clone());
    }
    let lasting = after(&lasting);
    let sentence = if add {
        format!("Assigned the licence {name} to {}.{lasting}", who.label())
    } else {
        format!(
            "Took the licence {name} away from {}.{lasting}",
            who.label()
        )
    };
    report.write(writer, output, &sentence)
}

async fn create_user(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    create: &CreateUser,
    asker: &mut dyn Confirm,
) -> Result<()> {
    let upn = create.upn.trim();
    let mut properties = create.properties.graph()?;
    let name = properties
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let alias = create.alias();
    check_alias(&alias)?;
    // A cleared property has no place in a new object, and the preview
    // shows the request as it will be sent.
    properties.retain(|_, value| !value.is_null());
    name_is_free(graph, upn).await?;
    let mut report = ChangeReport::new("create")
        .field("userPrincipalName", upn)
        .text("displayName", &name)
        .field("mailNickname", alias.clone())
        .field("accountEnabled", !create.disabled)
        .field("properties", Value::Object(properties.clone()));
    let shown = format!("{} <{}>", sanitize(&name), sanitize(upn));
    let plan = format!(
        "create the person {shown} with the mail alias {}{}{}",
        sanitize(&alias),
        if create.disabled {
            ", with the account disabled"
        } else {
            ""
        },
        described(&properties, &["displayName"]).replacen(", with ", ", and ", 1)
    );
    if create.flags.dry_run {
        return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
    }
    confirm(asker, create.flags, &plan, "", "yes", "yes")?;
    if !create.flags.yes {
        // Somebody may have taken the name while the question waited.
        name_is_free(graph, upn).await?;
    }
    let password = temporary_password()?;
    properties.insert("userPrincipalName".into(), Value::from(upn));
    properties.insert("mailNickname".into(), Value::from(alias));
    properties.insert("accountEnabled".into(), Value::from(!create.disabled));
    properties.insert(
        "passwordProfile".into(),
        serde_json::json!({ "password": password, "forceChangePasswordNextSignIn": true }),
    );
    let needs = Needs {
        attempt: "create a person",
        scope: "User.ReadWrite.All",
        remedy: REMEDY,
    };
    let outcome = graph.create_user(&Value::Object(properties)).await;
    let answered = match sent(without_password(outcome, &password), needs)? {
        Sent::Done(answer) => match answer.get("id").and_then(Value::as_str) {
            Some(id) if Uuid::parse_str(id).is_ok() => Ok(id.to_owned()),
            _ => Err("Graph accepted the request and its answer held no object id".to_owned()),
        },
        Sent::Unknown(reason) => Err(reason),
    };
    let id = match answered {
        Ok(id) => id,
        Err(reason) => {
            // Nothing in a new account says who created it: another
            // administrator may have made one with this sign-in name at
            // the same moment, and then this run's password is not that
            // account's. So a lost answer is never reported as a success.
            // One read says whether an account with exactly this sign-in
            // name exists now, and the error names it.
            let found = graph.get_user(upn).await.ok().filter(|found| {
                found.user_principal_name.eq_ignore_ascii_case(upn)
                    && Uuid::parse_str(&found.id).is_ok()
            });
            return Err(match found {
                Some(found) => unknown(
                    format!(
                        "create a person; an account with that sign-in name exists now (user {})",
                        found.id
                    ),
                    reason,
                    "The account may be the one this command created or one made by somebody else at the same moment, and no password is shown. Check it with 'entra user get', then set a password with 'entra user reset-password'. Do not run 'user create' again",
                ),
                None => unknown(
                    "create a person".into(),
                    reason,
                    "No account with that sign-in name was found yet. Look for it with 'entra user get' before creating the person again",
                ),
            });
        }
    };
    report.set("outcome", "created");
    report.set("userId", id.clone());
    report.set("temporaryPassword", password.clone());
    report.write(
        writer,
        output,
        &format!(
            "Created {shown} (user {}).\nTemporary password: {password}\n{PASSWORD_NOTE}",
            sanitize(&id)
        ),
    )
}

/// Refuses a new sign-in name that a person already has. It must be free:
/// that is also what lets a lost answer be settled by reading afterwards.
async fn name_is_free(graph: &GraphClient, upn: &str) -> Result<()> {
    match graph.get_user(upn).await {
        Ok(_) => Err(EntraError::message(format!(
            "the sign-in name or address {:?} is already in use; nothing was sent",
            sanitize(upn)
        ))),
        Err(EntraError::UserNotFound { .. }) => Ok(()),
        Err(error) => Err(error),
    }
}

/// A refusal of a request that carried a password, without Graph's own
/// text when that text repeats the password. The status and code stay.
fn without_password(outcome: WriteOutcome, password: &str) -> WriteOutcome {
    match outcome {
        WriteOutcome::Refused(error)
            if error.to_string().contains(password) || format!("{error:?}").contains(password) =>
        {
            let (code, status) = error.metadata();
            WriteOutcome::Refused(EntraError::Graph {
                status,
                // The code is Graph's too, and is printed like the message.
                code: if code.contains(password) {
                    "CodeWithheld".to_owned()
                } else {
                    code.to_owned()
                },
                message: "Graph's message withheld, because it repeated the password".into(),
            })
        }
        other => other,
    }
}

/// The properties a request sets, as the confirmation shows them: each
/// value, or that the property is cleared. `skip` names those the plan
/// already says.
fn described(properties: &Map<String, Value>, skip: &[&str]) -> String {
    let parts: Vec<String> = properties
        .iter()
        .filter(|(name, _)| !skip.contains(&name.as_str()))
        .map(|(name, value)| match value {
            Value::Null => format!("{name} cleared"),
            Value::String(text) => format!("{name} {:?}", sanitize(text)),
            other => format!("{name} {}", sanitize(&other.to_string())),
        })
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(", with {}", parts.join(", "))
    }
}

/// The sign-in name a deleted person had. While a person is deleted, Graph
/// returns the name with the object id, without its hyphens, in front, as a
/// live tenant showed; a restore puts the name back as it was.
fn without_deleted_prefix(id: &str, sign_in_name: &str) -> String {
    let prefix: String = id.chars().filter(|c| *c != '-').collect();
    match sign_in_name.get(..prefix.len()) {
        Some(start) if !prefix.is_empty() && start.eq_ignore_ascii_case(&prefix) => {
            sign_in_name[prefix.len()..].to_owned()
        }
        _ => sign_in_name.to_owned(),
    }
}

/// One deleted person, as `user deleted` lists them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedUser {
    #[serde(default)]
    pub id: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub display_name: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub user_principal_name: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub mail: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub user_type: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub deleted_date_time: String,
}

const DELETED_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "userPrincipalName",
    "mail",
    "userType",
    "deletedDateTime",
];

fn wrap(text: &str, id: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        format!("[UNTRUSTED:{id}]{text}[/UNTRUSTED:{id}]")
    }
}

async fn deleted(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
) -> Result<()> {
    let mut people: Vec<DeletedUser> = graph.list_deleted_users(DELETED_FIELDS).await?;
    for person in &mut people {
        person.user_principal_name =
            without_deleted_prefix(&person.id, &person.user_principal_name);
    }
    // The most recently deleted first: that is the one to restore.
    people.sort_by(|a, b| b.deleted_date_time.cmp(&a.deleted_date_time));
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(&people, |person, id| DeletedUser {
            display_name: wrap(&person.display_name, id),
            ..person.clone()
        })?;
        return write_pretty_json(writer, &value);
    }
    if people.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No deleted person is kept.")?;
        return Ok(());
    }
    let rows: Vec<Vec<String>> = people
        .iter()
        .map(|person| {
            vec![
                sanitize(&person.display_name),
                sanitize(&person.user_principal_name),
                sanitize(&person.user_type),
                sanitize(&person.deleted_date_time),
                sanitize(&person.id),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::USERS_DELETED, &rows)
}

/// One guest, as `user guests` lists them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Guest {
    #[serde(default)]
    pub id: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub display_name: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub mail: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub user_principal_name: String,
    #[serde(default)]
    pub account_enabled: Option<bool>,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub external_user_state: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub external_user_state_change_date_time: String,
    #[serde(default, deserialize_with = "crate::model::null_to_default")]
    pub created_date_time: String,
}

const GUEST_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "mail",
    "userPrincipalName",
    "accountEnabled",
    "externalUserState",
    "externalUserStateChangeDateTime",
    "createdDateTime",
];

async fn guests(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    pending: bool,
) -> Result<()> {
    let mut found: Vec<Guest> = graph.list_guests(GUEST_FIELDS).await?;
    if pending {
        found.retain(|guest| guest.external_user_state == "PendingAcceptance");
    }
    // Oldest first: a pending invitation that has waited longest leads.
    found.sort_by(|a, b| a.created_date_time.cmp(&b.created_date_time));
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(&found, |guest, id| Guest {
            display_name: wrap(&guest.display_name, id),
            ..guest.clone()
        })?;
        return write_pretty_json(writer, &value);
    }
    if found.is_empty() && output.format == OutputFormat::Table {
        writeln!(
            writer,
            "{}",
            if pending {
                "No guest has an invitation waiting."
            } else {
                "The directory has no guests."
            }
        )?;
        return Ok(());
    }
    let rows: Vec<Vec<String>> = found
        .iter()
        .map(|guest| {
            vec![
                sanitize(&guest.display_name),
                sanitize(if guest.mail.is_empty() {
                    &guest.user_principal_name
                } else {
                    &guest.mail
                }),
                sanitize(&guest.external_user_state),
                match guest.account_enabled {
                    Some(true) => "yes".to_owned(),
                    Some(false) => "no".to_owned(),
                    None => String::new(),
                },
                sanitize(&guest.created_date_time),
                sanitize(&guest.id),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::GUESTS, &rows)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::{nobody, options, Typed};

    const PERSON: &str = "00000000-0000-4000-8000-000000000011";
    const BOSS: &str = "00000000-0000-4000-8000-000000000012";
    const ME: &str = "00000000-0000-4000-8000-000000000013";
    const SKU: &str = "00000000-0000-4000-8000-000000000021";

    const YES: WriteFlags = WriteFlags {
        yes: true,
        dry_run: false,
    };
    const ASK: WriteFlags = WriteFlags {
        yes: false,
        dry_run: false,
    };
    const DRY: WriteFlags = WriteFlags {
        yes: false,
        dry_run: true,
    };

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    fn person_json(id: &str, name: &str, change: impl Fn(&mut Value)) -> Value {
        let mut person = json!({
            "id": id,
            "displayName": name,
            "userPrincipalName": format!("{}@example.test", name.to_lowercase().replace(' ', ".")),
            "accountEnabled": true,
            "onPremisesSyncEnabled": null,
            "userType": "Member",
            "usageLocation": "GB",
            "assignedLicenses": [],
            "licenseAssignmentStates": []
        });
        change(&mut person);
        person
    }

    async fn mount_person(server: &MockServer, id: &str, name: &str, change: impl Fn(&mut Value)) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(person_json(id, name, change)))
            .mount(server)
            .await;
    }

    async fn mount_me(server: &MockServer, id: &str) {
        Mock::given(method("GET"))
            .and(path("/v1.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": id })))
            .mount(server)
            .await;
    }

    /// The requests that were not reads, as method, path and body.
    async fn sent_changes(server: &MockServer) -> Vec<(String, String, Value)> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() != "GET")
            .map(|request| {
                (
                    request.method.to_string(),
                    request.url.path().to_owned(),
                    serde_json::from_slice(&request.body).unwrap_or(Value::Null),
                )
            })
            .collect()
    }

    async fn run(
        server: &MockServer,
        change: &UserChange,
        asker: &mut dyn Confirm,
        format: OutputFormat,
    ) -> (Result<()>, String) {
        let mut written = Vec::new();
        let outcome = run_user_change(
            &mut written,
            &options(format),
            &graph_for(server),
            change,
            asker,
        )
        .await;
        (outcome, String::from_utf8(written).unwrap())
    }

    fn results(written: &str) -> Value {
        serde_json::from_str::<Value>(written).unwrap()["results"].clone()
    }

    #[test]
    fn an_address_may_hold_an_apostrophe_and_no_quotation_mark() {
        assert!(check_address("conor.o'brien@example.test", "--upn").is_ok());
        for bad in [
            "a\"b@example.test",
            "a b@example.test",
            "a@b@example.test",
            "a",
        ] {
            assert!(check_address(bad, "--upn").is_err(), "{bad}");
        }
    }

    #[test]
    fn arguments_are_checked_before_sign_in() {
        let named = UserChange::Disable {
            key: "Alex Example".into(),
            flags: YES,
        };
        assert!(named
            .validate()
            .unwrap_err()
            .to_string()
            .contains("never a name"));
        let manager = UserChange::SetManager {
            key: PERSON.into(),
            manager: "Boss".into(),
            flags: YES,
        };
        assert!(manager.validate().is_err());
        let nothing = UserChange::Update {
            key: PERSON.into(),
            properties: Properties::default(),
            flags: YES,
        };
        assert!(nothing
            .validate()
            .unwrap_err()
            .to_string()
            .contains("nothing to change"));
        let country = UserChange::Update {
            key: PERSON.into(),
            properties: Properties {
                usage_location: Some("Britain".into()),
                ..Properties::default()
            },
            flags: YES,
        };
        assert!(country
            .validate()
            .unwrap_err()
            .to_string()
            .contains("two-letter"));
        let unnamed = UserChange::Create(CreateUser {
            upn: "alex@example.test".into(),
            properties: Properties::default(),
            mail_nickname: None,
            disabled: false,
            flags: YES,
        });
        assert!(unnamed
            .validate()
            .unwrap_err()
            .to_string()
            .contains("--display-name"));
        let restore = UserChange::Restore {
            key: "alex@example.test".into(),
            flags: YES,
        };
        assert!(restore
            .validate()
            .unwrap_err()
            .to_string()
            .contains("entra user deleted"));
        for bad in ["alex", "alex@", "a b@example.test", "alex@example"] {
            let invite = UserChange::Invite {
                email: bad.into(),
                display_name: None,
                redirect_url: None,
                no_email: false,
                flags: YES,
            };
            assert!(invite.validate().is_err(), "{bad}");
        }
        let insecure = UserChange::Invite {
            email: "alex@partner.example".into(),
            display_name: None,
            redirect_url: Some("http://example.test".into()),
            no_email: false,
            flags: YES,
        };
        assert!(insecure
            .validate()
            .unwrap_err()
            .to_string()
            .contains("https://"));
        // The two lists only read, so no gate applies to them.
        assert!(UserChange::Deleted.gate().is_none());
        assert!(UserChange::Guests { pending: true }.gate().is_none());
        assert_eq!(named.gate().unwrap().command, "user disable");
    }

    #[test]
    fn a_temporary_password_has_twenty_characters_of_every_kind() {
        let first = temporary_password().unwrap();
        let second = temporary_password().unwrap();
        assert_ne!(first, second);
        for password in [first, second] {
            assert_eq!(password.len(), 20);
            assert!(password.chars().any(|c| c.is_ascii_uppercase()));
            assert!(password.chars().any(|c| c.is_ascii_lowercase()));
            assert!(password.chars().any(|c| c.is_ascii_digit()));
            assert!(password.chars().any(|c| !c.is_ascii_alphanumeric()));
        }
    }

    #[tokio::test]
    async fn an_account_is_disabled_with_one_patch_of_account_enabled() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        mount_me(&server, ME).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/users/{PERSON}")))
            .and(body_json(json!({ "accountEnabled": false })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let change = UserChange::Disable {
            key: PERSON.into(),
            flags: ASK,
        };
        let mut typed = Typed(vec!["yes"], Vec::new());
        let (outcome, written) = run(&server, &change, &mut typed, OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(
            results(&written),
            json!({
                "action": "disable",
                "outcome": "disabled",
                "userId": PERSON,
                "displayName": "Alex Example",
                "userPrincipalName": "alex.example@example.test"
            })
        );
        assert!(
            typed.1[0].contains("can no longer sign in"),
            "{}",
            typed.1[0]
        );
        assert_eq!(sent_changes(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn accounts_that_must_not_be_disabled_are_refused_and_nothing_is_sent() {
        // Synchronised from on-premises.
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person["onPremisesSyncEnabled"] = json!(true);
        })
        .await;
        let change = UserChange::Disable {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, _) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("on-premises"), "{error}");
        let marked = error.with_untrusted_marked("abc").to_string();
        assert!(
            marked.contains("[UNTRUSTED:abc]Alex Example[/UNTRUSTED:abc]"),
            "{marked}"
        );

        // The account the command is signed in with.
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        mount_me(&server, PERSON).await;
        let (outcome, _) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        assert!(outcome.unwrap_err().to_string().contains("lock you out"));
        assert!(sent_changes(&server).await.is_empty());

        // Already disabled: reported, and nothing sent.
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person["accountEnabled"] = json!(false);
        })
        .await;
        mount_me(&server, ME).await;
        let (outcome, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(results(&written)["outcome"], "unchanged");
        assert!(sent_changes(&server).await.is_empty());

        // A dry run of an enable sends nothing either.
        let enable = UserChange::Enable {
            key: PERSON.into(),
            flags: DRY,
        };
        let (outcome, written) = run(&server, &enable, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Would enable the account of Alex Example"),
            "{written}"
        );
        assert!(sent_changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn an_unanswered_disable_is_settled_by_reading_the_account() {
        for (now_enabled, settled) in [(false, true), (true, false)] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/users/{PERSON}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(person_json(
                    PERSON,
                    "Alex Example",
                    |_| {},
                )))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            mount_person(&server, PERSON, "Alex Example", |person| {
                person["accountEnabled"] = json!(now_enabled);
            })
            .await;
            mount_me(&server, ME).await;
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/users/{PERSON}")))
                .respond_with(ResponseTemplate::new(503))
                .expect(1)
                .mount(&server)
                .await;
            let change = UserChange::Disable {
                key: PERSON.into(),
                flags: YES,
            };
            let (outcome, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
            if settled {
                outcome.unwrap();
                assert_eq!(results(&written)["confirmedByReading"], true);
                assert_eq!(results(&written)["outcome"], "disabled");
            } else {
                let error = outcome.unwrap_err();
                assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
                // Object ids only: no name reaches this error.
                assert!(!error.to_string().contains("Alex"), "{error}");
            }
            assert_eq!(sent_changes(&server).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn sessions_are_revoked_with_one_post_that_says_its_length() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            // It works for a synchronised person too.
            person["onPremisesSyncEnabled"] = json!(true);
        })
        .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/users/{PERSON}/revokeSignInSessions")))
            .and(header("content-length", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": true })))
            .expect(1)
            .mount(&server)
            .await;
        let change = UserChange::RevokeSessions {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &change, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Ended every session of Alex Example"),
            "{written}"
        );
    }

    #[tokio::test]
    async fn a_password_reset_sends_the_password_it_reports_and_forces_a_change() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        mount_me(&server, ME).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/users/{PERSON}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let change = UserChange::ResetPassword {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let reported = results(&written)["temporaryPassword"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(reported.len(), 20);
        let sent = sent_changes(&server).await;
        assert_eq!(
            sent[0].2,
            json!({ "passwordProfile": {
                "password": reported,
                "forceChangePasswordNextSignIn": true
            }})
        );
        // A dry run draws no password.
        let dry = UserChange::ResetPassword {
            key: PERSON.into(),
            flags: DRY,
        };
        let (outcome, written) = run(&server, &dry, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert!(results(&written).get("temporaryPassword").is_none());
        assert_eq!(sent_changes(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn a_manager_is_set_with_a_put_naming_them_and_removed_with_a_delete() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        mount_person(&server, BOSS, "Morgan Boss", |_| {}).await;
        let route = format!("/v1.0/users/{PERSON}/manager/$ref");
        Mock::given(method("PUT"))
            .and(path(route.clone()))
            .and(body_json(
                json!({ "@odata.id": format!("{}/v1.0/users/{BOSS}", server.uri()) }),
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let set = UserChange::SetManager {
            key: PERSON.into(),
            manager: BOSS.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &set, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(results(&written)["managerId"], BOSS);
        let own = UserChange::SetManager {
            key: PERSON.into(),
            manager: PERSON.into(),
            flags: YES,
        };
        let (outcome, _) = run(&server, &own, &mut nobody(), OutputFormat::Json).await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("their own manager"));
        let remove = UserChange::RemoveManager {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &remove, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(written.contains("now has no manager"), "{written}");
    }

    #[tokio::test]
    async fn an_update_sends_only_the_named_properties_and_null_clears_one() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/users/{PERSON}")))
            .and(body_json(json!({
                "jobTitle": "Analyst",
                "department": null,
                "usageLocation": "GB"
            })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let change = UserChange::Update {
            key: PERSON.into(),
            properties: Properties {
                job_title: Some("Analyst".into()),
                department: Some(String::new()),
                usage_location: Some("gb".into()),
                ..Properties::default()
            },
            flags: YES,
        };
        let (outcome, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(
            results(&written)["properties"],
            json!(["department", "jobTitle", "usageLocation"])
        );
    }

    async fn mount_skus(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/v1.0/subscribedSkus"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{
                "skuId": SKU,
                "skuPartNumber": "O365_BUSINESS_ESSENTIALS",
                "consumedUnits": 1,
                "prepaidUnits": { "enabled": 5 }
            }]})))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_licence_is_assigned_by_name_and_needs_a_usage_location() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        mount_skus(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/users/{PERSON}/assignLicense")))
            .and(body_json(json!({
                "addLicenses": [{ "skuId": SKU, "disabledPlans": [] }],
                "removeLicenses": []
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": PERSON })))
            .expect(1)
            .mount(&server)
            .await;
        let add = UserChange::AddLicence {
            key: PERSON.into(),
            sku: "o365_business_essentials".into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &add, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(results(&written)["outcome"], "assigned");
        assert_eq!(results(&written)["skuId"], SKU);

        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person["usageLocation"] = Value::Null;
        })
        .await;
        mount_skus(&server).await;
        let (outcome, _) = run(&server, &add, &mut nobody(), OutputFormat::Json).await;
        assert!(outcome.unwrap_err().to_string().contains("usage location"));
        // Taking one away needs no usage location.
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person["usageLocation"] = Value::Null;
            person["licenseAssignmentStates"] = json!([assignment(None, &[], "Active")]);
            person["assignedLicenses"] = json!([{ "skuId": SKU, "disabledPlans": [] }]);
        })
        .await;
        mount_skus(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/users/{PERSON}/assignLicense")))
            .and(body_json(
                json!({ "addLicenses": [], "removeLicenses": [SKU] }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": PERSON })))
            .expect(1)
            .mount(&server)
            .await;
        let remove = UserChange::RemoveLicence {
            key: PERSON.into(),
            sku: SKU.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &remove, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Took the licence O365_BUSINESS_ESSENTIALS away"),
            "{written}"
        );
    }

    fn assignment(group: Option<&str>, plans_off: &[&str], state: &str) -> Value {
        json!({
            "skuId": SKU, "assignedByGroup": group,
            "disabledPlans": plans_off, "state": state, "error": "None"
        })
    }

    #[tokio::test]
    async fn a_licence_plan_says_how_the_person_holds_it_now() {
        const GROUP: &str = "00000000-0000-4000-8000-0000000000aa";
        let direct = || assignment(None, &[], "Active");
        let group = || assignment(Some(GROUP), &[], "Active");
        let partial = || assignment(None, &[SKU], "Active");
        let failed = || assignment(None, &[], "Error");
        let other = json!({ "skuId": GROUP, "assignedByGroup": null, "disabledPlans": [], "state": "Active" });
        let without = |property: &str| {
            let mut row = direct();
            row.as_object_mut().unwrap().remove(property);
            json!([row])
        };
        let blank = |property: &str| {
            let mut row = direct();
            row[property] = json!("");
            json!([row])
        };
        let group_failed = || assignment(Some(GROUP), &[], "Error");
        let group_partial = || assignment(Some(GROUP), &[SKU], "Active");
        // What the person holds, whether it is added, the outcome (or part of
        // the refusal) and part of the warning.
        for (states, add, outcome, warning) in [
            (json!([]), true, "dry-run", ""),
            (json!([other.clone()]), true, "dry-run", ""),
            (json!([direct()]), true, "unchanged", ""),
            (json!([direct(), group()]), true, "unchanged", ""),
            (json!([partial()]), true, "dry-run", "plans off"),
            (json!([failed()]), true, "dry-run", "did not work"),
            (json!([group()]), true, "dry-run", "through a group"),
            (json!([]), false, "unchanged", ""),
            (json!([other]), false, "unchanged", ""),
            (json!([direct()]), false, "dry-run", ""),
            (json!([failed()]), false, "dry-run", ""),
            (json!([direct(), group()]), false, "dry-run", "keep it"),
            (json!([group()]), false, "only through a group", ""),
            (json!([group_failed()]), true, "dry-run", "tries to give it"),
            (
                json!([group_failed()]),
                false,
                "does not have this licence",
                "",
            ),
            (
                json!([direct(), group_failed()]),
                false,
                "dry-run",
                "can lose services",
            ),
            (
                json!([direct(), group_partial()]),
                false,
                "dry-run",
                "can lose services",
            ),
            (
                json!([direct(), group_failed(), group()]),
                false,
                "dry-run",
                "keep it",
            ),
            (without("assignedByGroup"), true, "did not say which", ""),
            (without("assignedByGroup"), false, "did not say which", ""),
            (without("disabledPlans"), true, "did not say which", ""),
            (without("state"), true, "did not say which", ""),
            (without("skuId"), true, "did not say which", ""),
            (blank("skuId"), false, "did not say which", ""),
            (blank("assignedByGroup"), false, "did not say which", ""),
            (Value::Null, true, "did not say which", ""),
            (Value::Null, false, "did not say which", ""),
        ] {
            let server = MockServer::start().await;
            mount_person(&server, PERSON, "Alex Example", |person| {
                person["licenseAssignmentStates"] = states.clone();
                // As Graph has it when the two lists agree.
                let active = |row: &Value| row["skuId"] == SKU && row["state"] == "Active";
                if states
                    .as_array()
                    .is_some_and(|rows| rows.iter().any(active))
                {
                    person["assignedLicenses"] = json!([{ "skuId": SKU, "disabledPlans": [] }]);
                }
            })
            .await;
            mount_skus(&server).await;
            let (key, sku, flags) = (PERSON.to_owned(), SKU.to_owned(), DRY);
            let change = if add {
                UserChange::AddLicence { key, sku, flags }
            } else {
                UserChange::RemoveLicence { key, sku, flags }
            };
            let case = format!("{states} add={add}");
            let (result, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
            match result {
                Ok(()) => {
                    let report = results(&written);
                    assert_eq!(report["outcome"], outcome, "{case}");
                    let said = report["warning"].as_str().unwrap_or_default();
                    assert!(said.contains(warning), "{case}: {said}");
                    assert_eq!(said.is_empty(), warning.is_empty(), "{case}: {said}");
                    let (_, sentence) =
                        run(&server, &change, &mut nobody(), OutputFormat::Table).await;
                    assert!(sentence.contains(warning), "{case}: {sentence}");
                }
                Err(error) => assert!(error.to_string().contains(outcome), "{case}: {error}"),
            }
            assert!(sent_changes(&server).await.is_empty(), "{case}");
        }
    }

    #[tokio::test]
    async fn a_licence_graph_does_not_explain_is_never_called_unchanged() {
        const GROUP: &str = "00000000-0000-4000-8000-0000000000aa";
        let has = json!([{ "skuId": SKU, "disabledPlans": [] }]);
        let group_failed = assignment(Some(GROUP), &[], "Error");
        let direct_failed = assignment(None, &[], "Error");
        let direct = assignment(None, &[], "Active");
        let partial = assignment(None, &[SKU], "Active");
        let group = assignment(Some(GROUP), &[], "Active");
        let odd = assignment(None, &[], "Pending");
        // The licences listed, the state rows, whether it is added, whether
        // there is a plan, and part of the warning or the refusal.
        for (assigned, states, add, planned, said) in [
            (has.clone(), json!([]), false, false, "does not say whether"),
            (has.clone(), json!([]), true, true, "turns every plan on"),
            (
                has.clone(),
                json!([group_failed]),
                false,
                false,
                "that Graph reports works",
            ),
            (
                has.clone(),
                json!([direct_failed]),
                true,
                true,
                "turns every plan on",
            ),
            (
                has.clone(),
                json!([direct_failed]),
                false,
                false,
                "that Graph reports works",
            ),
            (json!([]), json!([odd]), true, false, "did not say which"),
            (json!([]), json!([odd]), false, false, "did not say which"),
            (json!([]), json!([direct]), true, false, "does not list"),
            (json!([]), json!([direct]), false, false, "does not list"),
            (json!([]), json!([group]), true, false, "does not list"),
            (json!([]), json!([group]), false, false, "does not list"),
            (json!([]), json!([partial]), true, false, "does not list"),
            (
                json!([]),
                json!([direct_failed, group]),
                false,
                false,
                "does not list",
            ),
            // A failed direct assignment of a licence they do not have can go.
            (json!([]), json!([direct_failed]), false, true, ""),
            (Value::Null, json!([]), true, false, "did not say which"),
            (Value::Null, json!([]), false, false, "did not say which"),
            (json!([{}]), json!([]), false, false, "did not say which"),
        ] {
            let server = MockServer::start().await;
            mount_person(&server, PERSON, "Alex Example", |person| {
                person["assignedLicenses"] = assigned.clone();
                person["licenseAssignmentStates"] = states.clone();
            })
            .await;
            mount_skus(&server).await;
            let (key, sku, flags) = (PERSON.to_owned(), SKU.to_owned(), DRY);
            let change = if add {
                UserChange::AddLicence { key, sku, flags }
            } else {
                UserChange::RemoveLicence { key, sku, flags }
            };
            let case = format!("{assigned} {states} add={add}");
            let (result, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
            assert_eq!(result.is_ok(), planned, "{case}");
            match result {
                Ok(()) => {
                    let report = results(&written);
                    assert_eq!(report["outcome"], "dry-run", "{case}");
                    let warning = report["warning"].as_str().unwrap_or_default();
                    assert!(warning.contains(said), "{case}: {warning}");
                }
                Err(error) => {
                    assert_eq!(error.metadata().0, "NotWritable", "{case}");
                    assert!(error.to_string().contains(said), "{case}: {error}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_used_up_licence_is_said_before_and_not_after() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/subscribedSkus"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{
                "skuId": SKU, "skuPartNumber": "O365_BUSINESS_ESSENTIALS",
                "consumedUnits": 5, "prepaidUnits": { "enabled": 5 }
            }]})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/users/{PERSON}/assignLicense")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": PERSON })))
            .expect(1)
            .mount(&server)
            .await;
        let add = |flags| UserChange::AddLicence {
            key: PERSON.into(),
            sku: SKU.into(),
            flags,
        };
        let (_, dry) = run(&server, &add(DRY), &mut nobody(), OutputFormat::Json).await;
        assert!(results(&dry)["warning"]
            .as_str()
            .unwrap()
            .contains("in use"));
        let (outcome, done) = run(&server, &add(YES), &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(results(&done)["outcome"], "assigned");
        assert!(results(&done).get("warning").is_none(), "{done}");
    }

    #[tokio::test]
    async fn a_warning_that_still_holds_is_in_the_report_of_an_unattended_change() {
        let group = "00000000-0000-4000-8000-0000000000aa";
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person["assignedLicenses"] = json!([{ "skuId": SKU, "disabledPlans": [SKU] }]);
            person["licenseAssignmentStates"] = json!([
                assignment(None, &[SKU], "Active"),
                assignment(Some(group), &[], "Error"),
            ]);
        })
        .await;
        mount_skus(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/users/{PERSON}/assignLicense")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": PERSON })))
            .expect(2)
            .mount(&server)
            .await;
        let (key, sku) = (PERSON.to_owned(), SKU.to_owned());
        let add = UserChange::AddLicence {
            key,
            sku,
            flags: YES,
        };
        let (_, done) = run(&server, &add, &mut nobody(), OutputFormat::Json).await;
        let warning = results(&done)["warning"].as_str().unwrap().to_owned();
        assert!(warning.contains("turns every plan on"), "{warning}");
        assert!(warning.contains("A group tries"), "{warning}");

        // A failed group assignment does not hide that the data is lost.
        let (key, sku) = (PERSON.to_owned(), SKU.to_owned());
        let remove = UserChange::RemoveLicence {
            key,
            sku,
            flags: ASK,
        };
        let mut asker = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run(&server, &remove, &mut asker, OutputFormat::Json).await;
        outcome.unwrap();
        assert!(asker.1[0].contains("then deleted"), "{}", asker.1[0]);
        assert!(asker.1[0].contains("can lose services"), "{}", asker.1[0]);
    }

    #[test]
    fn units_are_counted_over_every_subscription_to_a_product() {
        let row = |used: u64, paid: u64| {
            serde_json::from_value(json!({
                "skuId": SKU, "consumedUnits": used, "prepaidUnits": { "enabled": paid }
            }))
            .unwrap()
        };
        let id = Uuid::parse_str(SKU).unwrap();
        assert!(!used_up(&[row(5, 5), row(0, 20)], id));
        assert!(!used_up(&[row(0, 20), row(6, 5)], id));
        assert!(used_up(&[row(5, 5), row(20, 20)], id));
        assert!(!used_up(&[row(0, 0)], id));
    }

    #[tokio::test]
    async fn a_synchronised_person_gets_a_usage_location_and_nothing_else() {
        let update = |properties: Properties, flags| UserChange::Update {
            key: PERSON.into(),
            properties,
            flags,
        };
        let location = |value: &str| Properties {
            usage_location: Some(value.into()),
            ..Properties::default()
        };
        let mount = |synchronised: Value| async move {
            let server = MockServer::start().await;
            mount_person(&server, PERSON, "Alex Example", |person| {
                person["onPremisesSyncEnabled"] = synchronised.clone();
            })
            .await;
            server
        };

        let server = mount(json!(true)).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/users/{PERSON}")))
            .and(body_json(json!({ "usageLocation": "GB" })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, written) = run(
            &server,
            &update(location("gb"), YES),
            &mut nobody(),
            OutputFormat::Json,
        )
        .await;
        outcome.unwrap();
        assert_eq!(results(&written)["outcome"], "updated");
        let warning = results(&written)["warning"].as_str().unwrap().to_owned();
        assert!(warning.contains("next synchronisation"), "{warning}");

        // Another property beside it, one alone, or clearing it.
        let both = Properties {
            department: Some("Finance".into()),
            ..location("GB")
        };
        let department = Properties {
            department: Some("Finance".into()),
            ..Properties::default()
        };
        for refused in [both, department, location("")] {
            let server = mount(json!(true)).await;
            let (outcome, _) = run(
                &server,
                &update(refused, YES),
                &mut nobody(),
                OutputFormat::Json,
            )
            .await;
            let message = outcome.unwrap_err().to_string();
            assert!(message.contains("--usage-location"), "{message}");
            assert!(sent_changes(&server).await.is_empty());
        }

        // A cloud account gets no such warning.
        let server = mount(Value::Null).await;
        let (outcome, written) = run(
            &server,
            &update(location("GB"), DRY),
            &mut nobody(),
            OutputFormat::Json,
        )
        .await;
        outcome.unwrap();
        assert!(results(&written).get("warning").is_none(), "{written}");
    }

    fn new_person(flags: WriteFlags) -> UserChange {
        UserChange::Create(CreateUser {
            upn: "new.person@example.test".into(),
            properties: Properties {
                display_name: Some("New Person".into()),
                usage_location: Some("GB".into()),
                ..Properties::default()
            },
            mail_nickname: None,
            disabled: false,
            flags,
        })
    }

    async fn mount_no_such_user(server: &MockServer, times: u64) {
        let missing = json!({"error": {"code": "Request_ResourceNotFound", "message": "no"}});
        Mock::given(method("GET"))
            .and(path("/v1.0/users/new.person@example.test"))
            .respond_with(ResponseTemplate::new(404).set_body_json(missing))
            .up_to_n_times(times)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .up_to_n_times(times)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_person_is_created_once_with_a_temporary_password() {
        let server = MockServer::start().await;
        mount_no_such_user(&server, 1).await;
        Mock::given(method("POST"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": PERSON })))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, written) =
            run(&server, &new_person(YES), &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let report = results(&written);
        assert_eq!(report["userId"], PERSON);
        assert_eq!(report["outcome"], "created");
        let body = &sent_changes(&server).await[0].2;
        assert_eq!(body["userPrincipalName"], "new.person@example.test");
        assert_eq!(body["mailNickname"], "new.person");
        assert_eq!(body["displayName"], "New Person");
        assert_eq!(body["accountEnabled"], true);
        assert_eq!(
            body["passwordProfile"]["forceChangePasswordNextSignIn"],
            true
        );
        assert_eq!(
            body["passwordProfile"]["password"],
            report["temporaryPassword"]
        );
    }

    #[tokio::test]
    async fn a_taken_sign_in_name_is_refused_and_a_lost_answer_is_settled_by_reading() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/new.person@example.test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": PERSON })))
            .mount(&server)
            .await;
        let (outcome, _) = run(&server, &new_person(YES), &mut nobody(), OutputFormat::Json).await;
        assert!(outcome.unwrap_err().to_string().contains("already in use"));
        assert!(sent_changes(&server).await.is_empty());

        // The name was free, the answer was lost, and the name is there now.
        let server = MockServer::start().await;
        mount_no_such_user(&server, 1).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/new.person@example.test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({ "id": PERSON, "userPrincipalName": "New.Person@example.test" }),
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(504))
            .expect(1)
            .mount(&server)
            .await;
        // Nothing says this run made it, and not somebody else at the same
        // moment: it is never reported as created, and no password is
        // shown. The error names the account that exists now.
        let (outcome, written) =
            run(&server, &new_person(YES), &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
        let message = error.to_string();
        assert!(
            message.contains(&format!("exists now (user {PERSON})")),
            "{message}"
        );
        assert!(
            message.contains("Do not run 'user create' again"),
            "{message}"
        );
        assert!(written.is_empty(), "{written}");
    }

    #[tokio::test]
    async fn a_delete_is_confirmed_by_the_sign_in_name_and_a_restore_reads_the_deleted_items() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        mount_me(&server, ME).await;
        let change = UserChange::Delete {
            key: PERSON.into(),
            flags: ASK,
        };
        let (outcome, _) = run(
            &server,
            &change,
            &mut Typed(vec!["yes"], Vec::new()),
            OutputFormat::Table,
        )
        .await;
        assert!(outcome.unwrap_err().to_string().contains("not confirmed"));
        assert!(sent_changes(&server).await.is_empty());
        Mock::given(method("DELETE"))
            .and(path(format!("/v1.0/users/{PERSON}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let mut typed = Typed(vec!["alex.example@example.test"], Vec::new());
        let (outcome, written) = run(&server, &change, &mut typed, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.contains(&format!("entra user restore {PERSON}")),
            "{written}"
        );

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/directory/deletedItems/microsoft.graph.user/{PERSON}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(person_json(
                PERSON,
                "Alex Example",
                |person| {
                    person["userPrincipalName"] =
                        json!("00000000000040008000000000000011alex.example@example.test");
                },
            )))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1.0/directory/deletedItems/{PERSON}/restore"
            )))
            .and(header("content-length", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": PERSON })))
            .expect(1)
            .mount(&server)
            .await;
        let restore = UserChange::Restore {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &restore, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(results(&written)["outcome"], "restored");
        assert_eq!(
            results(&written)["userPrincipalName"],
            "alex.example@example.test"
        );
    }

    #[tokio::test]
    async fn a_guest_is_invited_once_and_the_link_is_reported() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/invitations"))
            .and(body_json(json!({
                "invitedUserEmailAddress": "alex@partner.example",
                "inviteRedirectUrl": "https://myapplications.microsoft.com",
                "sendInvitationMessage": false,
                "invitedUserDisplayName": "Alex Partner"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "00000000-0000-4000-8000-000000000041",
                "inviteRedeemUrl": "https://login.example.test/redeem?x=1",
                "invitedUser": { "id": PERSON },
                "status": "PendingAcceptance"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let change = UserChange::Invite {
            email: "alex@partner.example".into(),
            display_name: Some("Alex Partner".into()),
            redirect_url: None,
            no_email: true,
            flags: YES,
        };
        let (outcome, written) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let report = results(&written);
        assert_eq!(report["userId"], PERSON);
        assert_eq!(
            report["inviteRedeemUrl"],
            "https://login.example.test/redeem?x=1"
        );
    }

    #[test]
    fn a_deleted_persons_sign_in_name_loses_the_object_id_graph_put_in_front() {
        let deleted = "00000000000040008000000000000011alex@example.test";
        assert_eq!(without_deleted_prefix(PERSON, deleted), "alex@example.test");
        assert_eq!(
            without_deleted_prefix(PERSON, "alex@example.test"),
            "alex@example.test"
        );
        // Another object's id in front is part of the name.
        assert_eq!(without_deleted_prefix(BOSS, deleted), deleted);
        assert_eq!(without_deleted_prefix("", deleted), deleted);
        assert_eq!(without_deleted_prefix(PERSON, "é"), "é");
    }

    #[tokio::test]
    async fn a_tenant_that_does_not_allow_invitations_is_named_as_the_cause() {
        let server = MockServer::start().await;
        // The answer a live tenant gave to an administrator's invitation.
        Mock::given(method("POST"))
            .and(path("/v1.0/invitations"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({ "error": {
                "code": "Forbidden",
                "message": "Guest invitations not allowed for your company. Contact your company administrator for more details."
            }})))
            .expect(1)
            .mount(&server)
            .await;
        let change = UserChange::Invite {
            email: "guest@partner.example".into(),
            display_name: None,
            redirect_url: None,
            no_email: true,
            flags: YES,
        };
        let (outcome, _) = run(&server, &change, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata(), ("Forbidden", 403));
        let message = error.to_string();
        assert!(
            message.contains("external collaboration settings"),
            "{message}"
        );
        assert!(message.contains("nothing was changed"), "{message}");
        // It is the tenant's rule, not a missing permission.
        assert!(!message.contains("User.Invite.All"), "{message}");
    }

    #[tokio::test]
    async fn guests_and_deleted_people_are_listed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(wiremock::matchers::query_param(
                "$filter",
                "userType eq 'Guest'",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                {
                    "id": PERSON, "displayName": "Newer Guest", "mail": "n@partner.example",
                    "userPrincipalName": "n_partner.example#EXT#@example.test",
                    "accountEnabled": true, "externalUserState": "PendingAcceptance",
                    "createdDateTime": "2026-12-20T00:00:00Z"
                },
                {
                    "id": BOSS, "displayName": "Older\u{202e}Guest", "mail": "o@partner.example",
                    "accountEnabled": true, "externalUserState": "PendingAcceptance",
                    "createdDateTime": "2026-11-01T00:00:00Z"
                },
                {
                    "id": ME, "displayName": "Accepted Guest", "mail": "a@partner.example",
                    "accountEnabled": false, "externalUserState": "Accepted",
                    "createdDateTime": "2026-10-01T00:00:00Z"
                }
            ]})))
            .mount(&server)
            .await;
        let pending = UserChange::Guests { pending: true };
        let (outcome, written) = run(&server, &pending, &mut nobody(), OutputFormat::Plain).await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!(
                "OlderGuest\to@partner.example\tPendingAcceptance\tyes\t2026-11-01T00:00:00Z\t{BOSS}\nNewer Guest\tn@partner.example\tPendingAcceptance\tyes\t2026-12-20T00:00:00Z\t{PERSON}\n"
            )
        );
        let all = UserChange::Guests { pending: false };
        let (outcome, written) = run(&server, &all, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&written).unwrap()["count"], 3);

        Mock::given(method("GET"))
            .and(path("/v1.0/directory/deletedItems/microsoft.graph.user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{
                "id": PERSON,
                "displayName": "Alex Example",
                // As a live tenant returned it: the object id without its
                // hyphens in front of the name the person had.
                "userPrincipalName": "00000000000040008000000000000011alex@example.test",
                "mail": null,
                "userType": "Member",
                "deletedDateTime": "2026-12-30T12:00:00Z"
            }]})))
            .mount(&server)
            .await;
        let (outcome, written) = run(
            &server,
            &UserChange::Deleted,
            &mut nobody(),
            OutputFormat::Plain,
        )
        .await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!("Alex Example\talex@example.test\tMember\t2026-12-30T12:00:00Z\t{PERSON}\n")
        );
    }

    #[tokio::test]
    async fn a_lost_create_is_not_settled_by_another_account_or_an_answer_without_an_id() {
        // Found afterwards, but under another sign-in name: an address or
        // alias match is not the account this request asked for.
        for (post, found) in [
            (
                ResponseTemplate::new(504),
                json!({ "id": PERSON, "userPrincipalName": "guest_example.com#EXT#@example.test" }),
            ),
            (
                ResponseTemplate::new(504),
                json!({ "id": "", "userPrincipalName": "new.person@example.test" }),
            ),
            // Accepted, with an answer that holds no id, and nothing found.
            (
                ResponseTemplate::new(201).set_body_string("not json"),
                json!({ "id": PERSON, "userPrincipalName": "other@example.test" }),
            ),
        ] {
            let server = MockServer::start().await;
            mount_no_such_user(&server, 1).await;
            Mock::given(method("GET"))
                .and(path("/v1.0/users/new.person@example.test"))
                .respond_with(ResponseTemplate::new(200).set_body_json(found))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/v1.0/users"))
                .respond_with(post)
                .expect(1)
                .mount(&server)
                .await;
            let (outcome, written) =
                run(&server, &new_person(YES), &mut nobody(), OutputFormat::Json).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
            assert!(!written.contains("temporaryPassword"), "{written}");
        }
    }

    #[tokio::test]
    async fn a_refusal_that_repeats_the_password_is_shown_without_it() {
        struct Echo;
        impl wiremock::Respond for Echo {
            fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let password = body["passwordProfile"]["password"].as_str().unwrap();
                ResponseTemplate::new(400).set_body_json(json!({ "error": {
                    "code": "Request_BadRequest",
                    "message": format!("The password {password} does not comply")
                }}))
            }
        }
        let server = MockServer::start().await;
        mount_no_such_user(&server, 1).await;
        Mock::given(method("POST"))
            .and(path("/v1.0/users"))
            .respond_with(Echo)
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, _) = run(&server, &new_person(YES), &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        let password = sent_changes(&server).await[0].2["passwordProfile"]["password"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(password.len(), 20);
        assert!(!error.to_string().contains(&password), "{error}");
        assert!(!format!("{error:?}").contains(&password));
        assert_eq!(error.metadata(), ("Request_BadRequest", 400));
    }

    #[tokio::test]
    async fn the_self_check_fails_closed_and_a_read_of_another_object_stops_the_change() {
        // /me without an id cannot show that the person is somebody else.
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": null })))
            .mount(&server)
            .await;
        let disable = UserChange::Disable {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, _) = run(&server, &disable, &mut nobody(), OutputFormat::Json).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("without an object id"), "{message}");
        assert!(sent_changes(&server).await.is_empty());

        // The read of the person answered with another object.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{PERSON}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(person_json(
                BOSS,
                "Sam Boss",
                |_| {},
            )))
            .mount(&server)
            .await;
        mount_me(&server, ME).await;
        let (outcome, _) = run(&server, &disable, &mut nobody(), OutputFormat::Json).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("another object"), "{message}");
        assert!(sent_changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_delete_without_a_sign_in_name_to_type_asks_nothing_and_sends_nothing() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person["userPrincipalName"] = Value::Null;
        })
        .await;
        mount_me(&server, ME).await;
        let delete = UserChange::Delete {
            key: PERSON.into(),
            flags: ASK,
        };
        // An empty line is what Enter or the end of input gives.
        let mut typed = Typed(vec![""], Vec::new());
        let (outcome, _) = run(&server, &delete, &mut typed, OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("cannot ask for confirmation"), "{message}");
        assert!(typed.1.is_empty());
        assert!(sent_changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_preview_says_which_values_are_set_and_which_are_cleared() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        let update = |department: &str| UserChange::Update {
            key: PERSON.into(),
            properties: Properties {
                department: Some(department.into()),
                ..Properties::default()
            },
            flags: DRY,
        };
        let (outcome, set) = run(
            &server,
            &update("Finance"),
            &mut nobody(),
            OutputFormat::Table,
        )
        .await;
        outcome.unwrap();
        assert!(set.contains("department \"Finance\""), "{set}");
        let (outcome, cleared) =
            run(&server, &update(""), &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(cleared.contains("department cleared"), "{cleared}");
        let (outcome, written) = run(&server, &update(""), &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(results(&written)["values"], json!({ "department": null }));
        assert!(sent_changes(&server).await.is_empty());
    }

    #[test]
    fn a_sign_in_name_too_long_for_an_alias_is_refused_before_sign_in() {
        let long = format!("{}@example.test", "a".repeat(65));
        let create = UserChange::Create(CreateUser {
            upn: long,
            properties: Properties {
                display_name: Some("New Person".into()),
                ..Properties::default()
            },
            mail_nickname: None,
            disabled: false,
            flags: YES,
        });
        let message = create.validate().unwrap_err().to_string();
        assert!(message.contains("--mail-nickname"), "{message}");
    }

    #[tokio::test]
    async fn sessions_graph_says_it_did_not_end_are_not_reported_as_ended() {
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |_| {}).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/users/{PERSON}/revokeSignInSessions")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": false })))
            .expect(1)
            .mount(&server)
            .await;
        let revoke = UserChange::RevokeSessions {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, written) = run(&server, &revoke, &mut nobody(), OutputFormat::Json).await;
        assert!(outcome.unwrap_err().to_string().contains("did not end"));
        assert!(written.is_empty());
    }

    #[tokio::test]
    async fn an_answer_that_does_not_say_is_not_read_as_a_yes() {
        // Whether the account is synchronised: absent is not "no".
        let server = MockServer::start().await;
        mount_person(&server, PERSON, "Alex Example", |person| {
            person
                .as_object_mut()
                .unwrap()
                .remove("onPremisesSyncEnabled");
        })
        .await;
        let update = UserChange::Update {
            key: PERSON.into(),
            properties: Properties {
                department: Some("Finance".into()),
                ..Properties::default()
            },
            flags: YES,
        };
        let (outcome, _) = run(&server, &update, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("did not say"), "{error}");
        // Not even the one property a synchronised person can be given.
        let location = UserChange::Update {
            key: PERSON.into(),
            properties: Properties {
                usage_location: Some("GB".into()),
                ..Properties::default()
            },
            flags: YES,
        };
        let (outcome, _) = run(&server, &location, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert!(error.to_string().contains("did not say"), "{error}");
        assert!(sent_changes(&server).await.is_empty());

        // Whether the sessions were ended: only `true` says so.
        for answer in [json!({}), json!({ "value": null }), json!("cut")] {
            let server = MockServer::start().await;
            mount_person(&server, PERSON, "Alex Example", |_| {}).await;
            Mock::given(method("POST"))
                .and(path(format!("/v1.0/users/{PERSON}/revokeSignInSessions")))
                .respond_with(ResponseTemplate::new(200).set_body_json(answer))
                .expect(1)
                .mount(&server)
                .await;
            let revoke = UserChange::RevokeSessions {
                key: PERSON.into(),
                flags: YES,
            };
            let (outcome, written) = run(&server, &revoke, &mut nobody(), OutputFormat::Json).await;
            assert_eq!(outcome.unwrap_err().metadata().0, "WriteOutcomeUnknown");
            assert!(written.is_empty());
        }

        // An invitation without its link is not reported as sent.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/invitations"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(
                    json!({ "invitedUser": { "id": PERSON }, "inviteRedeemUrl": " " }),
                ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let invite = UserChange::Invite {
            email: "guest@example.com".into(),
            display_name: None,
            redirect_url: None,
            no_email: false,
            flags: YES,
        };
        let (outcome, written) = run(&server, &invite, &mut nobody(), OutputFormat::Json).await;
        assert_eq!(outcome.unwrap_err().metadata().0, "WriteOutcomeUnknown");
        assert!(written.is_empty());
    }

    #[tokio::test]
    async fn a_restore_confirms_the_person_it_restores_or_nothing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/directory/deletedItems/microsoft.graph.user/{PERSON}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(person_json(
                BOSS,
                "Sam Boss",
                |_| {},
            )))
            .mount(&server)
            .await;
        let restore = UserChange::Restore {
            key: PERSON.into(),
            flags: YES,
        };
        let (outcome, _) = run(&server, &restore, &mut nobody(), OutputFormat::Json).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("another object"), "{message}");
        assert!(sent_changes(&server).await.is_empty());
    }

    #[test]
    fn a_password_in_the_code_of_a_refusal_is_withheld_too() {
        let password = "Abcdefgh12345678!xyz";
        let refused = WriteOutcome::Refused(EntraError::Graph {
            status: 400,
            code: format!("Bad_{password}"),
            message: "no".into(),
        });
        let WriteOutcome::Refused(error) = without_password(refused, password) else {
            panic!("a refusal stays a refusal");
        };
        assert_eq!(error.metadata(), ("CodeWithheld", 400));
        assert!(!format!("{error:?}{error}").contains(password));
    }
}
