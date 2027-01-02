//! The `entra app` commands that change an application: its registration
//! (name, redirect addresses, secrets, certificates, owners, declared
//! permissions), its enterprise application (enabled, assignment required,
//! who is assigned) and the consent it holds. `app get` and `app deleted`,
//! which only read, live here too because they share the lookups.
//!
//! Every change follows the design in `change.rs`: one `match` in `plan`
//! turns the command and what it names into a `Step`, and the confirmation,
//! the one request and the report all come from that `Step`.

use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use clap::{Subcommand, ValueEnum};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::app::{days_until, GRANTS, READ};
use crate::change::{confirm, sent, unknown, ChangeReport, Confirm, Gate, Needs, Sent, WriteFlags};
use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, GraphClient, WriteOutcome};
use crate::group_write::resolve_target;
use crate::model::{null_to_default, wrap_text, MemberType};
use crate::output::{
    columns, sanitize, write_plain_record, write_pretty_json, write_rows, OutputFormat,
    OutputOptions,
};

/// Microsoft Graph's application id, the same in every tenant.
const GRAPH_APP_ID: &str = "00000003-0000-0000-c000-000000000000";
/// The app role id that means "assigned, with no particular role".
const DEFAULT_ACCESS: &str = "00000000-0000-0000-0000-000000000000";
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

const WRITE_REMEDY: &str = "Have an administrator grant it, then run 'entra auth refresh --apps-write'. The signed-in account must also own the application or be an Application Administrator or Cloud Application Administrator";
const CONSENT_REMEDY: &str = "Have an administrator grant it, then run 'entra auth refresh --apps-consent'. The signed-in account must also be a Cloud Application Administrator, or a Privileged Role Administrator for an application permission of Microsoft Graph";
const RESTORE_ADVICE: &str =
    "See 'entra app get' and 'entra app deleted'. Running the same command again is safe";
const OWN_ASSIGNMENT: &str = "This is the application this command signs in through: an account that is not assigned to it can then no longer use entra.";
const RERUN_SAFE: &str =
    "See the application with 'entra app get'. Running the same command again is safe";

fn write_needs(attempt: &'static str) -> Needs {
    Needs {
        attempt,
        scope: "Application.ReadWrite.All",
        remedy: WRITE_REMEDY,
    }
}

fn grant_needs(attempt: &'static str) -> Needs {
    Needs {
        attempt,
        scope: "DelegatedPermissionGrant.ReadWrite.All",
        remedy: CONSENT_REMEDY,
    }
}

fn assignment_needs(attempt: &'static str) -> Needs {
    Needs {
        attempt,
        scope: "AppRoleAssignment.ReadWrite.All",
        remedy: CONSENT_REMEDY,
    }
}

/// Which kind of client a redirect address belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum Platform {
    /// A web application with a server side.
    #[default]
    Web,
    /// A single-page application.
    Spa,
    /// A desktop, mobile or command-line client.
    Public,
}

impl Platform {
    fn key(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Spa => "spa",
            Self::Public => "publicClient",
        }
    }

    fn uris(self, registration: &Registration) -> &[String] {
        match self {
            Self::Web => &registration.web.redirect_uris,
            Self::Spa => &registration.spa.redirect_uris,
            Self::Public => &registration.public_client.redirect_uris,
        }
    }
}

const APP_HELP: &str = "The application (client) id or the object id";
const API_HELP: &str =
    "The API the permission belongs to, by application (client) id; Microsoft Graph unless given";

#[derive(Debug, Clone, Subcommand)]
pub enum AppChange {
    #[command(
        about = "Create an app registration (changes the directory)",
        long_about = "\
Create an app registration for this organisation, or with --multi-tenant \
for any organisation. It gets no secret, no permission and no enterprise \
application: add those with 'entra app add-secret', 'add-permission' and \
'create-principal'.

This changes the directory. The command shows what it is about to do and \
asks for yes; --yes skips the question and --dry-run sends nothing. The \
request is sent once and never repeated. --no-write refuses the command.

Needs Application.ReadWrite.All: sign in with 'entra auth login --directory \
--apps-write', as an Application Administrator or Cloud Application \
Administrator.",
        after_help = "\
Examples:
  entra app create --name \"Payroll export\" --dry-run
  entra app create --name \"Intranet\" --redirect-uri https://intranet.example.com/callback"
    )]
    Create {
        #[arg(long, value_name = "NAME", help = "The application's name")]
        name: String,
        #[arg(
            long = "redirect-uri",
            value_name = "URI",
            help = "A redirect address; repeat for several"
        )]
        redirect_uri: Vec<String>,
        #[arg(
            long,
            value_enum,
            default_value = "web",
            help = "The kind of client the redirect addresses are for"
        )]
        platform: Platform,
        #[arg(long, help = "Let accounts of any organisation sign in")]
        multi_tenant: bool,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Rename an app registration or change its redirect addresses (changes the directory)",
        long_about = "\
Change an app registration's name, or add and remove redirect addresses of \
one platform. The command reads the registration first and sends only what \
differs; when nothing differs it sends nothing. The same confirmation, \
--yes, --dry-run and --no-write as 'entra app create'.",
        after_help = "\
Examples:
  entra app update 00000000-0000-4000-8000-000000000000 --add-redirect-uri https://app.example.com/callback
  entra app update 00000000-0000-4000-8000-000000000000 --platform public --remove-redirect-uri http://localhost"
    )]
    Update {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(long, value_name = "NAME", help = "A new name")]
        name: Option<String>,
        #[arg(
            long = "add-redirect-uri",
            value_name = "URI",
            help = "A redirect address to add; repeat for several"
        )]
        add_redirect_uri: Vec<String>,
        #[arg(
            long = "remove-redirect-uri",
            value_name = "URI",
            help = "A redirect address to remove; repeat for several"
        )]
        remove_redirect_uri: Vec<String>,
        #[arg(
            long,
            value_enum,
            default_value = "web",
            help = "The kind of client the redirect addresses are for"
        )]
        platform: Platform,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Add a client secret and show it once (changes the directory)",
        long_about = "\
Add a client secret to an app registration. Microsoft Graph makes the \
secret and returns it once: the command writes it to standard output, as \
secretText in JSON, and never to --verbose, an error or a file. Graph never \
returns it again.

The same confirmation, --yes, --dry-run and --no-write as 'entra app \
create'. If the answer is lost, a secret may exist whose value nobody has: \
the error says how to find and remove it.",
        after_help = "\
Examples:
  entra app add-secret 00000000-0000-4000-8000-000000000000 --name \"CI pipeline\" --days 90"
    )]
    AddSecret {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(long, value_name = "NAME", help = "What the secret is for")]
        name: Option<String>,
        #[arg(
            long,
            value_name = "DAYS",
            default_value_t = 180,
            help = "How long the secret is valid, 1 to 730 days"
        )]
        days: u32,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Remove a client secret (changes the directory)",
        long_about = "\
Remove one client secret from an app registration, by the key id that \
'entra app get' and 'entra app credentials' show. Whatever signs in with \
that secret stops working at once."
    )]
    RemoveSecret {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(value_name = "KEY-ID", help = "The secret's key id")]
        key_id: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Add a certificate from a PEM file (changes the directory)",
        long_about = "\
Add a certificate to an app registration, for signing in with the matching \
private key. --file takes a PEM file that holds the certificate only. A \
file that holds a private key is refused before sign-in: the private key \
never leaves this computer.

The command reads the certificates the registration holds and sends them \
back with the new one, because Microsoft Graph replaces the whole list.",
        after_help = "\
Examples:
  entra app add-certificate 00000000-0000-4000-8000-000000000000 --file ./app-cert.pem"
    )]
    AddCertificate {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(
            long,
            value_name = "PATH",
            help = "A PEM file with the certificate only"
        )]
        file: PathBuf,
        #[arg(long, value_name = "NAME", help = "What the certificate is for")]
        name: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Remove a certificate (changes the directory)",
        long_about = "\
Remove one certificate from an app registration, by the key id that 'entra \
app get' shows. Whatever signs in with that certificate stops working at \
once."
    )]
    RemoveCertificate {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(value_name = "KEY-ID", help = "The certificate's key id")]
        key_id: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Make someone an owner of an app registration (changes the directory)",
        long_about = "\
Make a person or service principal an owner of an app registration. An \
owner can change the registration and add secrets to it."
    )]
    AddOwner {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(
            value_name = "OWNER",
            help = "A person's sign-in name, email address or object id"
        )]
        owner: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(about = "Remove an owner from an app registration (changes the directory)")]
    RemoveOwner {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(
            value_name = "OWNER",
            help = "A person's sign-in name, email address or object id"
        )]
        owner: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Delete an app registration and its enterprise application (changes the directory)",
        long_about = "\
Delete an app registration. Its enterprise application in this tenant goes \
with it, and sign-ins through it stop at once. Microsoft Entra keeps it for \
30 days, and 'entra app restore' brings it back.

The command asks you to type the application (client) id. It refuses the \
application it is itself signed in through. The same --yes, --dry-run and \
--no-write as 'entra app create'."
    )]
    Delete {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Restore a deleted app registration or enterprise application (changes the directory)",
        long_about = "\
Restore an app registration or an enterprise application deleted within \
the last 30 days, by the object id that 'entra app deleted' shows. \
Restoring a registration leaves its enterprise application deleted: the \
command names it, and a second run with that id restores it."
    )]
    Restore {
        #[arg(
            value_name = "OBJECT-ID",
            help = "The object id of the deleted registration or enterprise application"
        )]
        id: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Create the enterprise application of an application (changes the directory)",
        long_about = "\
Create the enterprise application (service principal) of an application in \
this tenant, by its application (client) id. People sign in to it, are \
assigned to it and consent is granted to it. The application may be \
registered here or in another organisation."
    )]
    CreatePrincipal {
        #[arg(value_name = "APP", help = "The application (client) id")]
        app: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Let people sign in to an enterprise application again (changes the directory)"
    )]
    Enable {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Stop sign-ins to an enterprise application (changes the directory)",
        long_about = "\
Disable an enterprise application: nobody can sign in to it and it gets no \
new tokens, while its assignments and consent stay. The command refuses the \
application it is itself signed in through."
    )]
    Disable {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Say whether only assigned people may sign in (changes the directory)",
        long_about = "\
Turn on or off the requirement that a person is assigned to the enterprise \
application before signing in to it. With --on, assign people with 'entra \
app assign' first, or nobody but those already assigned can sign in.",
        after_help = "\
Examples:
  entra app require-assignment 00000000-0000-4000-8000-000000000000 --on"
    )]
    RequireAssignment {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(
            long,
            conflicts_with = "off",
            help = "Only assigned people may sign in"
        )]
        on: bool,
        #[arg(long, help = "Everyone in the tenant may sign in")]
        off: bool,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Declare permissions an application asks for (changes the directory)",
        long_about = "\
Add permissions of an API to the list an app registration declares. \
--scope names a delegated permission and --role an application permission. \
Declaring a permission grants nothing: consent is given with 'entra app \
grant' and 'entra app grant-role'.",
        after_help = "\
Examples:
  entra app add-permission 00000000-0000-4000-8000-000000000000 --scope User.Read --scope Mail.Send"
    )]
    AddPermission {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(long, value_name = "API", help = API_HELP)]
        api: Option<String>,
        #[arg(
            long,
            value_name = "NAME",
            help = "A delegated permission; repeat for several"
        )]
        scope: Vec<String>,
        #[arg(
            long,
            value_name = "NAME",
            help = "An application permission; repeat for several"
        )]
        role: Vec<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Take permissions off the list an application declares (changes the directory)"
    )]
    RemovePermission {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(long, value_name = "API", help = API_HELP)]
        api: Option<String>,
        #[arg(
            long,
            value_name = "NAME",
            help = "A delegated permission; repeat for several"
        )]
        scope: Vec<String>,
        #[arg(
            long,
            value_name = "NAME",
            help = "An application permission; repeat for several"
        )]
        role: Vec<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Grant delegated permissions to an application (changes the directory)",
        long_about = "\
Grant an application delegated permissions of an API: administrator consent \
for everyone in the tenant, or with --user for one person. Nobody is asked \
to consent afterwards. Scopes the application already holds stay.

This changes the directory. The command shows what it is about to do and \
asks you to type the application (client) id; --yes skips the question and \
--dry-run sends nothing. The request is sent once and never repeated. \
--no-write refuses the command.

Needs DelegatedPermissionGrant.ReadWrite.All: sign in with 'entra auth \
login --directory --apps-consent', as a Cloud Application Administrator or \
Global Administrator.",
        after_help = "\
Examples:
  entra app grant 00000000-0000-4000-8000-000000000000 --scope User.Read --scope Mail.Send --dry-run"
    )]
    Grant {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(long, value_name = "API", help = API_HELP)]
        api: Option<String>,
        #[arg(
            long,
            value_name = "NAME",
            help = "A delegated permission; repeat for several"
        )]
        scope: Vec<String>,
        #[arg(
            long,
            value_name = "USER",
            help = "Consent for this person only, by sign-in name, email address or object id"
        )]
        user: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Take delegated permissions away from an application (changes the directory)",
        long_about = "\
Remove scopes from the delegated permissions an application was granted, \
for everyone or with --user for one person. --all removes the whole grant. \
The command refuses --all for the application it is itself signed in \
through."
    )]
    Revoke {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(long, value_name = "API", help = API_HELP)]
        api: Option<String>,
        #[arg(
            long,
            value_name = "NAME",
            help = "A delegated permission; repeat for several"
        )]
        scope: Vec<String>,
        #[arg(long, conflicts_with = "scope", help = "Every scope of the grant")]
        all: bool,
        #[arg(
            long,
            value_name = "USER",
            help = "The consent of this person only, by sign-in name, email address or object id"
        )]
        user: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Grant an application permission to an application (changes the directory)",
        long_about = "\
Grant an application one application permission of an API, which it then \
uses as itself with no person signed in. The command asks you to type the \
application (client) id.

Needs AppRoleAssignment.ReadWrite.All: sign in with 'entra auth login \
--directory --apps-consent'. An application permission of Microsoft Graph \
needs a Privileged Role Administrator or Global Administrator.",
        after_help = "\
Examples:
  entra app grant-role 00000000-0000-4000-8000-000000000000 User.Read.All --dry-run"
    )]
    GrantRole {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(value_name = "PERMISSION", help = "The application permission's name")]
        role: String,
        #[arg(long, value_name = "API", help = API_HELP)]
        api: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Take an application permission away from an application (changes the directory)"
    )]
    RevokeRole {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(value_name = "PERMISSION", help = "The application permission's name")]
        role: String,
        #[arg(long, value_name = "API", help = API_HELP)]
        api: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Assign a person or group to an enterprise application (changes the directory)",
        long_about = "\
Assign a person or group to an enterprise application, \
which is what lets them sign in when the application requires assignment. \
--role names one of the application's own roles; without it the principal \
gets default access, which Microsoft Graph refuses when the application \
defines roles.

Needs AppRoleAssignment.ReadWrite.All: sign in with 'entra auth login \
--directory --apps-consent'.",
        after_help = "\
Examples:
  entra app assign 00000000-0000-4000-8000-000000000000 alex@example.com"
    )]
    Assign {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(
            value_name = "PRINCIPAL",
            help = "A person's sign-in name, email address or object id; a group by object id"
        )]
        principal: String,
        #[arg(
            long,
            value_name = "ROLE",
            help = "One of the application's roles, by value, name or id"
        )]
        role: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Remove a person or group from an enterprise application (changes the directory)"
    )]
    Unassign {
        #[arg(value_name = "APP", help = APP_HELP)]
        app: String,
        #[arg(
            value_name = "PRINCIPAL",
            help = "A person's sign-in name, email address or object id; a group by object id"
        )]
        principal: String,
        #[arg(
            long,
            value_name = "ROLE",
            help = "Which role to remove, when the principal holds several"
        )]
        role: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
}

/// Refuses an application key that is not an id, before sign-in.
pub(crate) fn check_app(key: &str) -> Result<Uuid> {
    Uuid::parse_str(key.trim()).map_err(|_| {
        EntraError::message(
            "an application is named by its application (client) id or its object id, never by name, because names are not unique; find it with 'entra app list'",
        )
    })
}

fn check_key_id(key: &str) -> Result<Uuid> {
    Uuid::parse_str(key.trim()).map_err(|_| {
        EntraError::message(
            "a key id is the id 'entra app get' shows beside a secret or certificate",
        )
    })
}

fn check_api(api: Option<&str>) -> Result<Uuid> {
    let key = match api.map(str::trim) {
        None => GRAPH_APP_ID,
        Some(text) if text.eq_ignore_ascii_case("graph") => GRAPH_APP_ID,
        Some(text) => text,
    };
    Uuid::parse_str(key).map_err(|_| {
        EntraError::message(
            "--api takes the API's application (client) id, or 'graph' for Microsoft Graph",
        )
    })
}

fn check_principal(key: &str) -> Result<()> {
    let key = key.trim();
    if key.is_empty() {
        return Err(EntraError::message(
            "the person is empty; pass a sign-in name, email address or object id",
        ));
    }
    if is_name_key(key) {
        return Err(EntraError::message(format!(
            "{:?} is neither an address nor an object id. A person is named by sign-in name, email address or object id, never by name",
            sanitize(key)
        )));
    }
    odata_literal(key)?;
    Ok(())
}

fn check_text(text: &str, what: &str, limit: usize) -> Result<()> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > limit || text.chars().any(char::is_control) {
        return Err(EntraError::message(format!(
            "{what} takes 1 to {limit} characters with no control characters"
        )));
    }
    Ok(())
}

fn check_permissions(names: &[String]) -> Result<()> {
    for name in names {
        let name = name.trim();
        if name.is_empty()
            || name.len() > 256
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(EntraError::message(
                "a permission is named as the API spells it, such as User.Read, with no spaces",
            ));
        }
    }
    Ok(())
}

fn check_uris(uris: &[String]) -> Result<()> {
    for uri in uris {
        let parsed = url::Url::parse(uri.trim()).ok();
        if uri.trim().len() > 256 || !parsed.is_some_and(|url| url.fragment().is_none()) {
            return Err(EntraError::message(
                "a redirect address is an absolute address with no fragment, such as https://app.example.com/callback or http://localhost",
            ));
        }
    }
    Ok(())
}

/// Reads a PEM file that holds one certificate and nothing else, and
/// returns the certificate as Graph takes it. A private key is refused so
/// that it can never reach a request.
pub(crate) fn read_certificate(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).map_err(|error| {
        EntraError::message(format!("could not read the certificate file: {error}"))
    })?;
    if bytes.len() > MAX_CERTIFICATE_BYTES {
        return Err(EntraError::message(
            "the certificate file is larger than 64 KiB",
        ));
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Err(EntraError::message(
            "the certificate file is not PEM text. Convert a DER certificate with 'openssl x509 -inform der -in cert.der -out cert.pem'",
        ));
    };
    if text.contains("PRIVATE KEY") {
        return Err(EntraError::message(
            "the file holds a private key. Pass a file with the certificate only: the private key never leaves this computer",
        ));
    }
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let (Some(start), Some(end)) = (text.find(BEGIN), text.find(END)) else {
        return Err(EntraError::message(
            "the file holds no PEM certificate (-----BEGIN CERTIFICATE-----)",
        ));
    };
    if text.matches(BEGIN).count() != 1 || end < start {
        return Err(EntraError::message(
            "the file holds more than one certificate; pass the application's own certificate only",
        ));
    }
    let body: String = text[start + BEGIN.len()..end]
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let engine = base64::engine::general_purpose::STANDARD;
    match engine.decode(&body) {
        Ok(der) if der.first() == Some(&0x30) => Ok(engine.encode(der)),
        _ => Err(EntraError::message(
            "the certificate in the file is not valid PEM",
        )),
    }
}

impl AppChange {
    /// The command's name, what it does to the tenant and its flags.
    fn parts(&self) -> (&'static str, &'static str, WriteFlags) {
        match self {
            Self::Create { flags, .. } => ("app create", "creates an app registration", *flags),
            Self::Update { flags, .. } => ("app update", "changes an app registration", *flags),
            Self::AddSecret { flags, .. } => ("app add-secret", "adds a client secret", *flags),
            Self::RemoveSecret { flags, .. } => {
                ("app remove-secret", "removes a client secret", *flags)
            }
            Self::AddCertificate { flags, .. } => {
                ("app add-certificate", "adds a certificate", *flags)
            }
            Self::RemoveCertificate { flags, .. } => {
                ("app remove-certificate", "removes a certificate", *flags)
            }
            Self::AddOwner { flags, .. } => ("app add-owner", "adds an owner", *flags),
            Self::RemoveOwner { flags, .. } => ("app remove-owner", "removes an owner", *flags),
            Self::Delete { flags, .. } => ("app delete", "deletes an app registration", *flags),
            Self::Restore { flags, .. } => ("app restore", "restores an app registration", *flags),
            Self::CreatePrincipal { flags, .. } => (
                "app create-principal",
                "creates an enterprise application",
                *flags,
            ),
            Self::Enable { flags, .. } => {
                ("app enable", "enables an enterprise application", *flags)
            }
            Self::Disable { flags, .. } => {
                ("app disable", "disables an enterprise application", *flags)
            }
            Self::RequireAssignment { flags, .. } => (
                "app require-assignment",
                "changes who may sign in to an enterprise application",
                *flags,
            ),
            Self::AddPermission { flags, .. } => (
                "app add-permission",
                "changes the permissions an application declares",
                *flags,
            ),
            Self::RemovePermission { flags, .. } => (
                "app remove-permission",
                "changes the permissions an application declares",
                *flags,
            ),
            Self::Grant { flags, .. } => ("app grant", "grants delegated permissions", *flags),
            Self::Revoke { flags, .. } => {
                ("app revoke", "takes delegated permissions away", *flags)
            }
            Self::GrantRole { flags, .. } => {
                ("app grant-role", "grants an application permission", *flags)
            }
            Self::RevokeRole { flags, .. } => (
                "app revoke-role",
                "takes an application permission away",
                *flags,
            ),
            Self::Assign { flags, .. } => (
                "app assign",
                "assigns a principal to an application",
                *flags,
            ),
            Self::Unassign { flags, .. } => (
                "app unassign",
                "removes a principal from an application",
                *flags,
            ),
        }
    }

    pub fn gate(&self) -> Gate {
        let (command, effect, flags) = self.parts();
        Gate {
            command,
            effect,
            flags,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Create {
                name, redirect_uri, ..
            } => {
                check_text(name, "--name", 120)?;
                check_uris(redirect_uri)
            }
            Self::Update {
                app,
                name,
                add_redirect_uri,
                remove_redirect_uri,
                ..
            } => {
                check_app(app)?;
                if name.is_none() && add_redirect_uri.is_empty() && remove_redirect_uri.is_empty() {
                    return Err(EntraError::message(
                        "nothing to change; pass --name, --add-redirect-uri or --remove-redirect-uri",
                    ));
                }
                if let Some(name) = name {
                    check_text(name, "--name", 120)?;
                }
                check_uris(add_redirect_uri)?;
                check_uris(remove_redirect_uri)?;
                if add_redirect_uri
                    .iter()
                    .any(|uri| remove_redirect_uri.iter().any(|other| other.trim() == uri.trim()))
                {
                    return Err(EntraError::message(
                        "the same redirect address is both added and removed",
                    ));
                }
                Ok(())
            }
            Self::AddSecret {
                app, name, days, ..
            } => {
                check_app(app)?;
                if let Some(name) = name {
                    check_text(name, "--name", 120)?;
                }
                if !(1..=730).contains(days) {
                    return Err(EntraError::message("--days takes 1 to 730"));
                }
                Ok(())
            }
            Self::RemoveSecret { app, key_id, .. } | Self::RemoveCertificate { app, key_id, .. } => {
                check_app(app)?;
                check_key_id(key_id).map(|_| ())
            }
            Self::AddCertificate {
                app, file, name, ..
            } => {
                check_app(app)?;
                if let Some(name) = name {
                    check_text(name, "--name", 120)?;
                }
                read_certificate(file).map(|_| ())
            }
            Self::AddOwner { app, owner, .. } | Self::RemoveOwner { app, owner, .. } => {
                check_app(app)?;
                check_principal(owner)
            }
            Self::Delete { app, .. }
            | Self::CreatePrincipal { app, .. }
            | Self::Enable { app, .. }
            | Self::Disable { app, .. } => check_app(app).map(|_| ()),
            Self::Restore { id, .. } => Uuid::parse_str(id.trim()).map(|_| ()).map_err(|_| {
                EntraError::message(
                    "a deleted application is named by its object id; list them with 'entra app deleted'",
                )
            }),
            Self::RequireAssignment { app, on, off, .. } => {
                check_app(app)?;
                if on == off {
                    return Err(EntraError::message("pass --on or --off"));
                }
                Ok(())
            }
            Self::AddPermission {
                app,
                api,
                scope,
                role,
                ..
            }
            | Self::RemovePermission {
                app,
                api,
                scope,
                role,
                ..
            } => {
                check_app(app)?;
                check_api(api.as_deref())?;
                if scope.is_empty() && role.is_empty() {
                    return Err(EntraError::message(
                        "name a permission with --scope (delegated) or --role (application)",
                    ));
                }
                check_permissions(scope)?;
                check_permissions(role)
            }
            Self::Grant {
                app,
                api,
                scope,
                user,
                ..
            } => {
                check_app(app)?;
                check_api(api.as_deref())?;
                if scope.is_empty() {
                    return Err(EntraError::message(
                        "name the delegated permissions to grant with --scope",
                    ));
                }
                check_permissions(scope)?;
                user.as_deref().map_or(Ok(()), check_principal)
            }
            Self::Revoke {
                app,
                api,
                scope,
                all,
                user,
                ..
            } => {
                check_app(app)?;
                check_api(api.as_deref())?;
                if scope.is_empty() && !all {
                    return Err(EntraError::message(
                        "name the delegated permissions to take away with --scope, or pass --all",
                    ));
                }
                check_permissions(scope)?;
                user.as_deref().map_or(Ok(()), check_principal)
            }
            Self::GrantRole { app, role, api, .. } | Self::RevokeRole { app, role, api, .. } => {
                check_app(app)?;
                check_api(api.as_deref())?;
                check_permissions(std::slice::from_ref(role))
            }
            Self::Assign {
                app,
                principal,
                role,
                ..
            }
            | Self::Unassign {
                app,
                principal,
                role,
                ..
            } => {
                check_app(app)?;
                check_principal(principal)?;
                role.as_deref()
                    .map_or(Ok(()), |role| check_text(role, "--role", 256))
            }
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Uris {
    #[serde(default, deserialize_with = "null_to_default")]
    redirect_uris: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registration {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    app_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
    #[serde(default, deserialize_with = "null_to_default")]
    sign_in_audience: String,
    #[serde(default, deserialize_with = "null_to_default")]
    created_date_time: String,
    #[serde(default, deserialize_with = "null_to_default")]
    deleted_date_time: String,
    #[serde(default, deserialize_with = "null_to_default")]
    web: Uris,
    #[serde(default, deserialize_with = "null_to_default")]
    spa: Uris,
    #[serde(default, deserialize_with = "null_to_default")]
    public_client: Uris,
    #[serde(default, deserialize_with = "null_to_default")]
    password_credentials: Vec<Value>,
    #[serde(default, deserialize_with = "null_to_default")]
    key_credentials: Vec<Value>,
    #[serde(default, deserialize_with = "null_to_default")]
    required_resource_access: Vec<Value>,
    /// The lists a PATCH replaces whole that Graph's answer did not hold.
    #[serde(skip)]
    unread: Vec<&'static str>,
}

impl Registration {
    /// Reads a registration from Graph's answer, noting which of the lists
    /// that a PATCH replaces whole were absent from it.
    fn from_answer(answer: Value) -> Result<Self> {
        let uris = |platform: &str| {
            answer
                .get(platform)
                .and_then(|platform| platform.get("redirectUris"))
                .is_some_and(Value::is_array)
        };
        let mut unread = Vec::new();
        if !answer
            .get("requiredResourceAccess")
            .is_some_and(Value::is_array)
        {
            unread.push("requiredResourceAccess");
        }
        for platform in ["web", "spa", "publicClient"] {
            if !uris(platform) {
                unread.push(platform);
            }
        }
        let mut registration: Self = serde_json::from_value(answer)?;
        registration.unread = unread;
        Ok(registration)
    }

    /// Refuses when the list a command is about to send back changed was
    /// not in Graph's answer.
    fn was_read(&self, property: &str, what: &str) -> Result<()> {
        if self.unread.contains(&property) {
            return Err(not_read(what));
        }
        Ok(())
    }
}

/// One delegated or application permission an API offers, or one role an
/// application defines.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Permission {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    value: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
}

impl Permission {
    /// What a sentence calls it. An application can define a role with no
    /// value, so the display name and then the id stand in.
    fn label(&self) -> String {
        [&self.value, &self.display_name, &self.id]
            .into_iter()
            .map(|text| sanitize(text))
            .find(|text| !text.trim().is_empty())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Principal {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    app_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
    #[serde(default)]
    account_enabled: Option<bool>,
    #[serde(default)]
    app_role_assignment_required: Option<bool>,
    #[serde(default, deserialize_with = "null_to_default")]
    app_roles: Vec<Permission>,
    #[serde(default, deserialize_with = "null_to_default")]
    oauth2_permission_scopes: Vec<Permission>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantRecord {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    client_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    resource_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    consent_type: String,
    #[serde(default, deserialize_with = "null_to_default")]
    principal_id: String,
    /// `None` when Graph left the scopes out: not the same as none held.
    #[serde(default)]
    scope: Option<String>,
}

impl GrantRecord {
    /// The scopes the grant holds. A grant returned without them cannot
    /// be changed: the new list would replace scopes nobody read.
    fn scopes(&self) -> Result<Vec<String>> {
        match &self.scope {
            Some(scope) => Ok(scope.split_whitespace().map(str::to_owned).collect()),
            None => Err(EntraError::message(
                "Graph returned the delegated permission grant without its scopes, so it cannot be changed without losing what it holds. Nothing was sent",
            )),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Assigned {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    principal_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    resource_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    app_role_id: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Owner {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
    #[serde(default, deserialize_with = "null_to_default")]
    user_principal_name: String,
}

const REGISTRATION: &str = "id,appId,displayName,signInAudience,createdDateTime,web,spa,publicClient,passwordCredentials,keyCredentials,requiredResourceAccess";
const PRINCIPAL: &str =
    "id,appId,displayName,accountEnabled,appRoleAssignmentRequired,appRoles,oauth2PermissionScopes";

fn optional<T>(found: Result<T>) -> Result<Option<T>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

fn object_id(text: &str) -> Result<Uuid> {
    Uuid::parse_str(text.trim())
        .map_err(|_| EntraError::message("Graph returned an object without a usable id"))
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or_default()
}

/// A read by id or by application id must answer with that application:
/// the confirmation shows the answer, and the request goes to its id.
fn another_object() -> EntraError {
    EntraError::message(
        "Graph answered the read of this application with another object, or with one that lacks its object id or application id",
    )
}

/// The one row a filter on the application id may return. A row for
/// another application, or a second row, proves nothing about this one.
fn only_this_app<T>(
    found: Vec<T>,
    app_id: Uuid,
    app_id_of: impl Fn(&T) -> &str,
) -> Result<Option<T>> {
    let asked = app_id.to_string();
    if found
        .iter()
        .any(|row| !app_id_of(row).trim().eq_ignore_ascii_case(&asked))
    {
        return Err(another_object());
    }
    if found.len() > 1 {
        return Err(EntraError::message(format!(
            "more than one object has the application id {app_id}; name the one you mean by its object id"
        )));
    }
    Ok(found.into_iter().next())
}

async fn registration_by_id(graph: &GraphClient, id: Uuid) -> Result<Option<Registration>> {
    let route = ["applications", &id.to_string()];
    let found: Option<Value> = optional(
        graph
            .read_one(&route, &[("$select", REGISTRATION)], READ)
            .await,
    )?;
    let Some(found) = found else {
        return Ok(None);
    };
    let found = Registration::from_answer(found)?;
    // The application id is what the commands compare with the application
    // this tool signs in through, so an answer without it protects nothing.
    if !found.id.trim().eq_ignore_ascii_case(&id.to_string()) || object_id(&found.app_id).is_err() {
        return Err(another_object());
    }
    Ok(Some(found))
}

/// The app registration an id means: its object id, or its application
/// (client) id. `None` when this tenant holds no such registration.
async fn registration(graph: &GraphClient, key: Uuid) -> Result<Option<Registration>> {
    if let Some(found) = registration_by_id(graph, key).await? {
        return Ok(Some(found));
    }
    let filter = format!("appId eq '{key}'");
    let found: Vec<Value> = graph
        .read_list(
            &["applications"],
            &[("$select", REGISTRATION), ("$filter", &filter)],
            Some(2),
            READ,
        )
        .await?;
    let found = found
        .into_iter()
        .map(Registration::from_answer)
        .collect::<Result<Vec<_>>>()?;
    only_this_app(found, key, |row| &row.app_id)
}

async fn principal_by_id(graph: &GraphClient, id: Uuid) -> Result<Option<Principal>> {
    let route = ["servicePrincipals", &id.to_string()];
    let found: Option<Principal> = optional(
        graph
            .read_one(&route, &[("$select", PRINCIPAL)], READ)
            .await,
    )?;
    match found {
        Some(found)
            if !found.id.trim().eq_ignore_ascii_case(&id.to_string())
                || object_id(&found.app_id).is_err() =>
        {
            Err(another_object())
        }
        found => Ok(found),
    }
}

async fn principal_by_app_id(graph: &GraphClient, app_id: Uuid) -> Result<Option<Principal>> {
    let filter = format!("appId eq '{app_id}'");
    let found: Vec<Principal> = graph
        .read_list(
            &["servicePrincipals"],
            &[("$select", PRINCIPAL), ("$filter", &filter)],
            Some(2),
            READ,
        )
        .await?;
    only_this_app(found, app_id, |row| &row.app_id)
}

/// The enterprise application an id means: its object id, or the
/// application (client) id it was made from.
async fn principal(graph: &GraphClient, key: Uuid) -> Result<Option<Principal>> {
    match principal_by_id(graph, key).await? {
        Some(found) => Ok(Some(found)),
        None => principal_by_app_id(graph, key).await,
    }
}

fn no_application(key: Uuid) -> EntraError {
    EntraError::message(format!(
        "no application has the application id or object id {key}; list them with 'entra app list'"
    ))
}

/// The registration a command changes. An enterprise application whose
/// registration belongs to another organisation has none here.
async fn need_registration(graph: &GraphClient, key: Uuid) -> Result<Registration> {
    if let Some(found) = registration(graph, key).await? {
        return Ok(found);
    }
    let Some(principal) = principal(graph, key).await? else {
        return Err(no_application(key));
    };
    match registration(graph, object_id(&principal.app_id)?).await? {
        Some(found) => Ok(found),
        None => Err(EntraError::NotWritable {
            name: principal.display_name,
            id: principal.app_id,
            reason: "it is an enterprise application whose registration belongs to another organisation, and this command changes a registration",
        }),
    }
}

/// The enterprise application a command changes or grants to.
async fn need_principal(graph: &GraphClient, key: Uuid) -> Result<Principal> {
    if let Some(found) = principal(graph, key).await? {
        return Ok(found);
    }
    let Some(registration) = registration(graph, key).await? else {
        return Err(no_application(key));
    };
    let app_id = object_id(&registration.app_id)?;
    principal_by_app_id(graph, app_id).await?.ok_or_else(|| {
        EntraError::message(format!(
            "the application {app_id} has no enterprise application in this tenant; create it with 'entra app create-principal {app_id}'"
        ))
    })
}

async fn api_principal(graph: &GraphClient, api: Option<&str>) -> Result<Principal> {
    let key = check_api(api)?;
    principal(graph, key).await?.ok_or_else(|| {
        EntraError::message(format!(
            "the API {key} has no service principal in this tenant"
        ))
    })
}

fn not_its_assignments() -> EntraError {
    EntraError::message(
        "Graph answered the read of this application's role assignments with an assignment of another application, or one that does not name its application. Nothing was sent",
    )
}

fn find_permission<'a>(
    offered: &'a [Permission],
    name: &str,
    kind: &str,
    api: &Principal,
) -> Result<&'a Permission> {
    let wanted = name.trim();
    // An id names one permission. A name is taken only when one permission
    // has it: of two that differ in case, neither is chosen.
    let by_id: Vec<&Permission> = offered
        .iter()
        .filter(|permission| permission.id.eq_ignore_ascii_case(wanted))
        .collect();
    let found = if by_id.is_empty() {
        offered
            .iter()
            .filter(|permission| {
                !permission.value.is_empty() && permission.value.eq_ignore_ascii_case(wanted)
            })
            .collect()
    } else {
        by_id
    };
    if found.len() > 1 {
        return Err(EntraError::message(format!(
            "the API {} offers more than one {kind} named {:?}; pass the permission's id",
            sanitize(&api.app_id),
            sanitize(wanted)
        )));
    }
    found.into_iter().next().ok_or_else(|| {
        EntraError::message(format!(
            "the API {} offers no {kind} named {:?}",
            sanitize(&api.app_id),
            sanitize(wanted)
        ))
    })
}

/// The one role of an application that `wanted` means: by id, else by its
/// value, else by a display name that only one role has. Several roles may
/// share a display name, and picking the first would assign another role
/// than the one meant.
fn find_role<'a>(application: &'a Principal, wanted: &str) -> Result<&'a Permission> {
    let wanted = wanted.trim();
    let roles = &application.app_roles;
    let by = |matches: &dyn Fn(&Permission) -> bool| -> Vec<&'a Permission> {
        roles.iter().filter(|role| matches(role)).collect()
    };
    let found = [
        by(&|role| role.id.eq_ignore_ascii_case(wanted)),
        by(&|role| !role.value.is_empty() && role.value.eq_ignore_ascii_case(wanted)),
        by(&|role| role.display_name.eq_ignore_ascii_case(wanted)),
    ]
    .into_iter()
    .find(|matches| !matches.is_empty())
    .unwrap_or_default();
    match found.as_slice() {
        [role] => Ok(role),
        [] => Err(EntraError::message(format!(
            "the application {} defines no role named {:?}",
            sanitize(&application.app_id),
            sanitize(wanted)
        ))),
        _ => Err(EntraError::message(format!(
            "the application {} defines more than one role named {:?}; pass the role's value or id",
            sanitize(&application.app_id),
            sanitize(wanted)
        ))),
    }
}

/// Texts as a confirmation or a sentence shows them: sanitised, quoted
/// and separated by commas.
fn listed(texts: &[String]) -> String {
    texts
        .iter()
        .map(|text| format!("{:?}", sanitize(text)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn label(name: &str, app_id: &str) -> String {
    let (name, app_id) = (sanitize(name), sanitize(app_id));
    if name.is_empty() {
        format!("application {app_id}")
    } else {
        format!("{name} (application {app_id})")
    }
}

fn registration_report(action: &'static str, registration: &Registration) -> ChangeReport {
    ChangeReport::new(action)
        .field("id", registration.id.clone())
        .field("appId", registration.app_id.clone())
        .text("displayName", &registration.display_name)
}

fn principal_report(action: &'static str, principal: &Principal) -> ChangeReport {
    ChangeReport::new(action)
        .field("servicePrincipalId", principal.id.clone())
        .field("appId", principal.app_id.clone())
        .text("displayName", &principal.display_name)
}

/// The one request a command sends.
#[derive(Debug, Clone, PartialEq)]
enum Request {
    Create(Value),
    Update(Uuid, Map<String, Value>),
    AddSecret(Uuid, Value),
    RemoveSecret(Uuid, Uuid),
    AddOwner(Uuid, Uuid),
    RemoveOwner(Uuid, Uuid),
    Delete(Uuid),
    /// A deleted registration, or with `true` a deleted enterprise
    /// application.
    Restore(Uuid, bool),
    CreatePrincipal(Value),
    UpdatePrincipal(Uuid, Map<String, Value>),
    AddAssignment(Uuid, Value),
    RemoveAssignment(Uuid, String),
    CreateGrant(Value),
    UpdateGrant(String, Value),
    DeleteGrant(String),
}

async fn send(graph: &GraphClient, request: &Request) -> WriteOutcome {
    match request {
        Request::Create(body) => graph.create_application(body).await,
        Request::Update(id, properties) => graph.update_application(*id, properties).await,
        Request::AddSecret(id, body) => graph.add_application_secret(*id, body).await,
        Request::RemoveSecret(id, key) => graph.remove_application_secret(*id, *key).await,
        Request::AddOwner(id, owner) => graph.add_application_owner(*id, *owner).await,
        Request::RemoveOwner(id, owner) => graph.remove_application_owner(*id, *owner).await,
        Request::Delete(id) => graph.delete_application(*id).await,
        Request::Restore(id, _) => graph.restore_deleted(*id).await,
        Request::CreatePrincipal(body) => graph.create_service_principal(body).await,
        Request::UpdatePrincipal(id, properties) => {
            graph.update_service_principal(*id, properties).await
        }
        Request::AddAssignment(resource, body) => {
            graph.add_app_role_assignment(*resource, body).await
        }
        Request::RemoveAssignment(resource, id) => {
            graph.remove_app_role_assignment(*resource, id).await
        }
        Request::CreateGrant(body) => graph.create_permission_grant(body).await,
        Request::UpdateGrant(id, body) => graph.update_permission_grant(id, body).await,
        Request::DeleteGrant(id) => graph.delete_permission_grant(id).await,
    }
}

/// Whether one read shows that a request with a lost answer took effect.
/// Only an object read by id is asked, because that read does not lag.
async fn settled(graph: &GraphClient, request: &Request) -> bool {
    match request {
        Request::Delete(id) => matches!(registration_by_id(graph, *id).await, Ok(None)),
        Request::Restore(id, false) => {
            matches!(registration_by_id(graph, *id).await, Ok(Some(_)))
        }
        Request::Restore(id, true) => matches!(principal_by_id(graph, *id).await, Ok(Some(_))),
        Request::UpdatePrincipal(id, properties) => {
            let Ok(Some(now)) = principal_by_id(graph, *id).await else {
                return false;
            };
            properties.iter().all(|(name, value)| match name.as_str() {
                "accountEnabled" => now.account_enabled == value.as_bool(),
                "appRoleAssignmentRequired" => now.app_role_assignment_required == value.as_bool(),
                _ => false,
            })
        }
        _ => false,
    }
}

/// Moves what Graph answered into the report, and returns the lines the
/// table adds. An answer without what the command exists to return is an
/// unknown outcome.
fn absorb(
    request: &Request,
    answer: &Value,
    report: &mut ChangeReport,
) -> std::result::Result<String, &'static str> {
    match request {
        Request::Create(_) => {
            let (id, app_id) = (text(answer, "id"), text(answer, "appId"));
            if app_id.is_empty() || id.is_empty() {
                return Err("Graph answered without the new application's ids");
            }
            report.set("id", id);
            report.set("appId", app_id);
            let (id, app_id) = (sanitize(id), sanitize(app_id));
            Ok(format!(
                "\nApplication (client) id: {app_id}\nObject id: {id}\nIt has no enterprise application yet: 'entra app create-principal {app_id}' creates one."
            ))
        }
        Request::AddSecret(..) => {
            let secret = text(answer, "secretText");
            if secret.is_empty() {
                return Err("Graph answered without the secret");
            }
            let (key_id, end) = (text(answer, "keyId"), text(answer, "endDateTime"));
            report.set("keyId", key_id);
            report.set("endDateTime", end);
            report.set("secretText", secret);
            Ok(format!(
                "\nSecret: {}\nKey id: {}\nExpires: {}\nThe secret is shown once; Microsoft Graph never returns it again.",
                sanitize(secret),
                sanitize(key_id),
                sanitize(end)
            ))
        }
        Request::CreatePrincipal(_) => {
            let id = text(answer, "id");
            if id.is_empty() {
                return Err("Graph answered without the new enterprise application's id");
            }
            report.set("servicePrincipalId", id);
            Ok(String::new())
        }
        _ => Ok(String::new()),
    }
}

/// Everything a change needs once it has been read and checked.
#[derive(Debug)]
struct Step {
    report: ChangeReport,
    /// Completes "About to" and "Would".
    plan: String,
    note: String,
    /// What a person types to confirm, and how the question names it.
    word: String,
    word_is: &'static str,
    needs: Needs,
    request: Request,
    /// The change by object ids only, for an unknown outcome.
    ids: String,
    advice: &'static str,
    outcome: &'static str,
    done: String,
}

impl Step {
    fn new(
        report: ChangeReport,
        plan: String,
        needs: Needs,
        request: Request,
        ids: String,
        outcome: &'static str,
        done: String,
    ) -> Self {
        Self {
            report,
            plan,
            note: String::new(),
            word: "yes".to_owned(),
            word_is: "yes",
            needs,
            request,
            ids,
            advice: RERUN_SAFE,
            outcome,
            done,
        }
    }

    fn note(mut self, note: &str) -> Self {
        self.note = note.to_owned();
        self
    }

    fn typing(mut self, word: &str, word_is: &'static str) -> Self {
        self.word = word.trim().to_owned();
        self.word_is = word_is;
        self
    }

    fn advice(mut self, advice: &'static str) -> Self {
        self.advice = advice;
        self
    }
}

#[derive(Debug)]
enum Planned {
    /// The directory already is as asked: the report and its sentence.
    Unchanged(ChangeReport, String),
    Step(Box<Step>),
}

fn same(mut report: ChangeReport, sentence: String) -> Result<Planned> {
    report.set("outcome", "unchanged");
    Ok(Planned::Unchanged(
        report,
        format!("{sentence} Nothing was sent."),
    ))
}

fn step(step: Step) -> Result<Planned> {
    Ok(Planned::Step(Box::new(step)))
}

fn own_application(name: &str, app_id: &str, reason: &'static str) -> EntraError {
    EntraError::NotWritable {
        name: name.to_owned(),
        id: app_id.to_owned(),
        reason,
    }
}

/// Graph replaces a whole list on a PATCH, so a command that sends one back
/// changed must have read it. A list Graph left out is not an empty list.
fn not_read(what: &str) -> EntraError {
    EntraError::message(format!(
        "Graph returned the application without its {what}, so the list cannot be sent back changed without losing what it holds. Nothing was sent"
    ))
}

/// The certificates a registration holds, with their public keys, which
/// Graph returns only when `keyCredentials` alone is selected for one
/// object.
async fn certificates(graph: &GraphClient, id: Uuid) -> Result<Vec<Value>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Keys {
        #[serde(default)]
        key_credentials: Option<Vec<Value>>,
    }
    let route = ["applications", &id.to_string()];
    let keys: Keys = graph
        .read_one(&route, &[("$select", "keyCredentials")], READ)
        .await?;
    // Graph replaces the whole list, so a list that did not come back must
    // not be read as an empty one.
    let Some(held) = keys.key_credentials else {
        return Err(not_read("certificates"));
    };
    Ok(held
        .into_iter()
        .map(|mut credential| {
            // A null sent back would read as a request to clear the field.
            if let Some(fields) = credential.as_object_mut() {
                fields.retain(|_, value| !value.is_null());
            }
            credential
        })
        .collect())
}

/// Refuses to send back a list of certificates when one of them came
/// without its public key: Graph replaces the whole list, so an entry sent
/// without `key` would be refused or, worse, lose its key.
fn with_keys(held: &[Value]) -> Result<()> {
    if held
        .iter()
        .all(|credential| !text(credential, "key").is_empty())
    {
        return Ok(());
    }
    Err(EntraError::message(
        "Graph returned a certificate the application holds without its public key, so the list cannot be sent back unchanged. Nothing was sent; change the certificates in the Entra admin centre",
    ))
}

/// The SHA-256 fingerprint of a certificate given as base64 DER, in the
/// upper-case hexadecimal that `openssl x509 -fingerprint -sha256` prints
/// without its colons, so the operator can compare the two.
fn fingerprint(certificate: &str) -> Result<String> {
    use base64::Engine;
    use sha2::Digest;
    let der = base64::engine::general_purpose::STANDARD
        .decode(certificate)
        .map_err(|_| EntraError::message("the certificate is not valid base64"))?;
    Ok(sha2::Sha256::digest(&der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect())
}

/// The delegated permission grant of one client on one API, for everyone
/// (`user` is `None`) or for one person.
async fn grant_of(
    graph: &GraphClient,
    client: &Principal,
    api: &Principal,
    user: Option<Uuid>,
) -> Result<Option<GrantRecord>> {
    let client_id = object_id(&client.id)?;
    let filter = format!("clientId eq '{client_id}'");
    let grants: Vec<GrantRecord> = graph
        .read_list(
            &["oauth2PermissionGrants"],
            &[("$filter", &filter), ("$top", "999")],
            None,
            GRANTS,
        )
        .await?;
    // The request goes to the grant's own id, so a grant of another client
    // in the answer, which a filter that was not applied would return,
    // must never be the one that is changed.
    if grants
        .iter()
        .any(|grant| !grant.client_id.eq_ignore_ascii_case(&client.id))
    {
        return Err(EntraError::message(
            "Graph answered the read of this application's delegated permission grants with a grant of another application, or one that does not name its application. Nothing was sent",
        ));
    }
    let mut matching = grants.into_iter().filter(|grant| {
        grant.resource_id.eq_ignore_ascii_case(&api.id)
            && match user {
                None => grant.consent_type.eq_ignore_ascii_case("AllPrincipals"),
                Some(user) => {
                    grant.consent_type.eq_ignore_ascii_case("Principal")
                        && grant.principal_id.eq_ignore_ascii_case(&user.to_string())
                }
            }
    });
    let found = matching.next();
    if matching.next().is_some() {
        return Err(EntraError::message(
            "Graph returned more than one delegated permission grant of this application for the same API and the same people, so it is not clear which to change. Nothing was sent",
        ));
    }
    Ok(found)
}

async fn person(graph: &GraphClient, key: &str) -> Result<crate::group_write::Target> {
    let target = resolve_target(graph, key).await?;
    if target.member_type != MemberType::User {
        return Err(EntraError::NotWritable {
            name: target.display_name,
            id: target.id.to_string(),
            reason: "consent for one principal is given for a person, and this is not a person",
        });
    }
    Ok(target)
}

fn has(list: &[String], name: &str) -> bool {
    list.iter().any(|held| held.eq_ignore_ascii_case(name))
}

/// The changed list of declared permissions, or `None` when it would not
/// differ. `wanted` holds each permission's id and its Graph type.
fn declared(
    current: &[Value],
    api_app_id: &str,
    wanted: &[(String, &'static str)],
    add: bool,
) -> Option<Vec<Value>> {
    let mut list = current.to_vec();
    let position = list
        .iter()
        .position(|entry| text(entry, "resourceAppId").eq_ignore_ascii_case(api_app_id));
    let mut access: Vec<Value> = position
        .and_then(|at| {
            list[at]
                .get("resourceAccess")
                .and_then(Value::as_array)
                .cloned()
        })
        .unwrap_or_default();
    let before = access.len();
    let names = |entry: &Value, id: &str, kind: &str| {
        text(entry, "id").eq_ignore_ascii_case(id) && text(entry, "type").eq_ignore_ascii_case(kind)
    };
    if add {
        for (id, kind) in wanted {
            if !access.iter().any(|entry| names(entry, id, kind)) {
                access.push(json!({ "id": id, "type": kind }));
            }
        }
    } else {
        access.retain(|entry| !wanted.iter().any(|(id, kind)| names(entry, id, kind)));
    }
    if access.len() == before {
        return None;
    }
    match (position, access.is_empty()) {
        (Some(at), true) => {
            list.remove(at);
        }
        (Some(at), false) => list[at]["resourceAccess"] = Value::Array(access),
        (None, _) => list.push(json!({ "resourceAppId": api_app_id, "resourceAccess": access })),
    }
    Some(list)
}

/// Reads what the command names and turns it into the one step to take.
#[allow(clippy::too_many_lines)]
async fn plan(graph: &GraphClient, command: &AppChange, now: Timestamp) -> Result<Planned> {
    match command {
        AppChange::Create {
            name,
            redirect_uri,
            platform,
            multi_tenant,
            ..
        } => {
            let name = name.trim();
            let audience = if *multi_tenant {
                "AzureADMultipleOrgs"
            } else {
                "AzureADMyOrg"
            };
            let mut body = json!({ "displayName": name, "signInAudience": audience });
            let uris: Vec<String> = redirect_uri
                .iter()
                .map(|uri| uri.trim().to_owned())
                .collect();
            if !uris.is_empty() {
                body[platform.key()] = json!({ "redirectUris": uris });
            }
            let mut report = ChangeReport::new("app-create")
                .field("displayName", name)
                .field("signInAudience", audience);
            let shown = sanitize(name);
            let mut redirects = String::new();
            if !uris.is_empty() {
                report = report
                    .field("platform", platform.key())
                    .field("redirectUris", uris.clone());
                redirects = format!(
                    ", with the {} redirect address(es) {}",
                    platform.key(),
                    listed(&uris)
                );
            }
            step(
                Step::new(
                    report,
                    format!(
                        "create the app registration {shown:?} for accounts of {}{redirects}",
                        if *multi_tenant {
                            "any organisation"
                        } else {
                            "this organisation only"
                        }
                    ),
                    write_needs("create an app registration"),
                    Request::Create(body),
                    "create an app registration".to_owned(),
                    "created",
                    format!("Created the app registration {shown}."),
                )
                .advice("Look for it with 'entra app list' before running the command again: a second run creates a second registration"),
            )
        }
        AppChange::Update {
            app,
            name,
            add_redirect_uri,
            remove_redirect_uri,
            platform,
            ..
        } => {
            let registration = need_registration(graph, check_app(app)?).await?;
            let id = object_id(&registration.id)?;
            let mut properties = Map::new();
            let mut what = Vec::new();
            if let Some(name) = name.as_deref().map(str::trim) {
                if name != registration.display_name {
                    properties.insert("displayName".to_owned(), json!(name));
                    what.push(format!("rename it to {:?}", sanitize(name)));
                }
            }
            // A rename alone sends no list back, so it needs none read.
            if !add_redirect_uri.is_empty() || !remove_redirect_uri.is_empty() {
                registration.was_read(platform.key(), "redirect addresses")?;
            }
            let current = platform.uris(&registration);
            let wanted_gone: Vec<&str> = remove_redirect_uri.iter().map(|uri| uri.trim()).collect();
            let (removed, mut uris): (Vec<String>, Vec<String>) = current
                .iter()
                .cloned()
                .partition(|uri| wanted_gone.contains(&uri.as_str()));
            // Asked to be removed, and not there: said, so that a mistyped
            // address is not taken for one that was removed.
            let not_found: Vec<String> = wanted_gone
                .iter()
                .filter(|gone| !current.iter().any(|uri| uri == *gone))
                .map(|gone| (*gone).to_owned())
                .collect();
            let mut added = Vec::new();
            for uri in add_redirect_uri.iter().map(|uri| uri.trim()) {
                if !uris.iter().any(|held| held == uri) {
                    uris.push(uri.to_owned());
                    added.push(uri.to_owned());
                }
            }
            let mut report = registration_report("app-update", &registration);
            if !not_found.is_empty() {
                report = report.field("notFound", not_found.clone());
            }
            if !added.is_empty() || !removed.is_empty() {
                let mut parts = Vec::new();
                if !added.is_empty() {
                    parts.push(format!("add {}", listed(&added)));
                }
                if !removed.is_empty() {
                    parts.push(format!("remove {}", listed(&removed)));
                }
                what.push(format!(
                    "{} as redirect address(es) of the {} platform",
                    parts.join(" and "),
                    platform.key()
                ));
                report = report
                    .field("platform", platform.key())
                    .field("added", added.clone())
                    .texts("removed", removed.clone())
                    .texts("redirectUris", uris.clone());
                properties.insert(platform.key().to_owned(), json!({ "redirectUris": uris }));
            }
            let who = label(&registration.display_name, &registration.app_id);
            let missing = if not_found.is_empty() {
                String::new()
            } else {
                format!(
                    " It has no {} redirect address {}.",
                    platform.key(),
                    listed(&not_found)
                )
            };
            if properties.is_empty() {
                return same(report, format!("{who} already is as asked.{missing}"));
            }
            let report = report.field("changed", properties.keys().cloned().collect::<Vec<_>>());
            step(
                Step::new(
                    report,
                    format!("change {who}: {}", what.join(", and ")),
                    write_needs("change an app registration"),
                    Request::Update(id, properties),
                    format!("change application {id}"),
                    "updated",
                    format!("Changed {who}.{missing}"),
                )
                .note(missing.trim()),
            )
        }
        AppChange::AddSecret {
            app, name, days, ..
        } => {
            let registration = need_registration(graph, check_app(app)?).await?;
            let id = object_id(&registration.id)?;
            let end = Timestamp::from_second(now.as_second() + i64::from(*days) * 86_400).map_err(
                |_| EntraError::message("--days reaches past the dates this tool can write"),
            )?;
            let name = name.as_deref().map_or_else(
                || "Added with entra".to_owned(),
                |name| name.trim().to_owned(),
            );
            let body = json!({
                "passwordCredential": { "displayName": name, "endDateTime": end.to_string() }
            });
            let who = label(&registration.display_name, &registration.app_id);
            step(
                Step::new(
                    registration_report("app-add-secret", &registration)
                        .field("secretDisplayName", name),
                    format!("add a client secret to {who}, valid for {days} days"),
                    write_needs("add a client secret"),
                    Request::AddSecret(id, body),
                    format!("add a client secret to application {id}"),
                    "added",
                    format!("Added a client secret to {who}."),
                )
                .note("The secret is shown once.")
                .advice("A secret may have been added whose value nobody has. Look for it with 'entra app get' and remove it with 'entra app remove-secret'. Running the same command again adds another secret"),
            )
        }
        AppChange::RemoveSecret { app, key_id, .. } => {
            let registration = need_registration(graph, check_app(app)?).await?;
            let (id, key) = (object_id(&registration.id)?, check_key_id(key_id)?);
            let Some(secret) = registration
                .password_credentials
                .iter()
                .find(|secret| text(secret, "keyId").eq_ignore_ascii_case(&key.to_string()))
            else {
                return Err(EntraError::message(format!(
                    "application {id} has no client secret with the key id {key}; see them with 'entra app get {id}'"
                )));
            };
            let who = label(&registration.display_name, &registration.app_id);
            step(
                Step::new(
                    registration_report("app-remove-secret", &registration)
                        .field("keyId", key.to_string())
                        .text("secretDisplayName", text(secret, "displayName")),
                    format!("remove the client secret with the key id {key} from {who}"),
                    write_needs("remove a client secret"),
                    Request::RemoveSecret(id, key),
                    format!("remove client secret {key} from application {id}"),
                    "removed",
                    format!("Removed the client secret {key} from {who}."),
                )
                .note("Whatever signs in with this secret stops working at once."),
            )
        }
        AppChange::AddCertificate {
            app, file, name, ..
        } => {
            let certificate = read_certificate(file)?;
            let registration = need_registration(graph, check_app(app)?).await?;
            let id = object_id(&registration.id)?;
            let mut held = certificates(graph, id).await?;
            let fingerprint = fingerprint(&certificate)?;
            let report = registration_report("app-add-certificate", &registration)
                .field("sha256Fingerprint", fingerprint.clone());
            let who = label(&registration.display_name, &registration.app_id);
            if held
                .iter()
                .any(|credential| text(credential, "key") == certificate)
            {
                return same(report, format!("{who} already holds this certificate."));
            }
            let mut added = json!({
                "type": "AsymmetricX509Cert",
                "usage": "Verify",
                "key": certificate,
            });
            if let Some(name) = name.as_deref().map(str::trim) {
                added["displayName"] = json!(name);
            }
            with_keys(&held)?;
            held.push(added);
            let count = held.len();
            let mut properties = Map::new();
            properties.insert("keyCredentials".to_owned(), Value::Array(held));
            step(Step::new(
                report.field("certificates", count),
                format!(
                    "add the certificate with the SHA-256 fingerprint {fingerprint} to {who}, which then holds {count}"
                ),
                write_needs("add a certificate"),
                Request::Update(id, properties),
                format!("add a certificate to application {id}"),
                "added",
                format!("Added the certificate to {who}."),
            ))
        }
        AppChange::RemoveCertificate { app, key_id, .. } => {
            let registration = need_registration(graph, check_app(app)?).await?;
            let (id, key) = (object_id(&registration.id)?, check_key_id(key_id)?);
            let held = certificates(graph, id).await?;
            let kept: Vec<Value> = held
                .iter()
                .filter(|credential| {
                    !text(credential, "keyId").eq_ignore_ascii_case(&key.to_string())
                })
                .cloned()
                .collect();
            if kept.len() == held.len() {
                return Err(EntraError::message(format!(
                    "application {id} has no certificate with the key id {key}; see them with 'entra app get {id}'"
                )));
            }
            with_keys(&kept)?;
            let who = label(&registration.display_name, &registration.app_id);
            let mut properties = Map::new();
            properties.insert("keyCredentials".to_owned(), Value::Array(kept));
            step(
                Step::new(
                    registration_report("app-remove-certificate", &registration)
                        .field("keyId", key.to_string()),
                    format!("remove the certificate with the key id {key} from {who}"),
                    write_needs("remove a certificate"),
                    Request::Update(id, properties),
                    format!("remove certificate {key} from application {id}"),
                    "removed",
                    format!("Removed the certificate {key} from {who}."),
                )
                .note("Whatever signs in with this certificate stops working at once."),
            )
        }
        AppChange::AddOwner { app, owner, .. } | AppChange::RemoveOwner { app, owner, .. } => {
            let add = matches!(command, AppChange::AddOwner { .. });
            let registration = need_registration(graph, check_app(app)?).await?;
            let id = object_id(&registration.id)?;
            let target = resolve_target(graph, owner).await?;
            let owners: Vec<Owner> = graph
                .read_list(
                    &["applications", &id.to_string(), "owners"],
                    &[("$select", "id")],
                    None,
                    READ,
                )
                .await?;
            let is_owner = owners
                .iter()
                .any(|held| held.id.eq_ignore_ascii_case(&target.id.to_string()));
            let report = registration_report(
                if add {
                    "app-add-owner"
                } else {
                    "app-remove-owner"
                },
                &registration,
            )
            .field("ownerId", target.id.to_string())
            .text("ownerDisplayName", &target.display_name)
            .field("userPrincipalName", target.user_principal_name.clone());
            let who = label(&registration.display_name, &registration.app_id);
            if add == is_owner {
                return same(
                    report,
                    format!(
                        "{} {} an owner of {who}.",
                        target.label(),
                        if add { "already is" } else { "is not" }
                    ),
                );
            }
            if add {
                step(
                    Step::new(
                        report,
                        format!("make {} an owner of {who}", target.label()),
                        write_needs("add an owner to an app registration"),
                        Request::AddOwner(id, target.id),
                        format!("make {} an owner of application {id}", target.id),
                        "added",
                        format!("{} now owns {who}.", target.label()),
                    )
                    .note("An owner can change the registration and add secrets to it."),
                )
            } else {
                step(Step::new(
                    report,
                    format!("remove {} from the owners of {who}", target.label()),
                    write_needs("remove an owner from an app registration"),
                    Request::RemoveOwner(id, target.id),
                    format!("remove {} from the owners of application {id}", target.id),
                    "removed",
                    format!("{} no longer owns {who}.", target.label()),
                ))
            }
        }
        AppChange::Delete { app, .. } => {
            let registration = need_registration(graph, check_app(app)?).await?;
            let id = object_id(&registration.id)?;
            if graph.is_own_application(&registration.app_id) {
                return Err(own_application(
                    &registration.display_name,
                    &registration.app_id,
                    "it is the application this command is signed in through",
                ));
            }
            let who = label(&registration.display_name, &registration.app_id);
            step(
                Step::new(
                    registration_report("app-delete", &registration),
                    format!("delete the app registration {who} and its enterprise application"),
                    write_needs("delete an app registration"),
                    Request::Delete(id),
                    format!("delete application {id}"),
                    "deleted",
                    format!(
                        "Deleted {who}. Microsoft Entra keeps it for 30 days: 'entra app restore {id}' brings the registration back, and 'entra app deleted' shows its enterprise application, which is restored separately."
                    ),
                )
                .note("Sign-ins through it stop at once. Microsoft Entra keeps both for 30 days.")
                .typing(&registration.app_id, "the application (client) id")
                .advice("See 'entra app list' and 'entra app deleted'. Running the same command again is safe"),
            )
        }
        AppChange::Restore { id, .. } => {
            let id = object_id(id)?;
            let text_id = id.to_string();
            let select = [("$select", "id,appId,displayName")];
            let deleted = |kind: &'static str| ["directory", "deletedItems", kind, &text_id];
            let registration: Option<Registration> = optional(
                graph
                    .read_one(&deleted("microsoft.graph.application"), &select, READ)
                    .await,
            )?;
            if let Some(registration) = registration {
                if !registration.id.trim().eq_ignore_ascii_case(&text_id) {
                    return Err(another_object());
                }
                // Restoring a registration leaves its enterprise application
                // deleted, as a live tenant showed, so say where that one is.
                let gone = deleted_items(graph, "microsoft.graph.servicePrincipal").await?;
                let principal = gone
                    .iter()
                    .find(|principal| principal.app_id.eq_ignore_ascii_case(&registration.app_id));
                let who = label(&registration.display_name, &registration.app_id);
                let mut report =
                    registration_report("app-restore", &registration).field("kind", "registration");
                let mut done = format!("Restored the app registration {who}.");
                if let Some(principal) = principal {
                    report = report.field("deletedServicePrincipalId", principal.id.clone());
                    done.push_str(&format!(
                        "\nIts enterprise application is still deleted: 'entra app restore {}' restores it.",
                        sanitize(&principal.id)
                    ));
                }
                return step(
                    Step::new(
                        report,
                        format!("restore the deleted app registration {who}"),
                        write_needs("restore an app registration"),
                        Request::Restore(id, false),
                        format!("restore application {id}"),
                        "restored",
                        done,
                    )
                    .note("Its enterprise application is restored separately.")
                    .advice(RESTORE_ADVICE),
                );
            }
            let principal: Option<Principal> = optional(
                graph
                    .read_one(&deleted("microsoft.graph.servicePrincipal"), &select, READ)
                    .await,
            )?;
            let Some(principal) = principal else {
                return Err(EntraError::message(format!(
                    "no deleted app registration or enterprise application has the object id {id}. Microsoft Entra keeps one for 30 days; list them with 'entra app deleted'"
                )));
            };
            if !principal.id.trim().eq_ignore_ascii_case(&text_id) {
                return Err(another_object());
            }
            let who = label(&principal.display_name, &principal.app_id);
            step(
                Step::new(
                    principal_report("app-restore", &principal)
                        .field("kind", "enterprise application"),
                    format!("restore the deleted enterprise application {who}"),
                    write_needs("restore an enterprise application"),
                    Request::Restore(id, true),
                    format!("restore service principal {id}"),
                    "restored",
                    format!("Restored the enterprise application {who}."),
                )
                .advice(RESTORE_ADVICE),
            )
        }
        AppChange::CreatePrincipal { app, .. } => {
            let key = check_app(app)?;
            let registration = registration(graph, key).await?;
            let app_id = match &registration {
                Some(registration) => object_id(&registration.app_id)?,
                None => key,
            };
            let name = registration
                .as_ref()
                .map(|registration| registration.display_name.clone())
                .unwrap_or_default();
            let who = label(&name, &app_id.to_string());
            if let Some(held) = principal_by_app_id(graph, app_id).await? {
                return same(
                    principal_report("app-create-principal", &held),
                    format!("{who} already has an enterprise application in this tenant."),
                );
            }
            step(
                Step::new(
                    ChangeReport::new("app-create-principal")
                        .field("appId", app_id.to_string())
                        .text("displayName", &name),
                    format!("create the enterprise application of {who} in this tenant"),
                    write_needs("create an enterprise application"),
                    Request::CreatePrincipal(json!({ "appId": app_id.to_string() })),
                    format!("create the enterprise application of application {app_id}"),
                    "created",
                    format!("Created the enterprise application of {who}."),
                )
                .note(if registration.is_some() {
                    ""
                } else {
                    "No registration in this tenant has this id, so the application belongs to another organisation."
                }),
            )
        }
        AppChange::Enable { app, .. } | AppChange::Disable { app, .. } => {
            let enable = matches!(command, AppChange::Enable { .. });
            let principal = need_principal(graph, check_app(app)?).await?;
            let id = object_id(&principal.id)?;
            let report = principal_report(
                if enable { "app-enable" } else { "app-disable" },
                &principal,
            );
            let who = label(&principal.display_name, &principal.app_id);
            let Some(enabled) = principal.account_enabled else {
                return Err(EntraError::NotWritable {
                    name: principal.display_name,
                    id: principal.app_id,
                    reason: "Graph did not say whether it is enabled",
                });
            };
            if enabled == enable {
                return same(
                    report,
                    format!(
                        "{who} is already {}.",
                        if enable { "enabled" } else { "disabled" }
                    ),
                );
            }
            if !enable && graph.is_own_application(&principal.app_id) {
                return Err(own_application(
                    &principal.display_name,
                    &principal.app_id,
                    "it is the application this command is signed in through",
                ));
            }
            let mut properties = Map::new();
            properties.insert("accountEnabled".to_owned(), json!(enable));
            let (plan, done) = if enable {
                (
                    format!("enable the enterprise application {who}"),
                    format!("Enabled {who}."),
                )
            } else {
                (
                    format!(
                        "disable the enterprise application {who}: nobody can sign in to it and it gets no new tokens"
                    ),
                    format!("Disabled {who}."),
                )
            };
            step(Step::new(
                report,
                plan,
                write_needs("enable or disable an enterprise application"),
                Request::UpdatePrincipal(id, properties),
                format!(
                    "{} service principal {id}",
                    if enable { "enable" } else { "disable" }
                ),
                if enable { "enabled" } else { "disabled" },
                done,
            ))
        }
        AppChange::RequireAssignment { app, on, .. } => {
            let principal = need_principal(graph, check_app(app)?).await?;
            let id = object_id(&principal.id)?;
            let report = principal_report("app-require-assignment", &principal)
                .field("assignmentRequired", *on);
            let who = label(&principal.display_name, &principal.app_id);
            let Some(required) = principal.app_role_assignment_required else {
                return Err(EntraError::NotWritable {
                    name: principal.display_name,
                    id: principal.app_id,
                    reason: "Graph did not say whether it requires assignment",
                });
            };
            if required == *on {
                return same(
                    report,
                    format!(
                        "{who} already {} assignment.",
                        if *on { "requires" } else { "does not require" }
                    ),
                );
            }
            let mut properties = Map::new();
            properties.insert("appRoleAssignmentRequired".to_owned(), json!(*on));
            let own = *on && graph.is_own_application(&principal.app_id);
            // In the report as well, because --yes asks no question.
            let (report, warned) = if own {
                (
                    report.field("warning", OWN_ASSIGNMENT),
                    format!(" {OWN_ASSIGNMENT}"),
                )
            } else {
                (report, String::new())
            };
            step(
                Step::new(
                    report,
                    if *on {
                        format!("let only assigned people sign in to {who}")
                    } else {
                        format!("let everyone in the tenant sign in to {who}")
                    },
                    write_needs("change who may sign in to an enterprise application"),
                    Request::UpdatePrincipal(id, properties),
                    format!("change the assignment requirement of service principal {id}"),
                    "updated",
                    if *on {
                        format!("Only assigned people can now sign in to {who}.{warned}")
                    } else {
                        format!("Everyone in the tenant can now sign in to {who}.")
                    },
                )
                .note(if own { OWN_ASSIGNMENT } else { "" }),
            )
        }
        AppChange::AddPermission {
            app,
            api,
            scope,
            role,
            ..
        }
        | AppChange::RemovePermission {
            app,
            api,
            scope,
            role,
            ..
        } => {
            let add = matches!(command, AppChange::AddPermission { .. });
            let registration = need_registration(graph, check_app(app)?).await?;
            let id = object_id(&registration.id)?;
            let api = api_principal(graph, api.as_deref()).await?;
            let mut wanted = Vec::new();
            let mut names = Vec::new();
            for name in scope {
                let found = find_permission(
                    &api.oauth2_permission_scopes,
                    name,
                    "delegated permission",
                    &api,
                )?;
                wanted.push((found.id.clone(), "Scope"));
                names.push(found.value.clone());
            }
            for name in role {
                let found = find_permission(&api.app_roles, name, "application permission", &api)?;
                wanted.push((found.id.clone(), "Role"));
                names.push(found.value.clone());
            }
            // Only what differs from the list as it is gets named as a
            // change: for an add what is not declared yet, for a removal
            // what is. The rest is reported apart.
            let is_declared = |(permission, kind): &(String, &str)| {
                registration
                    .required_resource_access
                    .iter()
                    .filter(|entry| text(entry, "resourceAppId").eq_ignore_ascii_case(&api.app_id))
                    .flat_map(|entry| entry["resourceAccess"].as_array().into_iter().flatten())
                    .any(|access| {
                        text(access, "id").eq_ignore_ascii_case(permission)
                            && text(access, "type") == *kind
                    })
            };
            let (changing, rest): (Vec<String>, Vec<String>) = {
                let mut changing = Vec::new();
                let mut rest = Vec::new();
                for (entry, name) in wanted.iter().zip(&names) {
                    if is_declared(entry) == add {
                        rest.push(name.clone());
                    } else {
                        changing.push(name.clone());
                    }
                }
                (changing, rest)
            };
            let report = registration_report(
                if add {
                    "app-add-permission"
                } else {
                    "app-remove-permission"
                },
                &registration,
            )
            .field("apiAppId", api.app_id.clone())
            .text("apiDisplayName", &api.display_name)
            .texts("permissions", changing.clone())
            .texts(
                if add {
                    "alreadyDeclared"
                } else {
                    "notDeclared"
                },
                rest.clone(),
            );
            let who = label(&registration.display_name, &registration.app_id);
            let api_name = sanitize(&api.display_name);
            registration.was_read("requiredResourceAccess", "declared permissions")?;
            if registration
                .required_resource_access
                .iter()
                .any(|entry| !entry.get("resourceAccess").is_some_and(Value::is_array))
            {
                return Err(not_read("declared permissions of one API"));
            }
            let Some(list) = declared(
                &registration.required_resource_access,
                &api.app_id,
                &wanted,
                add,
            ) else {
                return same(
                    report,
                    format!(
                        "{who} {} of {api_name}.",
                        if add {
                            "already declares these permissions"
                        } else {
                            "declares none of these permissions"
                        }
                    ),
                );
            };
            let mut properties = Map::new();
            properties.insert("requiredResourceAccess".to_owned(), Value::Array(list));
            let listed = sanitize(&changing.join(", "));
            let also = if rest.is_empty() {
                String::new()
            } else if add {
                format!(" Already declared: {}.", sanitize(&rest.join(", ")))
            } else {
                format!(
                    " Not declared, so not removed: {}.",
                    sanitize(&rest.join(", "))
                )
            };
            step(
                Step::new(
                    report,
                    if add {
                        format!("declare on {who} these permissions of {api_name}: {listed}")
                    } else {
                        format!("take off the list {who} declares these permissions of {api_name}: {listed}")
                    },
                    write_needs("change the permissions an application declares"),
                    Request::Update(id, properties),
                    format!("change the declared permissions of application {id}"),
                    "updated",
                    format!("Changed the permissions {who} declares.{also}"),
                )
                .note(&format!(
                    "{}{also}",
                    if add {
                        "Declaring a permission grants nothing; 'entra app grant' and 'entra app grant-role' give consent."
                    } else {
                        "Consent already given stays; 'entra app revoke' and 'entra app revoke-role' take it away."
                    }
                )),
            )
        }
        AppChange::Grant {
            app,
            api,
            scope,
            user,
            ..
        } => {
            let client = need_principal(graph, check_app(app)?).await?;
            let api = api_principal(graph, api.as_deref()).await?;
            let mut wanted = Vec::new();
            for name in scope {
                let found = find_permission(
                    &api.oauth2_permission_scopes,
                    name,
                    "delegated permission",
                    &api,
                )?;
                if !has(&wanted, &found.value) {
                    wanted.push(found.value.clone());
                }
            }
            let user = match user {
                Some(user) => Some(person(graph, user).await?),
                None => None,
            };
            let held = grant_of(graph, &client, &api, user.as_ref().map(|user| user.id)).await?;
            let mut report = principal_report("app-grant", &client)
                .field("apiAppId", api.app_id.clone())
                .text("apiDisplayName", &api.display_name)
                .field(
                    "consentType",
                    if user.is_some() {
                        "Principal"
                    } else {
                        "AllPrincipals"
                    },
                );
            if let Some(user) = &user {
                report = report.field("principalId", user.id.to_string());
            }
            let who = label(&client.display_name, &client.app_id);
            let api_name = sanitize(&api.display_name);
            let (request, scopes, missing) = match &held {
                Some(grant) => {
                    let mut scopes = grant.scopes()?;
                    let missing: Vec<String> = wanted
                        .iter()
                        .filter(|name| !has(&scopes, name))
                        .cloned()
                        .collect();
                    scopes.extend(missing.iter().cloned());
                    let body = json!({ "scope": scopes.join(" ") });
                    (
                        Request::UpdateGrant(grant.id.clone(), body),
                        scopes,
                        missing,
                    )
                }
                None => {
                    let mut body = json!({
                        "clientId": client.id,
                        "consentType": if user.is_some() { "Principal" } else { "AllPrincipals" },
                        "resourceId": api.id,
                        "scope": wanted.join(" "),
                    });
                    if let Some(user) = &user {
                        body["principalId"] = json!(user.id.to_string());
                    }
                    (Request::CreateGrant(body), wanted.clone(), wanted.clone())
                }
            };
            let report = report
                .texts("granted", missing.clone())
                .texts("scopes", scopes);
            if missing.is_empty() {
                return same(
                    report,
                    format!("{who} already holds these delegated permissions of {api_name}."),
                );
            }
            let whom = match &user {
                Some(user) => user.label(),
                None => "everyone in the tenant".to_owned(),
            };
            let listed = sanitize(&missing.join(" "));
            step(
                Step::new(
                    report,
                    format!("let {who} act for {whom} on {api_name} with: {listed}"),
                    grant_needs("grant delegated permissions"),
                    request,
                    format!(
                        "grant delegated permissions of service principal {} to service principal {}",
                        sanitize(&api.id),
                        sanitize(&client.id)
                    ),
                    "granted",
                    format!("{who} may now act for {whom} on {api_name} with: {listed}"),
                )
                .note("This is administrator consent: nobody is asked to agree afterwards.")
                .typing(&client.app_id, "the application (client) id")
                .advice("See what it holds with 'entra app grants'. Running the same command again is safe"),
            )
        }
        AppChange::Revoke {
            app,
            api,
            scope,
            all,
            user,
            ..
        } => {
            let client = need_principal(graph, check_app(app)?).await?;
            let api = api_principal(graph, api.as_deref()).await?;
            let user = match user {
                Some(user) => Some(person(graph, user).await?),
                None => None,
            };
            let held = grant_of(graph, &client, &api, user.as_ref().map(|user| user.id)).await?;
            let mut report = principal_report("app-revoke", &client)
                .field("apiAppId", api.app_id.clone())
                .text("apiDisplayName", &api.display_name)
                .field(
                    "consentType",
                    if user.is_some() {
                        "Principal"
                    } else {
                        "AllPrincipals"
                    },
                );
            if let Some(user) = &user {
                report = report.field("principalId", user.id.to_string());
            }
            let who = label(&client.display_name, &client.app_id);
            let api_name = sanitize(&api.display_name);
            // Whose consent this is: the grant for everyone and the grant
            // for one person are two objects, and only one is changed.
            let whom = match &user {
                Some(user) => format!("for {} alone", user.label()),
                None => "for everyone in the tenant".to_owned(),
            };
            let Some(grant) = held else {
                return same(
                    report,
                    format!("{who} holds no delegated permission grant of {api_name} {whom}."),
                );
            };
            let current = grant.scopes()?;
            let wanted: Vec<String> = scope.iter().map(|name| name.trim().to_owned()).collect();
            let (kept, gone): (Vec<String>, Vec<String>) = current
                .iter()
                .cloned()
                .partition(|name| !*all && !has(&wanted, name));
            // Named, and not in the grant: said, so that a mistyped name
            // is not taken for a permission that was taken away.
            let not_held: Vec<String> = wanted
                .iter()
                .filter(|name| !has(&current, name))
                .cloned()
                .collect();
            let mut report = report
                .texts("revoked", gone.clone())
                .texts("scopes", kept.clone());
            let missing = if not_held.is_empty() {
                String::new()
            } else {
                report = report.field("notHeld", not_held.clone());
                format!(" It does not hold {} {whom}.", listed(&not_held))
            };
            if gone.is_empty() {
                return same(
                    report,
                    format!(
                        "{who} holds none of these delegated permissions of {api_name} {whom}."
                    ),
                );
            }
            if kept.is_empty() && graph.is_own_application(&client.app_id) {
                return Err(own_application(
                    &client.display_name,
                    &client.app_id,
                    "it is the application this command is signed in through, and without any permission entra could no longer sign in",
                ));
            }
            let request = if kept.is_empty() {
                Request::DeleteGrant(grant.id.clone())
            } else {
                Request::UpdateGrant(grant.id.clone(), json!({ "scope": kept.join(" ") }))
            };
            let listed = sanitize(&gone.join(" "));
            step(
                Step::new(
                    report,
                    format!(
                        "take these delegated permissions of {api_name}, held {whom}, away from {who}: {listed}{}",
                        if kept.is_empty() {
                            ", which removes the grant".to_owned()
                        } else {
                            format!(", leaving: {}", sanitize(&kept.join(" ")))
                        }
                    ),
                    grant_needs("take delegated permissions away"),
                    request,
                    format!(
                        "take delegated permissions of service principal {} away from service principal {}",
                        sanitize(&api.id),
                        sanitize(&client.id)
                    ),
                    "revoked",
                    format!("{who} no longer holds, {whom}: {listed}.{missing}"),
                )
                .note(&format!(
                    "Tokens already issued keep these permissions until they expire, usually within an hour.{missing}"
                ))
                .advice("See what it holds with 'entra app grants'. Running the same command again is safe"),
            )
        }
        AppChange::GrantRole { app, role, api, .. }
        | AppChange::RevokeRole { app, role, api, .. } => {
            let grant = matches!(command, AppChange::GrantRole { .. });
            let client = need_principal(graph, check_app(app)?).await?;
            let api = api_principal(graph, api.as_deref()).await?;
            let (client_id, api_id) = (object_id(&client.id)?, object_id(&api.id)?);
            let permission = find_permission(&api.app_roles, role, "application permission", &api)?;
            let held: Vec<Assigned> = graph
                .read_list(
                    &[
                        "servicePrincipals",
                        &client_id.to_string(),
                        "appRoleAssignments",
                    ],
                    &[("$top", "999")],
                    None,
                    READ,
                )
                .await?;
            // Every row here is an assignment to this application. One for
            // another principal would be removed by its id all the same.
            if held
                .iter()
                .any(|assigned| !assigned.principal_id.eq_ignore_ascii_case(&client.id))
            {
                return Err(not_its_assignments());
            }
            let existing = held.iter().find(|assigned| {
                assigned.resource_id.eq_ignore_ascii_case(&api.id)
                    && assigned.app_role_id.eq_ignore_ascii_case(&permission.id)
            });
            let report = principal_report(
                if grant {
                    "app-grant-role"
                } else {
                    "app-revoke-role"
                },
                &client,
            )
            .field("apiAppId", api.app_id.clone())
            .text("apiDisplayName", &api.display_name)
            .text("permission", &permission.value)
            .field("appRoleId", permission.id.clone());
            let who = label(&client.display_name, &client.app_id);
            let api_name = sanitize(&api.display_name);
            let name = sanitize(&permission.value);
            if grant == existing.is_some() {
                return same(
                    report,
                    format!(
                        "{who} {} the application permission {name} of {api_name}.",
                        if grant {
                            "already holds"
                        } else {
                            "does not hold"
                        }
                    ),
                );
            }
            let ids = format!(
                "{} app role {} of service principal {api_id} {} service principal {client_id}",
                if grant { "grant" } else { "take" },
                sanitize(&permission.id),
                if grant { "to" } else { "away from" },
            );
            let advice =
                "See what it holds with 'entra app get'. Running the same command again is safe";
            match existing {
                None => step(
                    Step::new(
                        report,
                        format!(
                            "give {who} the application permission {name} of {api_name}, which it uses as itself with no person signed in"
                        ),
                        assignment_needs("grant an application permission"),
                        Request::AddAssignment(
                            api_id,
                            json!({
                                "principalId": client_id.to_string(),
                                "resourceId": api_id.to_string(),
                                "appRoleId": permission.id,
                            }),
                        ),
                        ids,
                        "granted",
                        format!("{who} now holds the application permission {name} of {api_name}."),
                    )
                    .typing(&client.app_id, "the application (client) id")
                    .advice(advice),
                ),
                Some(assigned) => step(
                    Step::new(
                        report,
                        format!("take the application permission {name} of {api_name} away from {who}"),
                        assignment_needs("take an application permission away"),
                        Request::RemoveAssignment(api_id, assigned.id.clone()),
                        ids,
                        "revoked",
                        format!("{who} no longer holds the application permission {name} of {api_name}."),
                    )
                    .advice(advice),
                ),
            }
        }
        AppChange::Assign {
            app,
            principal,
            role,
            ..
        }
        | AppChange::Unassign {
            app,
            principal,
            role,
            ..
        } => {
            let assign = matches!(command, AppChange::Assign { .. });
            let application = need_principal(graph, check_app(app)?).await?;
            let id = object_id(&application.id)?;
            let target = resolve_target(graph, principal).await?;
            // An application assigned to one of an API's roles holds an
            // application permission. That is consent, which `grant-role`
            // gives with the confirmation that fits it.
            if !matches!(target.member_type, MemberType::User | MemberType::Group) {
                return Err(EntraError::NotWritable {
                    name: target.display_name.clone(),
                    id: target.id.to_string(),
                    reason: "'app assign' and 'unassign' take a person or a group; an application permission is given to an application with 'entra app grant-role' and taken away with 'revoke-role'",
                });
            }
            let named = match role.as_deref() {
                None => None,
                Some(wanted) => Some(find_role(&application, wanted)?),
            };
            let held: Vec<Assigned> = graph
                .read_list(
                    &["servicePrincipals", &id.to_string(), "appRoleAssignedTo"],
                    &[("$top", "999")],
                    None,
                    READ,
                )
                .await?;
            if held
                .iter()
                .any(|assigned| !assigned.resource_id.eq_ignore_ascii_case(&application.id))
            {
                return Err(not_its_assignments());
            }
            let theirs: Vec<&Assigned> = held
                .iter()
                .filter(|assigned| {
                    assigned
                        .principal_id
                        .eq_ignore_ascii_case(&target.id.to_string())
                        && named
                            .is_none_or(|role| assigned.app_role_id.eq_ignore_ascii_case(&role.id))
                })
                .collect();
            let mut report = principal_report(
                if assign { "app-assign" } else { "app-unassign" },
                &application,
            )
            .field("principalId", target.id.to_string())
            .text("principalDisplayName", &target.display_name)
            .field("userPrincipalName", target.user_principal_name.clone());
            if let Some(role) = named {
                report = report
                    .field("appRoleId", role.id.clone())
                    .text("appRole", &role.value);
            }
            let who = label(&application.display_name, &application.app_id);
            // What a held assignment gives, as the confirmation says it.
            let role_of = |assigned: &Assigned| {
                if assigned.app_role_id.eq_ignore_ascii_case(DEFAULT_ACCESS) {
                    return "default access".to_owned();
                }
                match application
                    .app_roles
                    .iter()
                    .find(|role| role.id.eq_ignore_ascii_case(&assigned.app_role_id))
                {
                    Some(role) => format!("the role {}", role.label()),
                    None => format!("the role {}", sanitize(&assigned.app_role_id)),
                }
            };
            let needs = assignment_needs(if assign {
                "assign a principal to an application"
            } else {
                "remove a principal from an application"
            });
            let advice = "See who is assigned with 'entra app assignments'. Running the same command again is safe";
            if assign {
                if !theirs.is_empty() {
                    return same(
                        report,
                        format!("{} is already assigned to {who}.", target.label()),
                    );
                }
                let role_id = named.map_or(DEFAULT_ACCESS, |role| role.id.as_str());
                let with = match named {
                    Some(role) => format!("the role {}", role.label()),
                    None => "default access".to_owned(),
                };
                step(
                    Step::new(
                        report,
                        format!("assign {} to {who} with {with}", target.label()),
                        needs,
                        Request::AddAssignment(
                            id,
                            json!({
                                "principalId": target.id.to_string(),
                                "resourceId": id.to_string(),
                                "appRoleId": role_id,
                            }),
                        ),
                        format!("assign {} to service principal {id}", target.id),
                        "assigned",
                        format!("{} is now assigned to {who} with {with}.", target.label()),
                    )
                    .advice(advice),
                )
            } else {
                let assigned = match theirs.as_slice() {
                    [] => {
                        return same(report, format!("{} is not assigned to {who}.", target.label()))
                    }
                    [one] => *one,
                    several => {
                        return Err(EntraError::message(format!(
                            "{} holds {} roles of service principal {id}; name the one to remove with --role",
                            target.id,
                            several.len()
                        )))
                    }
                };
                let held_role = role_of(assigned);
                report.set("appRoleId", assigned.app_role_id.clone());
                step(
                    Step::new(
                        report,
                        format!(
                            "remove {} from {who}, where it holds {held_role}",
                            target.label()
                        ),
                        needs,
                        Request::RemoveAssignment(id, assigned.id.clone()),
                        format!("remove {} from service principal {id}", target.id),
                        "unassigned",
                        format!("{} no longer holds {held_role} of {who}.", target.label()),
                    )
                    .advice(advice),
                )
            }
        }
    }
}

/// Runs one command that changes an application.
pub async fn run_app_change(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    command: &AppChange,
    now: Timestamp,
    asker: &mut dyn Confirm,
) -> Result<()> {
    let flags = command.gate().flags;
    let mut step = match plan(graph, command, now).await? {
        Planned::Unchanged(report, sentence) => return report.write(writer, output, &sentence),
        Planned::Step(step) => step,
    };
    if flags.dry_run {
        // What a confirmation would add belongs in the dry run too.
        let sentence = format!("Would {}. Nothing was sent. {}", step.plan, step.note);
        let sentence = sentence.trim_end();
        return step.report.write(writer, output, sentence);
    }
    confirm(
        asker,
        flags,
        &step.plan,
        &step.note,
        &step.word,
        step.word_is,
    )?;
    if !flags.yes {
        // The question may have waited for minutes, and several of these
        // requests send back a whole list as it was read. What is sent
        // must be what was confirmed, so everything is read again, and a
        // request that would now differ is not sent.
        let unchanged = match plan(graph, command, now).await? {
            // The same request can stand for another change: deleting a
            // grant deletes whatever scopes it holds by then. So what was
            // shown must be the same too.
            Planned::Step(again) => {
                again.request == step.request && again.plan == step.plan && again.note == step.note
            }
            Planned::Unchanged(..) => false,
        };
        if !unchanged {
            return Err(EntraError::message(
                "the application changed while the question waited, so the request would no longer be the one you confirmed. Nothing was sent; run the command again",
            ));
        }
    }
    let extra = match sent(send(graph, &step.request).await, step.needs)? {
        Sent::Done(answer) => match absorb(&step.request, &answer, &mut step.report) {
            Ok(extra) => extra,
            Err(reason) => return Err(unknown(step.ids, reason.to_owned(), step.advice)),
        },
        Sent::Unknown(reason) => {
            if !settled(graph, &step.request).await {
                return Err(unknown(step.ids, reason, step.advice));
            }
            step.report.set("confirmedByReading", true);
            String::new()
        }
    };
    step.report.set("outcome", step.outcome);
    step.report
        .write(writer, output, &format!("{}{extra}", step.done))
}

/// One secret or certificate of a registration.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRow {
    pub key_id: String,
    pub display_name: String,
    pub end_date_time: String,
    pub days_left: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectRow {
    pub platform: &'static str,
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerRow {
    pub id: String,
    pub display_name: String,
    pub user_principal_name: String,
}

/// One permission a registration declares. `name` is empty when the API
/// has no service principal here or no longer offers the permission.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclaredRow {
    pub api_app_id: String,
    pub api_display_name: String,
    pub kind: &'static str,
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnterpriseRow {
    pub id: String,
    pub account_enabled: Option<bool>,
    pub assignment_required: Option<bool>,
}

/// One application: its registration when this tenant holds it, and its
/// enterprise application when it has one here.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppDetail {
    pub display_name: String,
    pub app_id: String,
    /// The registration's object id; empty when another organisation
    /// holds the registration.
    pub id: String,
    pub sign_in_audience: String,
    pub created_date_time: String,
    pub enterprise_application: Option<EnterpriseRow>,
    pub redirect_uris: Vec<RedirectRow>,
    pub secrets: Vec<KeyRow>,
    pub certificates: Vec<KeyRow>,
    pub owners: Vec<OwnerRow>,
    pub permissions: Vec<DeclaredRow>,
    /// The application permissions its enterprise application holds:
    /// what `grant-role` gives and `revoke-role` takes away. Declaring a
    /// permission, above, grants nothing.
    pub application_permissions: Vec<DeclaredRow>,
}

const DETAIL_FIELDS: [&str; 12] = [
    "displayName",
    "appId",
    "id",
    "signInAudience",
    "createdDateTime",
    "enterpriseApplication",
    "redirectUris",
    "secrets",
    "certificates",
    "owners",
    "permissions",
    "applicationPermissions",
];

fn key_rows(credentials: &[Value], now: Timestamp) -> Vec<KeyRow> {
    credentials
        .iter()
        .map(|credential| KeyRow {
            key_id: text(credential, "keyId").to_owned(),
            display_name: text(credential, "displayName").to_owned(),
            end_date_time: text(credential, "endDateTime").to_owned(),
            days_left: days_until(now, text(credential, "endDateTime")),
        })
        .collect()
}

fn wrap_detail(detail: &AppDetail, id: &str) -> AppDetail {
    let keys = |rows: &[KeyRow]| {
        rows.iter()
            .map(|row| KeyRow {
                display_name: wrap_text(&row.display_name, id),
                ..row.clone()
            })
            .collect()
    };
    // The name of an API and of its permission are chosen by whoever
    // publishes the API, which may be another organisation.
    let declared = |rows: &[DeclaredRow]| {
        rows.iter()
            .map(|row| DeclaredRow {
                api_display_name: wrap_text(&row.api_display_name, id),
                name: wrap_text(&row.name, id),
                ..row.clone()
            })
            .collect()
    };
    AppDetail {
        display_name: wrap_text(&detail.display_name, id),
        redirect_uris: detail
            .redirect_uris
            .iter()
            .map(|row| RedirectRow {
                uri: wrap_text(&row.uri, id),
                ..row.clone()
            })
            .collect(),
        secrets: keys(&detail.secrets),
        certificates: keys(&detail.certificates),
        owners: detail
            .owners
            .iter()
            .map(|row| OwnerRow {
                display_name: wrap_text(&row.display_name, id),
                ..row.clone()
            })
            .collect(),
        permissions: declared(&detail.permissions),
        application_permissions: declared(&detail.application_permissions),
        ..detail.clone()
    }
}

async fn detail(graph: &GraphClient, key: Uuid, now: Timestamp) -> Result<AppDetail> {
    let registration = registration(graph, key).await?;
    let enterprise = match &registration {
        Some(registration) => principal_by_app_id(graph, object_id(&registration.app_id)?).await?,
        None => principal(graph, key).await?,
    };
    let registration = match (registration, &enterprise) {
        (Some(registration), _) => Some(registration),
        (None, Some(principal)) => self::registration(graph, object_id(&principal.app_id)?).await?,
        (None, None) => return Err(no_application(key)),
    };
    let application_permissions = match &enterprise {
        Some(principal) => held_application_permissions(graph, principal).await?,
        None => Vec::new(),
    };
    let enterprise_row = enterprise.as_ref().map(|principal| EnterpriseRow {
        id: principal.id.clone(),
        account_enabled: principal.account_enabled,
        assignment_required: principal.app_role_assignment_required,
    });
    let Some(registration) = registration else {
        let principal = enterprise.unwrap_or_default();
        return Ok(AppDetail {
            display_name: principal.display_name,
            app_id: principal.app_id,
            id: String::new(),
            sign_in_audience: String::new(),
            created_date_time: String::new(),
            enterprise_application: enterprise_row,
            redirect_uris: Vec::new(),
            secrets: Vec::new(),
            certificates: Vec::new(),
            owners: Vec::new(),
            permissions: Vec::new(),
            application_permissions,
        });
    };
    let id = object_id(&registration.id)?;
    let owners: Vec<Owner> = graph
        .read_list(
            &["applications", &id.to_string(), "owners"],
            &[("$select", "id,displayName,userPrincipalName")],
            None,
            READ,
        )
        .await?;
    let mut permissions = Vec::new();
    let (reader, mut progress) =
        graph.count_items(registration.required_resource_access.len(), "APIs");
    for entry in &registration.required_resource_access {
        let api_app_id = text(entry, "resourceAppId");
        let api = match Uuid::parse_str(api_app_id) {
            Ok(api_app_id) => principal_by_app_id(&reader, api_app_id).await?,
            Err(_) => None,
        }
        .unwrap_or_default();
        progress.advance();
        let access = entry.get("resourceAccess").and_then(Value::as_array);
        for permission in access.into_iter().flatten() {
            let (permission_id, role) =
                (text(permission, "id"), text(permission, "type") == "Role");
            let offered = if role {
                &api.app_roles
            } else {
                &api.oauth2_permission_scopes
            };
            permissions.push(DeclaredRow {
                api_app_id: api_app_id.to_owned(),
                api_display_name: api.display_name.clone(),
                kind: if role { "application" } else { "delegated" },
                id: permission_id.to_owned(),
                name: offered
                    .iter()
                    .find(|offered| offered.id.eq_ignore_ascii_case(permission_id))
                    .map(|offered| offered.value.clone())
                    .unwrap_or_default(),
            });
        }
    }
    let redirect_uris = [Platform::Web, Platform::Spa, Platform::Public]
        .into_iter()
        .flat_map(|platform| {
            platform
                .uris(&registration)
                .iter()
                .map(move |uri| RedirectRow {
                    platform: platform.key(),
                    uri: uri.clone(),
                })
        })
        .collect();
    Ok(AppDetail {
        redirect_uris,
        secrets: key_rows(&registration.password_credentials, now),
        certificates: key_rows(&registration.key_credentials, now),
        owners: owners
            .into_iter()
            .map(|owner| OwnerRow {
                id: owner.id,
                display_name: owner.display_name,
                user_principal_name: owner.user_principal_name,
            })
            .collect(),
        permissions,
        application_permissions,
        display_name: registration.display_name,
        app_id: registration.app_id,
        id: registration.id,
        sign_in_audience: registration.sign_in_audience,
        created_date_time: registration.created_date_time,
        enterprise_application: enterprise_row,
    })
}

/// The application permissions an enterprise application holds, with the
/// name each API gives them. An API that can no longer be read keeps its
/// row, with the ids alone.
async fn held_application_permissions(
    graph: &GraphClient,
    principal: &Principal,
) -> Result<Vec<DeclaredRow>> {
    let id = object_id(&principal.id)?;
    let held: Vec<Assigned> = graph
        .read_list(
            &["servicePrincipals", &id.to_string(), "appRoleAssignments"],
            &[("$top", "999")],
            None,
            READ,
        )
        .await?;
    let mut apis: Vec<(String, Principal)> = Vec::new();
    let mut rows = Vec::new();
    let (reader, mut progress) = graph.count_items(held.len(), "permissions");
    for assigned in &held {
        let known = apis
            .iter()
            .position(|(resource, _)| resource.eq_ignore_ascii_case(&assigned.resource_id));
        let api = match known {
            Some(index) => &apis[index].1,
            None => {
                let api = match Uuid::parse_str(&assigned.resource_id) {
                    Ok(resource) => principal_by_id(&reader, resource).await?,
                    Err(_) => None,
                }
                .unwrap_or_default();
                apis.push((assigned.resource_id.clone(), api));
                &apis[apis.len() - 1].1
            }
        };
        rows.push(DeclaredRow {
            api_app_id: api.app_id.clone(),
            api_display_name: api.display_name.clone(),
            kind: "application",
            id: assigned.app_role_id.clone(),
            name: api
                .app_roles
                .iter()
                .find(|role| role.id.eq_ignore_ascii_case(&assigned.app_role_id))
                .map(|role| role.value.clone())
                .unwrap_or_default(),
        });
        progress.advance();
    }
    Ok(rows)
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

fn write_detail(mut writer: impl Write, detail: &AppDetail) -> Result<()> {
    writeln!(
        writer,
        "Name:            {}",
        sanitize(&detail.display_name)
    )?;
    writeln!(writer, "Application id:  {}", sanitize(&detail.app_id))?;
    if detail.id.is_empty() {
        writeln!(writer, "Registration:    held by another organisation")?;
    } else {
        writeln!(writer, "Object id:       {}", sanitize(&detail.id))?;
        writeln!(
            writer,
            "Audience:        {}",
            sanitize(&detail.sign_in_audience)
        )?;
        writeln!(
            writer,
            "Created:         {}",
            sanitize(&detail.created_date_time)
        )?;
    }
    match &detail.enterprise_application {
        Some(enterprise) => writeln!(
            writer,
            "Enterprise application: {} (enabled: {}, assignment required: {})",
            sanitize(&enterprise.id),
            yes_no(enterprise.account_enabled),
            yes_no(enterprise.assignment_required)
        )?,
        None => writeln!(writer, "Enterprise application: none in this tenant")?,
    }
    if !detail.redirect_uris.is_empty() {
        writeln!(writer, "Redirect addresses:")?;
        for row in &detail.redirect_uris {
            writeln!(writer, "  {}  {}", row.platform, sanitize(&row.uri))?;
        }
    }
    for (title, rows) in [
        ("Secrets", &detail.secrets),
        ("Certificates", &detail.certificates),
    ] {
        if rows.is_empty() {
            continue;
        }
        writeln!(writer, "{title}:")?;
        for row in rows {
            writeln!(
                writer,
                "  {}  expires {} ({})  key id {}",
                sanitize(&row.display_name),
                sanitize(&row.end_date_time),
                match row.days_left {
                    Some(1) => "1 day left".to_owned(),
                    Some(days) if days < 0 => format!("expired {} days ago", -days),
                    Some(days) => format!("{days} days left"),
                    None => "end unknown".to_owned(),
                },
                sanitize(&row.key_id)
            )?;
        }
    }
    if !detail.owners.is_empty() {
        writeln!(writer, "Owners:")?;
        for row in &detail.owners {
            writeln!(
                writer,
                "  {} <{}> ({})",
                sanitize(&row.display_name),
                sanitize(&row.user_principal_name),
                sanitize(&row.id)
            )?;
        }
    }
    for (heading, rows) in [
        ("Declared permissions:", &detail.permissions),
        (
            "Application permissions held:",
            &detail.application_permissions,
        ),
    ] {
        if rows.is_empty() {
            continue;
        }
        writeln!(writer, "{heading}")?;
        for row in rows {
            let api = sanitize(&row.api_display_name);
            let name = sanitize(&row.name);
            writeln!(
                writer,
                "  {}  {}  {}",
                if api.is_empty() {
                    sanitize(&row.api_app_id)
                } else {
                    api
                },
                row.kind,
                if name.is_empty() {
                    sanitize(&row.id)
                } else {
                    name
                }
            )?;
        }
    }
    Ok(())
}

/// `entra app get`: one application in full.
pub async fn show(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    app: &str,
    now: Timestamp,
) -> Result<()> {
    let detail = detail(graph, check_app(app)?, now).await?;
    match output.format {
        OutputFormat::Json => {
            let value = output.wrapped_json_value(&detail, wrap_detail)?;
            write_pretty_json(writer, &value)
        }
        OutputFormat::Plain => {
            let record = serde_json::to_value(&detail)?;
            write_plain_record(
                &mut writer,
                DETAIL_FIELDS.iter().map(|field| (*field, &record[*field])),
            )
        }
        OutputFormat::Table => write_detail(writer, &detail),
    }
}

/// One deleted app registration or enterprise application.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedAppRow {
    pub id: String,
    pub kind: &'static str,
    pub app_id: String,
    pub display_name: String,
    pub deleted_date_time: String,
}

async fn deleted_items(graph: &GraphClient, kind: &str) -> Result<Vec<Registration>> {
    graph
        .read_list(
            &["directory", "deletedItems", kind],
            &[("$select", "id,appId,displayName,deletedDateTime")],
            None,
            READ,
        )
        .await
}

/// `entra app deleted`: the app registrations and enterprise applications
/// Microsoft Entra still keeps. Each is restored by itself.
pub async fn show_deleted(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
) -> Result<()> {
    let mut rows = Vec::new();
    for (kind, route) in [
        ("registration", "microsoft.graph.application"),
        ("enterprise application", "microsoft.graph.servicePrincipal"),
    ] {
        rows.extend(
            deleted_items(graph, route)
                .await?
                .into_iter()
                .map(|app| DeletedAppRow {
                    id: app.id,
                    kind,
                    app_id: app.app_id,
                    display_name: app.display_name,
                    deleted_date_time: app.deleted_date_time,
                }),
        );
    }
    rows.sort_by(|a, b| {
        b.deleted_date_time
            .cmp(&a.deleted_date_time)
            .then_with(|| a.display_name.cmp(&b.display_name))
            .then_with(|| b.kind.cmp(a.kind))
    });
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(&rows, |row, id| DeletedAppRow {
            display_name: wrap_text(&row.display_name, id),
            ..row.clone()
        })?;
        return write_pretty_json(writer, &value);
    }
    if rows.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No deleted application is kept.")?;
        return Ok(());
    }
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                sanitize(&row.display_name),
                row.kind.to_owned(),
                sanitize(&row.deleted_date_time),
                sanitize(&row.app_id),
                sanitize(&row.id),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::APPS_DELETED, &table)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use wiremock::matchers::{body_json, body_partial_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::{nobody, options, Typed};

    const OBJ: &str = "00000000-0000-4000-8000-0000000000d1";
    const APP: &str = "00000000-0000-4000-8000-0000000000c1";
    const SP: &str = "00000000-0000-4000-8000-0000000000c2";
    const API_SP: &str = "00000000-0000-4000-8000-0000000000c3";
    const PERSON: &str = "00000000-0000-4000-8000-0000000000b1";
    const KEY: &str = "00000000-0000-4000-8000-0000000000e1";
    const OTHER_KEY: &str = "00000000-0000-4000-8000-0000000000e2";
    const SCOPE_READ: &str = "00000000-0000-4000-8000-0000000000f1";
    const SCOPE_SEND: &str = "00000000-0000-4000-8000-0000000000f2";
    const ROLE_ALL: &str = "00000000-0000-4000-8000-0000000000f3";
    /// A certificate's worth of base64 that decodes to bytes starting 0x30.
    const CERTIFICATE: &str = "MAoCAQECAQICAQM=";

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    fn now() -> Timestamp {
        "2026-12-30T12:00:00Z".parse().unwrap()
    }

    fn flags(yes: bool) -> WriteFlags {
        WriteFlags {
            yes,
            dry_run: false,
        }
    }

    async fn run_as(
        graph: &GraphClient,
        command: &AppChange,
        asker: &mut Typed,
        format: OutputFormat,
    ) -> (Result<()>, String) {
        let mut written = Vec::new();
        let outcome =
            run_app_change(&mut written, &options(format), graph, command, now(), asker).await;
        (outcome, String::from_utf8(written).unwrap())
    }

    async fn run(
        server: &MockServer,
        command: &AppChange,
        format: OutputFormat,
    ) -> (Result<()>, String) {
        run_as(&graph_for(server), command, &mut nobody(), format).await
    }

    async fn changes(server: &MockServer) -> Vec<(String, String)> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() != "GET")
            .map(|request| (request.method.to_string(), request.url.path().to_owned()))
            .collect()
    }

    fn missing() -> ResponseTemplate {
        ResponseTemplate::new(404).set_body_json(json!({
            "error": { "code": "Request_ResourceNotFound", "message": "Resource does not exist." }
        }))
    }

    fn registration_json() -> Value {
        json!({
            "id": OBJ, "appId": APP, "displayName": "Payroll sync",
            "signInAudience": "AzureADMyOrg", "createdDateTime": "2025-01-01T00:00:00Z",
            "web": { "redirectUris": ["https://old.example.test/cb", "https://keep.example.test/cb"] },
            "spa": { "redirectUris": [] },
            "publicClient": null,
            "passwordCredentials": [
                { "keyId": KEY, "displayName": "old", "endDateTime": "2027-01-09T12:00:00Z" }
            ],
            "keyCredentials": [
                { "keyId": OTHER_KEY, "displayName": "CN=payroll", "endDateTime": "2026-12-29T12:00:00Z",
                  "type": "AsymmetricX509Cert", "usage": "Verify", "key": null }
            ],
            "requiredResourceAccess": [
                { "resourceAppId": GRAPH_APP_ID,
                  "resourceAccess": [ { "id": SCOPE_READ, "type": "Scope" } ] }
            ]
        })
    }

    fn principal_json(enabled: bool) -> Value {
        json!({
            "id": SP, "appId": APP, "displayName": "Payroll sync",
            "accountEnabled": enabled, "appRoleAssignmentRequired": false,
            "appRoles": [ { "id": ROLE_ALL, "value": "Payroll.Admin", "displayName": "Payroll admins" } ],
            "oauth2PermissionScopes": []
        })
    }

    async fn mount_registration(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(query_param("$select", REGISTRATION))
            .respond_with(ResponseTemplate::new(200).set_body_json(registration_json()))
            .mount(server)
            .await;
    }

    async fn mount_principal(server: &MockServer, enabled: bool) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(principal_json(enabled)))
            .mount(server)
            .await;
    }

    /// Microsoft Graph as an API: found by application id, not by object id.
    async fn mount_api(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{GRAPH_APP_ID}")))
            .respond_with(missing())
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", format!("appId eq '{GRAPH_APP_ID}'")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "value": [ {
                "id": API_SP, "appId": GRAPH_APP_ID, "displayName": "Microsoft Graph",
                "appRoles": [ { "id": ROLE_ALL, "value": "User.Read.All" } ],
                "oauth2PermissionScopes": [
                    { "id": SCOPE_READ, "value": "User.Read" },
                    { "id": SCOPE_SEND, "value": "Mail.Send" }
                ]
            } ] })),
            )
            .mount(server)
            .await;
    }

    /// The application permissions the enterprise application holds.
    async fn mount_held_roles(server: &MockServer, held: Value) {
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignments"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": held })))
            .mount(server)
            .await;
    }

    async fn mount_grants(server: &MockServer, scope: Option<&str>) {
        let grants: Vec<Value> = scope
            .into_iter()
            .map(|scope| {
                json!({ "id": "gr-_1", "clientId": SP, "resourceId": API_SP,
                        "consentType": "AllPrincipals", "principalId": null, "scope": scope })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/v1.0/oauth2PermissionGrants"))
            .and(query_param("$filter", format!("clientId eq '{SP}'")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": grants })))
            .mount(server)
            .await;
    }

    async fn mount_person(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directoryObjects/{PERSON}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": "#microsoft.graph.user", "id": PERSON,
                "displayName": "Alex Example", "userPrincipalName": "alex@example.test"
            })))
            .mount(server)
            .await;
    }

    /// A deleted registration and its enterprise application, which a live
    /// tenant kept as two deleted items.
    async fn mount_deleted(server: &MockServer) {
        for (kind, id) in [
            ("microsoft.graph.application", OBJ),
            ("microsoft.graph.servicePrincipal", SP),
        ] {
            let item = json!({
                "id": id, "appId": APP, "displayName": "Old app",
                "deletedDateTime": "2026-12-29T08:00:00Z"
            });
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/directory/deletedItems/{kind}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [item] })))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/directory/deletedItems/{kind}/{id}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(item))
                .mount(server)
                .await;
        }
    }

    #[tokio::test]
    async fn a_restored_registration_names_its_enterprise_application_which_is_restored_by_itself()
    {
        let server = MockServer::start().await;
        mount_deleted(&server).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/directory/deletedItems/microsoft.graph.application/{SP}"
            )))
            .respond_with(missing())
            .mount(&server)
            .await;
        for id in [OBJ, SP] {
            Mock::given(method("POST"))
                .and(path(format!("/v1.0/directory/deletedItems/{id}/restore")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": id })))
                .mount(&server)
                .await;
        }
        let restore = |id: &str| AppChange::Restore {
            id: id.into(),
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &restore(OBJ), OutputFormat::Table).await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!(
                "Restored the app registration Old app (application {APP}).\nIts enterprise application is still deleted: 'entra app restore {SP}' restores it.\n"
            )
        );
        let (outcome, written) = run(&server, &restore(SP), OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\trestored\n"), "{written}");
        assert!(
            written.contains("kind\tenterprise application\n"),
            "{written}"
        );
        let (outcome, _) = run(&server, &restore(PERSON), OutputFormat::Plain).await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("entra app deleted"));
        assert_eq!(
            changes(&server).await,
            [OBJ, SP].map(|id| (
                "POST".to_owned(),
                format!("/v1.0/directory/deletedItems/{id}/restore")
            ))
        );
    }

    fn pem(directory: &std::path::Path, name: &str, text: &str) -> PathBuf {
        let file = directory.join(name);
        std::fs::write(&file, text).unwrap();
        file
    }

    #[test]
    fn arguments_are_checked_before_sign_in_and_a_private_key_never_passes() {
        let app = || OBJ.to_owned();
        let refused = |command: AppChange, expected: &str| {
            let message = command.validate().unwrap_err().to_string();
            assert!(message.contains(expected), "{message}");
        };
        refused(
            AppChange::Delete {
                app: "Payroll sync".into(),
                flags: flags(true),
            },
            "never by name",
        );
        refused(
            AppChange::AddSecret {
                app: app(),
                name: None,
                days: 0,
                flags: flags(true),
            },
            "--days takes 1 to 730",
        );
        refused(
            AppChange::Update {
                app: app(),
                name: None,
                add_redirect_uri: vec![],
                remove_redirect_uri: vec![],
                platform: Platform::Web,
                flags: flags(true),
            },
            "nothing to change",
        );
        refused(
            AppChange::Update {
                app: app(),
                name: None,
                add_redirect_uri: vec!["not an address".into()],
                remove_redirect_uri: vec![],
                platform: Platform::Web,
                flags: flags(true),
            },
            "redirect address",
        );
        refused(
            AppChange::RequireAssignment {
                app: app(),
                on: false,
                off: false,
                flags: flags(true),
            },
            "--on or --off",
        );
        refused(
            AppChange::Grant {
                app: app(),
                api: None,
                scope: vec![],
                user: None,
                flags: flags(true),
            },
            "--scope",
        );
        refused(
            AppChange::Grant {
                app: app(),
                api: Some("Microsoft Graph".into()),
                scope: vec!["User.Read".into()],
                user: None,
                flags: flags(true),
            },
            "--api takes",
        );
        refused(
            AppChange::Revoke {
                app: app(),
                api: None,
                scope: vec![],
                all: false,
                user: None,
                flags: flags(true),
            },
            "--all",
        );
        refused(
            AppChange::Assign {
                app: app(),
                principal: "Alex Example".into(),
                role: None,
                flags: flags(true),
            },
            "never by name",
        );
        refused(
            AppChange::RemoveSecret {
                app: app(),
                key_id: "old".into(),
                flags: flags(true),
            },
            "key id",
        );

        let directory = tempfile::tempdir().unwrap();
        let certificate =
            "-----BEGIN CERTIFICATE-----\nMAoCAQEC\nAQICAQM=\n-----END CERTIFICATE-----\n"
                .to_owned();
        let good = pem(directory.path(), "cert.pem", &certificate);
        assert_eq!(read_certificate(&good).unwrap(), CERTIFICATE);
        let with_key = pem(
            directory.path(),
            "both.pem",
            &format!(
                "{certificate}-----BEGIN PRIVATE KEY-----\nMAoCAQEC\n-----END PRIVATE KEY-----\n"
            ),
        );
        let add = |file: PathBuf| AppChange::AddCertificate {
            app: app(),
            file,
            name: None,
            flags: flags(true),
        };
        refused(add(with_key), "private key never leaves");
        let encrypted = pem(
            directory.path(),
            "key.pem",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAoCAQEC\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        refused(add(encrypted), "private key never leaves");
        let binary = directory.path().join("cert.der");
        std::fs::write(&binary, [0x30, 0x82, 0xff, 0xfe]).unwrap();
        refused(add(binary), "not PEM text");
        refused(
            add(pem(directory.path(), "two.pem", &certificate.repeat(2))),
            "more than one",
        );
        refused(
            add(pem(directory.path(), "empty.pem", "hello")),
            "no PEM certificate",
        );
        refused(add(directory.path().join("absent.pem")), "could not read");
        add(good).validate().unwrap();
    }

    #[tokio::test]
    async fn a_secret_is_added_with_one_request_and_shown_once() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/applications/{OBJ}/addPassword")))
            .and(body_json(json!({ "passwordCredential": {
                "displayName": "CI pipeline", "endDateTime": "2027-03-30T12:00:00Z"
            } })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keyId": OTHER_KEY, "displayName": "CI pipeline",
                "endDateTime": "2027-03-30T12:00:00Z", "secretText": "s3cret~value"
            })))
            .mount(&server)
            .await;
        let command = AppChange::AddSecret {
            app: OBJ.into(),
            name: Some("CI pipeline".into()),
            days: 90,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &command, OutputFormat::Json).await;
        outcome.unwrap();
        let report = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        assert_eq!(report["outcome"], "added");
        assert_eq!(report["secretText"], "s3cret~value");
        assert_eq!(report["keyId"], OTHER_KEY);
        let (_, written) = run(&server, &command, OutputFormat::Table).await;
        assert!(written.contains("Secret: s3cret~value\n"), "{written}");
        assert!(written.contains("shown once"), "{written}");

        let dry = AppChange::AddSecret {
            app: OBJ.into(),
            name: None,
            days: 90,
            flags: WriteFlags {
                yes: false,
                dry_run: true,
            },
        };
        let (outcome, written) = run(&server, &dry, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Would add a client secret to Payroll sync"),
            "{written}"
        );
        assert_eq!(changes(&server).await.len(), 2);
    }

    #[tokio::test]
    async fn a_lost_or_empty_answer_to_a_new_secret_is_unknown_and_never_sent_again() {
        for answer in [
            ResponseTemplate::new(503),
            ResponseTemplate::new(200).set_body_json(json!({ "keyId": OTHER_KEY })),
        ] {
            let server = MockServer::start().await;
            mount_registration(&server).await;
            Mock::given(method("POST"))
                .respond_with(answer)
                .mount(&server)
                .await;
            let command = AppChange::AddSecret {
                app: OBJ.into(),
                name: None,
                days: 30,
                flags: flags(true),
            };
            let (outcome, written) = run(&server, &command, OutputFormat::Json).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
            let message = error.to_string();
            assert!(message.contains(&format!("application {OBJ}")), "{message}");
            assert!(message.contains("entra app remove-secret"), "{message}");
            assert!(!message.contains("Payroll"), "{message}");
            assert!(written.is_empty());
            assert_eq!(changes(&server).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn a_refused_change_names_the_permission_and_its_flag() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": { "code": "Authorization_RequestDenied", "message": "Insufficient privileges." }
            })))
            .mount(&server)
            .await;
        let command = AppChange::RemoveSecret {
            app: OBJ.into(),
            key_id: KEY.into(),
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &command, OutputFormat::Json).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("Application.ReadWrite.All"), "{message}");
        assert!(message.contains("--apps-write"), "{message}");
        let absent = AppChange::RemoveSecret {
            app: OBJ.into(),
            key_id: OTHER_KEY.into(),
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &absent, OutputFormat::Json).await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("no client secret"));
        assert_eq!(changes(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn delete_asks_for_the_application_id_refuses_its_own_application_and_settles_a_lost_answer(
    ) {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        let command = AppChange::Delete {
            app: OBJ.into(),
            flags: flags(false),
        };
        let graph = graph_for(&server);

        let mut wrong = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run_as(&graph, &command, &mut wrong, OutputFormat::Table).await;
        assert!(outcome.unwrap_err().to_string().contains("not confirmed"));
        assert!(
            wrong.1[0].contains("Type the application (client) id"),
            "{}",
            wrong.1[0]
        );
        assert!(changes(&server).await.is_empty());

        let own = graph_for(&server).with_client_id(&APP.to_uppercase());
        let (outcome, _) = run_as(&own, &command, &mut nobody(), OutputFormat::Table).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("signed in through"));
        assert!(changes(&server).await.is_empty());

        Mock::given(method("DELETE"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let mut right = Typed(vec![APP], Vec::new());
        let (outcome, written) = run_as(&graph, &command, &mut right, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tdeleted\n"), "{written}");
        assert_eq!(
            changes(&server).await,
            [("DELETE".to_owned(), format!("/v1.0/applications/{OBJ}"))]
        );

        // The answer is lost and the one read finds the registration gone.
        let lost = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(registration_json()))
            .up_to_n_times(1)
            .mount(&lost)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(missing())
            .mount(&lost)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(504))
            .mount(&lost)
            .await;
        let sure = AppChange::Delete {
            app: OBJ.into(),
            flags: flags(true),
        };
        let (outcome, written) = run(&lost, &sure, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tdeleted\n"), "{written}");
        assert!(written.contains("confirmedByReading\ttrue\n"), "{written}");
        assert_eq!(changes(&lost).await.len(), 1);
    }

    #[test]
    fn a_role_without_a_value_is_called_by_its_name_or_id() {
        let role = |value: &str, name: &str| Permission {
            id: ROLE_ALL.into(),
            value: value.into(),
            display_name: name.into(),
        };
        assert_eq!(role("Payroll.Read", "Payroll").label(), "Payroll.Read");
        assert_eq!(role("", "Payroll").label(), "Payroll");
        assert_eq!(role("", " ").label(), ROLE_ALL);
    }

    #[tokio::test]
    async fn a_rename_does_not_need_the_redirect_addresses() {
        let server = MockServer::start().await;
        let mut registration = registration_json();
        registration["web"] = Value::Null;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(registration))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(body_json(json!({ "displayName": "Renamed" })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let update = |add: Vec<String>| AppChange::Update {
            app: OBJ.into(),
            name: Some("Renamed".into()),
            add_redirect_uri: add,
            remove_redirect_uri: vec![],
            platform: Platform::Web,
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &update(vec![]), OutputFormat::Plain).await;
        outcome.unwrap();
        let add = update(vec!["https://app.example.test/cb".into()]);
        let (outcome, _) = run(&server, &add, OutputFormat::Plain).await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("without its redirect addresses"));
    }

    #[tokio::test]
    async fn update_sends_only_the_list_that_differs_and_nothing_when_nothing_does() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(body_json(json!({ "web": { "redirectUris": [
                "https://keep.example.test/cb", "https://new.example.test/cb"
            ] } })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let command = AppChange::Update {
            app: OBJ.into(),
            name: Some("Payroll sync".into()),
            add_redirect_uri: vec![
                "https://new.example.test/cb".into(),
                "https://keep.example.test/cb".into(),
            ],
            remove_redirect_uri: vec!["https://old.example.test/cb".into()],
            platform: Platform::Web,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &command, OutputFormat::Json).await;
        outcome.unwrap();
        let report = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        assert_eq!(report["outcome"], "updated");
        assert_eq!(report["changed"], json!(["web"]));

        let nothing = AppChange::Update {
            app: OBJ.into(),
            name: Some("Payroll sync".into()),
            add_redirect_uri: vec!["https://keep.example.test/cb".into()],
            remove_redirect_uri: vec!["https://gone.example.test/cb".into()],
            platform: Platform::Web,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &nothing, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        assert_eq!(changes(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn a_certificate_is_added_beside_the_ones_held_and_removed_by_key_id() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(query_param("$select", "keyCredentials"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keyCredentials": [ {
                "keyId": OTHER_KEY, "type": "AsymmetricX509Cert", "usage": "Verify",
                "key": "MAoCAQQCAQUCAQY=", "displayName": "CN=payroll", "customKeyIdentifier": null
            } ] })),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(body_json(json!({ "keyCredentials": [
                { "keyId": OTHER_KEY, "type": "AsymmetricX509Cert", "usage": "Verify",
                  "key": "MAoCAQQCAQUCAQY=", "displayName": "CN=payroll" },
                { "type": "AsymmetricX509Cert", "usage": "Verify", "key": CERTIFICATE }
            ] })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(body_json(json!({ "keyCredentials": [] })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let directory = tempfile::tempdir().unwrap();
        let file = pem(
            directory.path(),
            "cert.pem",
            &format!("-----BEGIN CERTIFICATE-----\n{CERTIFICATE}\n-----END CERTIFICATE-----\n"),
        );
        let add = AppChange::AddCertificate {
            app: OBJ.into(),
            file,
            name: None,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &add, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(
            written.contains("outcome\tadded\n") && written.contains("certificates\t2\n"),
            "{written}"
        );

        let held = pem(
            directory.path(),
            "held.pem",
            "-----BEGIN CERTIFICATE-----\nMAoCAQQCAQUCAQY=\n-----END CERTIFICATE-----\n",
        );
        let again = AppChange::AddCertificate {
            app: OBJ.into(),
            file: held,
            name: None,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &again, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");

        let remove = AppChange::RemoveCertificate {
            app: OBJ.into(),
            key_id: OTHER_KEY.to_uppercase(),
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &remove, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tremoved\n"), "{written}");
        let absent = AppChange::RemoveCertificate {
            app: OBJ.into(),
            key_id: KEY.into(),
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &absent, OutputFormat::Plain).await;
        assert!(outcome.unwrap_err().to_string().contains("no certificate"));
        assert_eq!(changes(&server).await.len(), 2);
    }

    #[tokio::test]
    async fn consent_is_created_when_there_is_none_and_asks_for_the_application_id() {
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_api(&server).await;
        mount_grants(&server, None).await;
        Mock::given(method("POST"))
            .and(path("/v1.0/oauth2PermissionGrants"))
            .and(body_json(json!({
                "clientId": SP, "consentType": "AllPrincipals", "resourceId": API_SP,
                "scope": "User.Read Mail.Send"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": "gr-_1" })))
            .mount(&server)
            .await;
        let command = AppChange::Grant {
            app: SP.into(),
            api: None,
            scope: vec!["user.read".into(), "Mail.Send".into(), "User.Read".into()],
            user: None,
            flags: flags(false),
        };
        let mut asker = Typed(vec![APP], Vec::new());
        let (outcome, written) = run_as(
            &graph_for(&server),
            &command,
            &mut asker,
            OutputFormat::Json,
        )
        .await;
        outcome.unwrap();
        assert!(
            asker.1[0].contains(
                "act for everyone in the tenant on Microsoft Graph with: User.Read Mail.Send"
            ),
            "{}",
            asker.1[0]
        );
        assert!(asker.1[0].contains("Type the application (client) id"));
        let report = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        assert_eq!(report["outcome"], "granted");
        assert_eq!(report["granted"], json!(["User.Read", "Mail.Send"]));

        let unknown = AppChange::Grant {
            app: SP.into(),
            api: None,
            scope: vec!["Files.Read".into()],
            user: None,
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &unknown, OutputFormat::Json).await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("offers no delegated permission"));
        assert_eq!(changes(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn consent_held_is_extended_reduced_and_deleted_and_never_emptied_for_its_own_application(
    ) {
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_api(&server).await;
        mount_grants(&server, Some("User.Read openid")).await;
        Mock::given(method("PATCH"))
            .and(path("/v1.0/oauth2PermissionGrants/gr-_1"))
            .and(body_json(json!({ "scope": "User.Read openid Mail.Send" })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/v1.0/oauth2PermissionGrants/gr-_1"))
            .and(body_json(json!({ "scope": "User.Read" })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1.0/oauth2PermissionGrants/gr-_1"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let grant = |scope: &[&str]| AppChange::Grant {
            app: SP.into(),
            api: Some("graph".into()),
            scope: scope.iter().map(|name| (*name).to_owned()).collect(),
            user: None,
            flags: flags(true),
        };
        let revoke = |scope: &[&str], all: bool| AppChange::Revoke {
            app: SP.into(),
            api: None,
            scope: scope.iter().map(|name| (*name).to_owned()).collect(),
            all,
            user: None,
            flags: flags(true),
        };
        let (outcome, written) = run(
            &server,
            &grant(&["User.Read", "Mail.Send"]),
            OutputFormat::Plain,
        )
        .await;
        outcome.unwrap();
        assert!(written.contains("granted\t[\"Mail.Send\"]\n"), "{written}");
        let (outcome, written) = run(&server, &grant(&["User.Read"]), OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");

        // A scope the API no longer offers can still be taken away.
        let (outcome, written) = run(
            &server,
            &revoke(&["OpenID", "Sites.Read.All"], false),
            OutputFormat::Plain,
        )
        .await;
        outcome.unwrap();
        assert!(written.contains("revoked\t[\"openid\"]\n"), "{written}");
        let (outcome, written) =
            run(&server, &revoke(&["Mail.Send"], false), OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");

        let own = graph_for(&server).with_client_id(APP);
        let (outcome, _) =
            run_as(&own, &revoke(&[], true), &mut nobody(), OutputFormat::Plain).await;
        assert_eq!(outcome.unwrap_err().metadata().0, "NotWritable");
        let (outcome, written) = run(&server, &revoke(&[], true), OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\trevoked\n"), "{written}");
        assert_eq!(
            changes(&server)
                .await
                .iter()
                .map(|(verb, _)| verb.as_str())
                .collect::<Vec<_>>(),
            ["PATCH", "PATCH", "DELETE"]
        );
    }

    #[tokio::test]
    async fn an_application_permission_is_granted_and_taken_away_by_its_assignment() {
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_api(&server).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignments"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignments"
            )))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "value": [ {
                "id": "as-_9", "principalId": SP, "resourceId": API_SP, "appRoleId": ROLE_ALL
            } ] })),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{API_SP}/appRoleAssignedTo"
            )))
            .and(body_json(
                json!({ "principalId": SP, "resourceId": API_SP, "appRoleId": ROLE_ALL }),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": "as-_9" })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{API_SP}/appRoleAssignedTo/as-_9"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let grant = AppChange::GrantRole {
            app: SP.into(),
            role: "user.read.all".into(),
            api: None,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &grant, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(
            written.contains("outcome\tgranted\n")
                && written.contains("permission\tUser.Read.All\n"),
            "{written}"
        );
        let (outcome, written) = run(&server, &grant, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        let revoke = AppChange::RevokeRole {
            app: SP.into(),
            role: "User.Read.All".into(),
            api: None,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &revoke, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\trevoked\n"), "{written}");
        assert_eq!(changes(&server).await.len(), 2);
    }

    #[tokio::test]
    async fn a_person_is_assigned_once_and_removed_by_the_assignment_graph_named() {
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_person(&server).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignedTo"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignedTo"
            )))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "value": [ {
                "id": "as-_7", "principalId": PERSON, "resourceId": SP, "appRoleId": ROLE_ALL
            } ] })),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignedTo"
            )))
            .and(body_partial_json(
                json!({ "principalId": PERSON, "resourceId": SP }),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": "as-_7" })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignedTo/as-_7"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let assign = |role: Option<&str>| AppChange::Assign {
            app: SP.into(),
            principal: PERSON.into(),
            role: role.map(str::to_owned),
            flags: flags(true),
        };
        let unassign = AppChange::Unassign {
            app: SP.into(),
            principal: PERSON.into(),
            role: None,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &unassign, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        let (outcome, written) = run(
            &server,
            &assign(Some("payroll admins")),
            OutputFormat::Plain,
        )
        .await;
        outcome.unwrap();
        assert!(written.contains("outcome\tassigned\n"), "{written}");
        assert!(
            written.contains(&format!("appRoleId\t{ROLE_ALL}\n")),
            "{written}"
        );
        let posted = server.received_requests().await.unwrap();
        let body: Value = posted
            .iter()
            .find(|request| request.method.as_str() == "POST")
            .unwrap()
            .body_json()
            .unwrap();
        assert_eq!(body["appRoleId"], ROLE_ALL);
        let (outcome, written) = run(&server, &assign(None), OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        let (outcome, _) = run(&server, &assign(Some("Nonesuch")), OutputFormat::Plain).await;
        assert!(outcome.unwrap_err().to_string().contains("defines no role"));
        let (outcome, written) = run(&server, &unassign, OutputFormat::Table).await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!("Alex Example <alex@example.test> (user {PERSON}) no longer holds the role Payroll.Admin of Payroll sync (application {APP}).\n")
        );
        assert_eq!(changes(&server).await.len(), 2);
    }

    #[test]
    fn declared_permissions_change_only_the_entry_of_their_api() {
        let other = json!({ "resourceAppId": APP, "resourceAccess": [ { "id": ROLE_ALL, "type": "Role" } ] });
        let current = vec![
            other.clone(),
            json!({ "resourceAppId": GRAPH_APP_ID, "resourceAccess": [ { "id": SCOPE_READ, "type": "Scope" } ] }),
        ];
        let read = (SCOPE_READ.to_owned(), "Scope");
        let send = (SCOPE_SEND.to_owned(), "Scope");
        // The same id as a role is another permission.
        let read_as_role = (SCOPE_READ.to_owned(), "Role");
        assert_eq!(
            declared(&current, GRAPH_APP_ID, std::slice::from_ref(&read), true),
            None
        );
        assert_eq!(
            declared(&current, GRAPH_APP_ID, std::slice::from_ref(&send), false),
            None
        );
        assert_eq!(
            declared(
                &current,
                GRAPH_APP_ID,
                std::slice::from_ref(&read_as_role),
                false
            ),
            None
        );
        assert_eq!(
            declared(
                &current,
                GRAPH_APP_ID,
                &[read.clone(), send.clone(), read_as_role],
                true
            )
            .unwrap()[1],
            json!({ "resourceAppId": GRAPH_APP_ID, "resourceAccess": [
                { "id": SCOPE_READ, "type": "Scope" }, { "id": SCOPE_SEND, "type": "Scope" },
                { "id": SCOPE_READ, "type": "Role" }
            ] })
        );
        // The last permission of an API takes the API's entry with it.
        assert_eq!(
            declared(&current, GRAPH_APP_ID, &[read], false).unwrap(),
            vec![other.clone()]
        );
        assert_eq!(
            declared(std::slice::from_ref(&other), GRAPH_APP_ID, &[send], true).unwrap(),
            vec![
                other,
                json!({ "resourceAppId": GRAPH_APP_ID, "resourceAccess": [ { "id": SCOPE_SEND, "type": "Scope" } ] })
            ]
        );
    }

    #[tokio::test]
    async fn a_declared_permission_is_added_with_the_whole_list() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        mount_api(&server).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .and(body_json(json!({ "requiredResourceAccess": [ {
                "resourceAppId": GRAPH_APP_ID, "resourceAccess": [
                    { "id": SCOPE_READ, "type": "Scope" }, { "id": SCOPE_SEND, "type": "Scope" },
                    { "id": ROLE_ALL, "type": "Role" }
                ]
            } ] })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let command = AppChange::AddPermission {
            app: OBJ.into(),
            api: None,
            scope: vec!["User.Read".into(), "Mail.Send".into()],
            role: vec!["User.Read.All".into()],
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &command, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tupdated\n"), "{written}");
        let none = AppChange::RemovePermission {
            app: OBJ.into(),
            api: None,
            scope: vec!["Mail.Send".into()],
            role: vec![],
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &none, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        assert_eq!(changes(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn an_enterprise_application_is_disabled_once_and_never_the_one_signed_in_through() {
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .and(body_json(json!({ "accountEnabled": false })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .and(body_json(json!({ "appRoleAssignmentRequired": true })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let disable = AppChange::Disable {
            app: SP.into(),
            flags: flags(true),
        };
        let enable = AppChange::Enable {
            app: SP.into(),
            flags: flags(true),
        };
        let own = graph_for(&server).with_client_id(APP);
        let (outcome, _) = run_as(&own, &disable, &mut nobody(), OutputFormat::Plain).await;
        assert_eq!(outcome.unwrap_err().metadata().0, "NotWritable");
        let (outcome, written) = run(&server, &enable, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        let (outcome, written) = run(&server, &disable, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tdisabled\n"), "{written}");

        let require = AppChange::RequireAssignment {
            app: SP.into(),
            on: true,
            off: false,
            flags: flags(false),
        };
        for asked in [
            flags(true),
            WriteFlags {
                yes: false,
                dry_run: true,
            },
        ] {
            let unasked = AppChange::RequireAssignment {
                app: SP.into(),
                on: true,
                off: false,
                flags: asked,
            };
            for format in [OutputFormat::Table, OutputFormat::Json] {
                let (outcome, written) = run_as(&own, &unasked, &mut nobody(), format).await;
                outcome.unwrap();
                assert!(
                    written.contains("can then no longer use entra"),
                    "{written}"
                );
            }
        }
        let mut asker = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run_as(&own, &require, &mut asker, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(
            asker.1[0].contains("can then no longer use entra"),
            "{}",
            asker.1[0]
        );
        let open = AppChange::RequireAssignment {
            app: SP.into(),
            on: false,
            off: true,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &open, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        // The disable, and one for each of the three runs that sent it.
        assert_eq!(changes(&server).await.len(), 4);
    }

    #[tokio::test]
    async fn an_application_of_another_organisation_has_no_registration_to_change() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{SP}")))
            .respond_with(missing())
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{APP}")))
            .respond_with(missing())
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .mount(&server)
            .await;
        mount_principal(&server, true).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", format!("appId eq '{APP}'")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "value": [principal_json(true)] })),
            )
            .mount(&server)
            .await;
        let command = AppChange::AddSecret {
            app: SP.into(),
            name: None,
            days: 30,
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &command, OutputFormat::Plain).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("another organisation"));

        // It can still be shown, and already has its enterprise application.
        mount_held_roles(&server, json!([])).await;
        let mut written = Vec::new();
        show(
            &mut written,
            &options(OutputFormat::Table),
            &graph_for(&server),
            SP,
            now(),
        )
        .await
        .unwrap();
        let written = String::from_utf8(written).unwrap();
        assert!(
            written.contains("Registration:    held by another organisation\n"),
            "{written}"
        );
        let principal = AppChange::CreatePrincipal {
            app: APP.into(),
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &principal, OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.contains("outcome\tunchanged\n"), "{written}");
        assert!(changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn an_application_is_created_and_shown_in_full_without_any_secret_value() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications"))
            .and(body_json(json!({
                "displayName": "Intranet", "signInAudience": "AzureADMyOrg",
                "spa": { "redirectUris": ["http://localhost:3000"] }
            })))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(json!({ "id": OBJ, "appId": APP })),
            )
            .mount(&server)
            .await;
        let create = AppChange::Create {
            name: " Intranet ".into(),
            redirect_uri: vec!["http://localhost:3000".into()],
            platform: Platform::Spa,
            multi_tenant: false,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &create, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Created the app registration Intranet.\n"),
            "{written}"
        );
        assert!(
            written.contains(&format!("entra app create-principal {APP}")),
            "{written}"
        );

        mount_registration(&server).await;
        mount_api(&server).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", format!("appId eq '{APP}'")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "value": [principal_json(false)] })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}/owners")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [ {
                "id": PERSON, "displayName": "Alex\u{202e} Example", "userPrincipalName": "alex@example.test"
            } ] })))
            .mount(&server)
            .await;
        mount_held_roles(
            &server,
            json!([{ "id": "as-_1", "principalId": SP, "resourceId": API_SP, "appRoleId": ROLE_ALL }]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{API_SP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": API_SP, "appId": GRAPH_APP_ID, "displayName": "Microsoft Graph",
                "appRoles": [ { "id": ROLE_ALL, "value": "User.Read.All" } ],
                "oauth2PermissionScopes": []
            })))
            .mount(&server)
            .await;
        let shown = |format| {
            let server = &server;
            async move {
                let mut written = Vec::new();
                show(
                    &mut written,
                    &options(format),
                    &graph_for(server),
                    OBJ,
                    now(),
                )
                .await
                .unwrap();
                String::from_utf8(written).unwrap()
            }
        };
        let table = shown(OutputFormat::Table).await;
        assert!(
            table.contains(&format!(
                "Enterprise application: {SP} (enabled: no, assignment required: no)\n"
            )),
            "{table}"
        );
        assert!(
            table.contains("  web  https://old.example.test/cb\n"),
            "{table}"
        );
        assert!(
            table.contains(&format!(
                "  old  expires 2027-01-09T12:00:00Z (10 days left)  key id {KEY}\n"
            )),
            "{table}"
        );
        assert!(
            table.contains(&format!("  Alex Example <alex@example.test> ({PERSON})\n")),
            "{table}"
        );
        assert!(
            table.contains("  Microsoft Graph  delegated  User.Read\n"),
            "{table}"
        );
        let record: Value = serde_json::from_str(&shown(OutputFormat::Json).await).unwrap();
        let detail = &record["results"];
        assert_eq!(detail["certificates"][0]["daysLeft"], -1);
        assert_eq!(detail["permissions"][0]["name"], "User.Read");
        assert_eq!(
            detail["applicationPermissions"],
            json!([{ "apiAppId": GRAPH_APP_ID, "apiDisplayName": "Microsoft Graph",
                     "kind": "application", "id": ROLE_ALL, "name": "User.Read.All" }])
        );
        assert!(
            table.contains(
                "Application permissions held:\n  Microsoft Graph  application  User.Read.All\n"
            ),
            "{table}"
        );
        assert_eq!(detail["enterpriseApplication"]["accountEnabled"], false);
        let plain = shown(OutputFormat::Plain).await;
        assert!(
            plain.starts_with(&format!(
                "displayName\tPayroll sync\nappId\t{APP}\nid\t{OBJ}\n"
            )),
            "{plain}"
        );

        mount_deleted(&server).await;
        let mut written = Vec::new();
        show_deleted(
            &mut written,
            &options(OutputFormat::Plain),
            &graph_for(&server),
        )
        .await
        .unwrap();
        assert_eq!(
            String::from_utf8(written).unwrap(),
            format!(
                "Old app\tregistration\t2026-12-29T08:00:00Z\t{APP}\t{OBJ}\nOld app\tenterprise application\t2026-12-29T08:00:00Z\t{APP}\t{SP}\n"
            )
        );
    }

    #[tokio::test]
    async fn an_application_is_not_assigned_like_a_person_and_a_role_is_never_guessed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": SP, "appId": APP, "displayName": "Payroll API",
                "accountEnabled": true, "appRoleAssignmentRequired": false,
                "appRoles": [
                    { "id": ROLE_ALL, "value": "Payroll.Admin", "displayName": "Payroll" },
                    { "id": SCOPE_SEND, "value": "Payroll.Read", "displayName": "Payroll" }
                ],
                "oauth2PermissionScopes": []
            })))
            .mount(&server)
            .await;
        // The principal named is another application.
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directoryObjects/{API_SP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": "#microsoft.graph.servicePrincipal", "id": API_SP,
                "displayName": "Night job"
            })))
            .mount(&server)
            .await;
        mount_person(&server).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignedTo"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .mount(&server)
            .await;
        let assign = |principal: &str, role: &str, dry_run: bool| AppChange::Assign {
            app: SP.into(),
            principal: principal.into(),
            role: Some(role.into()),
            flags: WriteFlags {
                yes: !dry_run,
                dry_run,
            },
        };
        for command in [
            assign(API_SP, "Payroll.Admin", false),
            AppChange::Unassign {
                app: SP.into(),
                principal: API_SP.into(),
                role: None,
                flags: flags(true),
            },
        ] {
            let (outcome, _) = run(&server, &command, OutputFormat::Json).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.metadata().0, "NotWritable");
            assert!(error.to_string().contains("grant-role"), "{error}");
        }

        // Two roles share the display name: neither is picked.
        let (outcome, _) = run(
            &server,
            &assign(PERSON, "payroll", true),
            OutputFormat::Json,
        )
        .await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("more than one role"), "{message}");
        // The value names one of them, and the plan says which.
        let (outcome, written) = run(
            &server,
            &assign(PERSON, "payroll.read", true),
            OutputFormat::Table,
        )
        .await;
        outcome.unwrap();
        assert!(written.contains("with the role Payroll.Read"), "{written}");
        assert!(changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn what_was_confirmed_is_what_is_sent_or_nothing_is() {
        // The registration gains a redirect address while the question waits.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(registration_json()))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        let mut later = registration_json();
        later["web"]["redirectUris"] = json!([
            "https://old.example.test/cb",
            "https://keep.example.test/cb",
            "https://someone-else.example.test/cb"
        ]);
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(later))
            .mount(&server)
            .await;
        let update = AppChange::Update {
            app: OBJ.into(),
            name: None,
            add_redirect_uri: vec!["https://new.example.test/cb".into()],
            remove_redirect_uri: Vec::new(),
            platform: Platform::Web,
            flags: flags(false),
        };
        let mut typed = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run_as(
            &graph_for(&server),
            &update,
            &mut typed,
            OutputFormat::Table,
        )
        .await;
        let message = outcome.unwrap_err().to_string();
        assert!(
            message.contains("changed while the question waited"),
            "{message}"
        );
        assert!(
            typed.1[0].contains("add \"https://new.example.test/cb\""),
            "{}",
            typed.1[0]
        );
        assert!(changes(&server).await.is_empty());

        // Nothing moved: the one request goes out.
        let server = MockServer::start().await;
        mount_registration(&server).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let mut typed = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run_as(
            &graph_for(&server),
            &update,
            &mut typed,
            OutputFormat::Table,
        )
        .await;
        outcome.unwrap();
    }

    #[tokio::test]
    async fn an_update_names_each_address_and_says_which_was_not_there() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        let update = AppChange::Update {
            app: OBJ.into(),
            name: None,
            add_redirect_uri: vec!["https://new.example.test/cb".into()],
            remove_redirect_uri: vec![
                "https://old.example.test/cb".into(),
                "https://typo.example.test/cb".into(),
            ],
            platform: Platform::Web,
            flags: WriteFlags {
                yes: false,
                dry_run: true,
            },
        };
        let (outcome, written) = run(&server, &update, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.contains(
                "add \"https://new.example.test/cb\" and remove \"https://old.example.test/cb\" as redirect address(es) of the web platform"
            ),
            "{written}"
        );
        let (outcome, written) = run(&server, &update, OutputFormat::Json).await;
        outcome.unwrap();
        let report = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        assert_eq!(report["notFound"], json!(["https://typo.example.test/cb"]));
        assert_eq!(report["added"], json!(["https://new.example.test/cb"]));
        assert_eq!(report["removed"], json!(["https://old.example.test/cb"]));
        assert_eq!(
            report["redirectUris"],
            json!([
                "https://keep.example.test/cb",
                "https://new.example.test/cb"
            ])
        );

        // Only a mistyped address: nothing to send, and it says why.
        let nothing = AppChange::Update {
            app: OBJ.into(),
            name: None,
            add_redirect_uri: Vec::new(),
            remove_redirect_uri: vec!["https://typo.example.test/cb".into()],
            platform: Platform::Web,
            flags: flags(true),
        };
        let (outcome, written) = run(&server, &nothing, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.contains("It has no web redirect address \"https://typo.example.test/cb\""),
            "{written}"
        );
        assert!(changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_revoke_says_whose_consent_it_is_and_which_names_were_not_held() {
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_api(&server).await;
        mount_grants(&server, Some("User.Read Mail.Send")).await;
        let revoke = AppChange::Revoke {
            app: SP.into(),
            api: None,
            scope: vec!["Mail.Send".into(), "Mail.Sned".into()],
            all: false,
            user: None,
            flags: WriteFlags {
                yes: false,
                dry_run: true,
            },
        };
        let (outcome, written) = run(&server, &revoke, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.contains("held for everyone in the tenant"),
            "{written}"
        );
        assert!(
            written.contains("Mail.Send, leaving: User.Read"),
            "{written}"
        );
        let (outcome, written) = run(&server, &revoke, OutputFormat::Json).await;
        outcome.unwrap();
        let report = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        assert_eq!(report["consentType"], "AllPrincipals");
        assert_eq!(report["revoked"], json!(["Mail.Send"]));
        assert_eq!(report["notHeld"], json!(["Mail.Sned"]));
        assert!(changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn only_the_permissions_that_change_are_named_as_a_change() {
        let server = MockServer::start().await;
        mount_registration(&server).await;
        mount_api(&server).await;
        // User.Read is declared already; Mail.Send is not.
        let add = AppChange::AddPermission {
            app: OBJ.into(),
            api: None,
            scope: vec!["User.Read".into(), "Mail.Send".into()],
            role: Vec::new(),
            flags: WriteFlags {
                yes: false,
                dry_run: true,
            },
        };
        let (outcome, written) = run(&server, &add, OutputFormat::Json).await;
        outcome.unwrap();
        let report = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        assert_eq!(report["permissions"], json!(["Mail.Send"]));
        assert_eq!(report["alreadyDeclared"], json!(["User.Read"]));
        let (outcome, written) = run(&server, &add, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.contains("these permissions of Microsoft Graph: Mail.Send."),
            "{written}"
        );
    }

    #[tokio::test]
    async fn a_certificate_shows_its_fingerprint_and_a_held_one_without_its_key_stops_the_change() {
        let directory = tempfile::tempdir().unwrap();
        let file = pem(
            directory.path(),
            "cert.pem",
            &format!("-----BEGIN CERTIFICATE-----\n{CERTIFICATE}\n-----END CERTIFICATE-----\n"),
        );
        let add = |dry_run: bool| AppChange::AddCertificate {
            app: OBJ.into(),
            file: file.clone(),
            name: None,
            flags: WriteFlags {
                yes: !dry_run,
                dry_run,
            },
        };
        for (key, refused) in [(json!("MAoCAQQCAQUCAQY="), false), (Value::Null, true)] {
            let server = MockServer::start().await;
            mount_registration(&server).await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .and(query_param("$select", "keyCredentials"))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    json!({ "keyCredentials": [ {
                    "keyId": OTHER_KEY, "type": "AsymmetricX509Cert", "usage": "Verify", "key": key
                } ] }),
                ))
                .mount(&server)
                .await;
            let (outcome, written) = run(&server, &add(!refused), OutputFormat::Table).await;
            if refused {
                let message = outcome.unwrap_err().to_string();
                assert!(message.contains("without its public key"), "{message}");
            } else {
                outcome.unwrap();
                assert!(
                    written.contains("the SHA-256 fingerprint 7892180A23BD9C77173B918F771E45AF0A5A1FCDA536B233DE77E110E8C2B726"),
                    "{written}"
                );
            }
            assert!(changes(&server).await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_read_that_answers_with_another_application_changes_nothing() {
        // By object id: the answer is some other registration.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/applications/{OBJ}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": SP, "appId": APP, "displayName": "Somebody else's"
            })))
            .mount(&server)
            .await;
        let delete = AppChange::Delete {
            app: OBJ.into(),
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &delete, OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("another object"), "{message}");
        assert!(changes(&server).await.is_empty());

        // By application id: the filter returned a row for another one.
        assert!(only_this_app(
            vec![Registration {
                id: OBJ.into(),
                app_id: SP.into(),
                ..Registration::default()
            }],
            Uuid::parse_str(APP).unwrap(),
            |row| &row.app_id,
        )
        .is_err());
        // Two rows for the same application id: none is picked.
        let twice = vec![
            Registration {
                id: OBJ.into(),
                app_id: APP.into(),
                ..Registration::default()
            },
            Registration {
                id: SP.into(),
                app_id: APP.to_uppercase(),
                ..Registration::default()
            },
        ];
        let error = only_this_app(twice, Uuid::parse_str(APP).unwrap(), |row| &row.app_id)
            .unwrap_err()
            .to_string();
        assert!(error.contains("more than one object"), "{error}");

        // A deleted object that is not the one asked for is not restored.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/directory/deletedItems/microsoft.graph.application/{OBJ}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": SP, "appId": APP, "displayName": "Old app"
            })))
            .mount(&server)
            .await;
        let restore = AppChange::Restore {
            id: OBJ.into(),
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &restore, OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("another object"), "{message}");
        assert!(changes(&server).await.is_empty());
    }

    fn grants_answer(grants: Value) -> Mock {
        Mock::given(method("GET"))
            .and(path("/v1.0/oauth2PermissionGrants"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": grants })))
    }

    fn revoke_all(yes: bool) -> AppChange {
        AppChange::Revoke {
            app: SP.into(),
            api: None,
            scope: Vec::new(),
            all: true,
            user: None,
            flags: flags(yes),
        }
    }

    #[tokio::test]
    async fn a_grant_that_gained_a_scope_while_the_question_waited_is_not_deleted() {
        let grant = |scope: &str| {
            json!([{ "id": "gr-_1", "clientId": SP, "resourceId": API_SP,
                     "consentType": "AllPrincipals", "principalId": null, "scope": scope }])
        };
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_api(&server).await;
        // The first read shows one scope; by the second another was added.
        // Both plans delete the same grant, and only one of them was shown.
        grants_answer(grant("User.Read"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        grants_answer(grant("User.Read Mail.Send"))
            .mount(&server)
            .await;
        let mut asker = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run_as(
            &graph_for(&server),
            &revoke_all(false),
            &mut asker,
            OutputFormat::Table,
        )
        .await;
        let message = outcome.unwrap_err().to_string();
        assert!(
            message.contains("changed while the question waited"),
            "{message}"
        );
        assert!(changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_grant_is_changed_only_when_it_is_this_applications_and_holds_its_scopes() {
        for (grants, expected) in [
            // A grant of another client in the answer.
            (
                json!([{ "id": "gr-_9", "clientId": API_SP, "resourceId": API_SP,
                         "consentType": "AllPrincipals", "scope": "User.Read" }]),
                "a grant of another application",
            ),
            // One that does not say whose it is.
            (
                json!([{ "id": "gr-_9", "resourceId": API_SP,
                         "consentType": "AllPrincipals", "scope": "User.Read" }]),
                "a grant of another application",
            ),
            // Two for the same API and the same people.
            (
                json!([
                    { "id": "gr-_1", "clientId": SP, "resourceId": API_SP,
                      "consentType": "AllPrincipals", "scope": "User.Read" },
                    { "id": "gr-_2", "clientId": SP, "resourceId": API_SP,
                      "consentType": "AllPrincipals", "scope": "Mail.Send" }
                ]),
                "more than one delegated permission grant",
            ),
            // The scopes left out: not the same as none.
            (
                json!([{ "id": "gr-_1", "clientId": SP, "resourceId": API_SP,
                         "consentType": "AllPrincipals" }]),
                "without its scopes",
            ),
        ] {
            let server = MockServer::start().await;
            mount_principal(&server, true).await;
            mount_api(&server).await;
            grants_answer(grants).mount(&server).await;
            let grant = AppChange::Grant {
                app: SP.into(),
                api: None,
                scope: vec!["Mail.Send".into()],
                user: None,
                flags: flags(true),
            };
            for command in [grant, revoke_all(true)] {
                let (outcome, _) = run(&server, &command, OutputFormat::Table).await;
                let message = outcome.unwrap_err().to_string();
                assert!(message.contains(expected), "{message}");
            }
            assert!(changes(&server).await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_list_or_a_state_graph_left_out_is_not_read_as_empty() {
        // The certificates did not come back: adding one would replace
        // whatever the application holds.
        let directory = tempfile::tempdir().unwrap();
        let file = pem(
            directory.path(),
            "new.pem",
            &format!("-----BEGIN CERTIFICATE-----\n{CERTIFICATE}\n-----END CERTIFICATE-----\n"),
        );
        for keys in [json!({}), json!({ "keyCredentials": null })] {
            let server = MockServer::start().await;
            mount_registration(&server).await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .and(query_param("$select", "keyCredentials"))
                .respond_with(ResponseTemplate::new(200).set_body_json(keys))
                .mount(&server)
                .await;
            let add = AppChange::AddCertificate {
                app: OBJ.into(),
                file: file.clone(),
                name: None,
                flags: flags(true),
            };
            let (outcome, _) = run(&server, &add, OutputFormat::Table).await;
            let message = outcome.unwrap_err().to_string();
            assert!(message.contains("without its certificates"), "{message}");
            assert!(changes(&server).await.is_empty());
        }

        // The declared permissions, the permissions of one API in them, and
        // the redirect addresses of a platform.
        let add_permission = AppChange::AddPermission {
            app: OBJ.into(),
            api: None,
            scope: vec!["Mail.Send".into()],
            role: Vec::new(),
            flags: flags(true),
        };
        let update = |platform: Platform| AppChange::Update {
            app: OBJ.into(),
            name: None,
            add_redirect_uri: vec!["https://new.example.test/cb".into()],
            remove_redirect_uri: Vec::new(),
            platform,
            flags: flags(true),
        };
        let without = |property: &str| {
            let mut registration = registration_json();
            registration.as_object_mut().unwrap().remove(property);
            registration
        };
        let mut no_access = registration_json();
        no_access["requiredResourceAccess"][0]
            .as_object_mut()
            .unwrap()
            .remove("resourceAccess");
        let mut no_uris = registration_json();
        no_uris["web"] = json!({ "homePageUrl": null });
        for (registration, command, expected) in [
            (
                without("requiredResourceAccess"),
                add_permission.clone(),
                "without its declared permissions",
            ),
            (
                no_access,
                add_permission,
                "without its declared permissions of one API",
            ),
            (
                without("web"),
                update(Platform::Web),
                "without its redirect addresses",
            ),
            (
                no_uris,
                update(Platform::Web),
                "without its redirect addresses",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/applications/{OBJ}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(registration))
                .mount(&server)
                .await;
            mount_api(&server).await;
            let (outcome, _) = run(&server, &command, OutputFormat::Table).await;
            let message = outcome.unwrap_err().to_string();
            assert!(message.contains(expected), "{message}");
            assert!(changes(&server).await.is_empty());
        }

        // Whether it is enabled, and whether it requires assignment.
        let mut stateless = principal_json(false);
        stateless.as_object_mut().unwrap().remove("accountEnabled");
        stateless
            .as_object_mut()
            .unwrap()
            .remove("appRoleAssignmentRequired");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(stateless))
            .mount(&server)
            .await;
        for command in [
            AppChange::Enable {
                app: SP.into(),
                flags: flags(true),
            },
            AppChange::RequireAssignment {
                app: SP.into(),
                on: false,
                off: true,
                flags: flags(true),
            },
        ] {
            let (outcome, _) = run(&server, &command, OutputFormat::Table).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.metadata().0, "NotWritable");
            assert!(error.to_string().contains("did not say"), "{error}");
        }
        assert!(changes(&server).await.is_empty());
    }

    #[tokio::test]
    async fn an_assignment_of_another_application_is_never_the_one_removed() {
        // `revoke-role`: a row for another principal with the same role.
        let server = MockServer::start().await;
        mount_principal(&server, true).await;
        mount_api(&server).await;
        mount_held_roles(
            &server,
            json!([{ "id": "as-_9", "principalId": API_SP, "resourceId": API_SP,
                     "appRoleId": ROLE_ALL }]),
        )
        .await;
        let revoke = AppChange::RevokeRole {
            app: SP.into(),
            role: "User.Read.All".into(),
            api: None,
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &revoke, OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(
            message.contains("an assignment of another application"),
            "{message}"
        );

        // `unassign`: a row of another application's assignments.
        mount_person(&server).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/servicePrincipals/{SP}/appRoleAssignedTo"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                { "id": "as-_8", "principalId": PERSON, "resourceId": API_SP,
                  "appRoleId": DEFAULT_ACCESS }
            ]})))
            .mount(&server)
            .await;
        let unassign = AppChange::Unassign {
            app: SP.into(),
            principal: PERSON.into(),
            role: None,
            flags: flags(true),
        };
        let (outcome, _) = run(&server, &unassign, OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(
            message.contains("an assignment of another application"),
            "{message}"
        );
        assert!(changes(&server).await.is_empty());
    }

    #[test]
    fn a_permission_is_found_by_id_first_and_never_as_one_of_two() {
        let api = Principal {
            app_id: GRAPH_APP_ID.into(),
            ..Principal::default()
        };
        let permission = |id: &str, value: &str| Permission {
            id: id.into(),
            value: value.into(),
            display_name: String::new(),
        };
        // Two names that differ only in case: neither is chosen.
        let offered = [
            permission(SCOPE_READ, "Files.Read"),
            permission(SCOPE_SEND, "files.read"),
        ];
        let error = find_permission(&offered, "Files.Read", "delegated permission", &api)
            .unwrap_err()
            .to_string();
        assert!(error.contains("more than one"), "{error}");
        assert_eq!(
            find_permission(&offered, SCOPE_SEND, "delegated permission", &api)
                .unwrap()
                .value,
            "files.read"
        );
        // A permission whose name is another one's id does not win over it.
        let offered = [
            permission(SCOPE_READ, SCOPE_SEND),
            permission(SCOPE_SEND, "Mail.Send"),
        ];
        assert_eq!(
            find_permission(&offered, SCOPE_SEND, "delegated permission", &api)
                .unwrap()
                .value,
            "Mail.Send"
        );
    }

    #[test]
    fn a_creation_answered_without_its_id_is_not_reported_as_created() {
        let mut report = ChangeReport::new("app-create-principal");
        let principal = Request::CreatePrincipal(json!({ "appId": APP }));
        assert!(absorb(&principal, &Value::Null, &mut report).is_err());
        assert!(absorb(&principal, &json!({}), &mut report).is_err());
        assert!(absorb(&principal, &json!({ "id": SP }), &mut report).is_ok());
        let registration = Request::Create(json!({ "displayName": "New" }));
        assert!(absorb(&registration, &json!({ "appId": APP }), &mut report).is_err());
        assert!(absorb(
            &registration,
            &json!({ "id": OBJ, "appId": APP }),
            &mut report
        )
        .is_ok());
    }

    #[test]
    fn the_application_a_token_names_is_spared_beside_the_configured_one() {
        use base64::Engine;
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(json!({ "appid": SP, "aud": "https://graph.microsoft.com" }).to_string());
        let token = format!("header.{claims}.signature");
        assert_eq!(crate::auth::token_application(&token).as_deref(), Some(SP));
        assert_eq!(crate::auth::token_application("opaque"), None);
        assert_eq!(crate::auth::token_application("a.!!!.c"), None);
        let graph = GraphClient::new("token", std::time::Duration::from_secs(5), false)
            .unwrap()
            .with_client_id(APP)
            .with_token_application(crate::auth::token_application(&token));
        assert!(graph.is_own_application(APP));
        assert!(graph.is_own_application(&SP.to_uppercase()));
        assert!(!graph.is_own_application(OBJ));
        assert!(!graph.is_own_application(""));
    }
}
