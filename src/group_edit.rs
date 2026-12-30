//! `entra group create` and `entra group update`: making a cloud group and
//! changing its name or description.

use std::io::Write;

use clap::Subcommand;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::change::{confirm, sent, unknown, ChangeReport, Confirm, Gate, Needs, Sent, WriteFlags};
use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, Access, GraphClient};
use crate::group_write::{refusal, usable_id, Guard, GUARD_FIELDS};
use crate::output::{sanitize, OutputOptions};
use crate::user_write::person;

const NEEDS: Needs = Needs {
    attempt: "change groups",
    scope: "Group.ReadWrite.All",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --groups-write'",
};

const READ: Access = Access {
    action: "look for the group",
    scope: "GroupMember.Read.All",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --groups-write' (or sign in again with 'entra auth login --directory --groups-write')",
};

/// The longest name and description Microsoft Entra takes.
const MAX_NAME: usize = 256;
const MAX_DESCRIPTION: usize = 1024;
const MAX_NICKNAME: usize = 64;

#[derive(Debug, Clone, Subcommand)]
pub enum GroupEdit {
    #[command(
        about = "Create a security group or a Microsoft 365 group (changes the directory)",
        long_about = "\
Create a cloud group with assigned membership: a security group, or with \
--m365 a Microsoft 365 group, which also gets a mailbox and a site. --owner \
names its first owner; without one the group may start with no owner, which \
'entra group list' reports as a finding.

The mail nickname must be unlike any other group's. Left out, it is made \
from the name with a random ending.

This changes the directory. The command shows what it is about to create and \
asks for yes; --yes skips the question and --dry-run sends nothing. The \
request is sent once and never repeated. --no-write refuses the command.

Needs Group.ReadWrite.All: sign in with 'entra auth login --directory \
--groups-write'.",
        after_help = "\
Examples:
  entra group create --name \"Project Falcon\" --owner alex@example.com --dry-run
  entra group create --name \"Falcon team\" --m365 --description \"Project Falcon\""
    )]
    Create {
        #[arg(long, value_name = "NAME", help = "The group's display name")]
        name: String,
        #[arg(long, value_name = "TEXT", help = "What the group is for")]
        description: Option<String>,
        #[arg(
            long,
            value_name = "ALIAS",
            help = "The mail nickname: letters, digits, '-', '_' and '.'; made from the name unless given"
        )]
        mail_nickname: Option<String>,
        #[arg(
            long,
            help = "Create a Microsoft 365 group instead of a security group"
        )]
        m365: bool,
        #[arg(
            long,
            value_name = "USER",
            help = "The first owner, by sign-in name, email address or object id"
        )]
        owner: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Change a cloud group's name or description (changes the directory)",
        long_about = "\
Change the display name or the description of a group managed in the cloud. \
An empty --description clears it. Groups synchronised from on-premises, \
distribution lists, mail-enabled security groups and role-assignable groups \
are refused, as for every group change.

The same confirmation, --yes, --dry-run and --no-write as the other group \
changes. Needs Group.ReadWrite.All.",
        after_help = "\
Examples:
  entra group update falcon@example.com --description \"Closed 2026\" --dry-run"
    )]
    Update {
        #[arg(value_name = "GROUP", help = "The group's email address or object id")]
        key: String,
        #[arg(long, value_name = "NAME", help = "The new display name")]
        name: Option<String>,
        #[arg(
            long,
            value_name = "TEXT",
            help = "The new description; empty clears it"
        )]
        description: Option<String>,
        #[command(flatten)]
        flags: WriteFlags,
    },
}

fn check_text(flag: &str, text: &str, maximum: usize) -> Result<()> {
    if text.chars().count() > maximum {
        return Err(EntraError::message(format!(
            "{flag} is longer than {maximum} characters"
        )));
    }
    if text.chars().any(char::is_control) {
        return Err(EntraError::message(format!(
            "{flag} contains a control character"
        )));
    }
    Ok(())
}

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(EntraError::message("--name is empty"));
    }
    check_text("--name", name, MAX_NAME)
}

fn check_nickname(nickname: &str) -> Result<()> {
    let plain = !nickname.is_empty()
        && nickname.len() <= MAX_NICKNAME
        && nickname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if plain {
        Ok(())
    } else {
        Err(EntraError::message(format!(
            "--mail-nickname takes 1 to {MAX_NICKNAME} letters, digits, '-', '_' and '.'"
        )))
    }
}

impl GroupEdit {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Create {
                name,
                description,
                mail_nickname,
                owner,
                ..
            } => {
                check_name(name)?;
                if let Some(description) = description {
                    check_text("--description", description, MAX_DESCRIPTION)?;
                }
                if let Some(nickname) = mail_nickname {
                    check_nickname(nickname)?;
                }
                if let Some(owner) = owner {
                    if owner.trim().is_empty() || is_name_key(owner) {
                        return Err(EntraError::message(
                            "--owner takes a sign-in name, email address or object id, never a name",
                        ));
                    }
                    odata_literal(owner)?;
                }
                Ok(())
            }
            Self::Update {
                key,
                name,
                description,
                ..
            } => {
                crate::group::check_group_key(key)?;
                if name.is_none() && description.is_none() {
                    return Err(EntraError::message(
                        "nothing to change; pass --name or --description",
                    ));
                }
                if let Some(name) = name {
                    check_name(name)?;
                }
                if let Some(description) = description {
                    check_text("--description", description, MAX_DESCRIPTION)?;
                }
                Ok(())
            }
        }
    }

    pub fn gate(&self) -> Gate {
        match self {
            Self::Create { flags, .. } => Gate {
                command: "group create",
                effect: "creates a group",
                flags: *flags,
            },
            Self::Update { flags, .. } => Gate {
                command: "group update",
                effect: "changes a group's name or description",
                flags: *flags,
            },
        }
    }
}

/// A mail nickname from a display name: its ASCII letters and digits in
/// lower case, runs of anything else as one hyphen, and a random ending so
/// that two groups of one name do not collide.
fn nickname_from(name: &str, suffix: &str) -> String {
    let mut stem = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            stem.push(c.to_ascii_lowercase());
        } else if !stem.is_empty() && !stem.ends_with('-') {
            stem.push('-');
        }
    }
    let stem: String = stem.chars().take(40).collect();
    let stem = stem.trim_matches('-');
    if stem.is_empty() {
        format!("group-{suffix}")
    } else {
        format!("{stem}-{suffix}")
    }
}

fn random_suffix() -> Result<String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|error| {
        EntraError::message(format!("could not draw a random mail nickname: {error}"))
    })?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Found {
    #[serde(default)]
    id: String,
    #[serde(default)]
    mail_nickname: Option<String>,
}

/// The groups that hold a mail nickname, at most two.
async fn with_nickname(graph: &GraphClient, nickname: &str) -> Result<Vec<Found>> {
    let filter = format!("mailNickname eq '{}'", odata_literal(nickname)?);
    graph
        .read_list(
            &["groups"],
            &[
                ("$filter", &filter),
                ("$select", "id,mailNickname"),
                ("$top", "2"),
            ],
            Some(2),
            READ,
        )
        .await
}

pub async fn run_group_edit(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    edit: &GroupEdit,
    asker: &mut dyn Confirm,
) -> Result<()> {
    match edit {
        GroupEdit::Create {
            name,
            description,
            mail_nickname,
            m365,
            owner,
            flags,
        } => {
            let name = name.trim();
            let nickname = match mail_nickname {
                Some(nickname) => {
                    if !with_nickname(graph, nickname).await?.is_empty() {
                        return Err(EntraError::message(
                            "another group already has that mail nickname; choose another, or leave --mail-nickname out",
                        ));
                    }
                    nickname.clone()
                }
                None => nickname_from(name, &random_suffix()?),
            };
            let owner = match owner {
                Some(key) => Some(person(graph, key).await?),
                None => None,
            };
            let kind = if *m365 { "Microsoft 365" } else { "security" };
            let mut body = json!({
                "displayName": name,
                "mailNickname": nickname,
                "mailEnabled": *m365,
                "securityEnabled": !*m365,
                "groupTypes": if *m365 { json!(["Unified"]) } else { json!([]) },
            });
            if let Some(description) = description.as_deref().filter(|text| !text.is_empty()) {
                body["description"] = Value::from(description);
            }
            let mut report = ChangeReport::new("group-create")
                .text("displayName", name)
                .field("mailNickname", nickname.clone())
                .field("kind", if *m365 { "microsoft365" } else { "security" });
            let described = body["description"].as_str().map(str::to_owned);
            if let Some(description) = &described {
                report = report.text("description", description);
            }
            // The owner's id reaches the request, so it is checked before
            // the question and not after it.
            let owner_id = match &owner {
                Some(owner) => Some(owner.uuid()?),
                None => None,
            };
            if let Some(owner) = &owner {
                report = report.field("ownerId", owner.id.clone());
            }
            let with_owner = match &owner {
                Some(owner) => format!(", owned by {}", owner.label()),
                None => " with no owner".to_owned(),
            };
            let plan = format!(
                "create the {kind} group {:?} (mail nickname {nickname}){}{with_owner}",
                sanitize(name),
                match &described {
                    Some(description) => format!(", described as {:?}", sanitize(description)),
                    None => String::new(),
                }
            );
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            let note = if *m365 {
                "A Microsoft 365 group also gets a mailbox and a SharePoint site."
            } else {
                ""
            };
            confirm(asker, *flags, &plan, note, "yes", "yes")?;
            let answered = match sent(graph.create_group(&body, owner_id).await, NEEDS)? {
                Sent::Done(answer) => match answer["id"].as_str() {
                    Some(id) if Uuid::parse_str(id).is_ok() => Ok(id.to_owned()),
                    _ => Err(
                        "Graph accepted the request and its answer held no object id".to_owned(),
                    ),
                },
                Sent::Unknown(reason) => Err(reason),
            };
            let id = match answered {
                Ok(id) => id,
                Err(reason) => {
                    // Only a nickname this run generated, with its random
                    // ending, proves whose group it is: one the operator
                    // chose could be somebody else's group by now. And
                    // only one match with a usable id settles it.
                    let found = match mail_nickname {
                        Some(_) => Vec::new(),
                        None => with_nickname(graph, &nickname).await.unwrap_or_default(),
                    };
                    match found.as_slice() {
                        // The answer must itself carry the nickname: a
                        // filter that was not applied proves nothing.
                        [one]
                            if Uuid::parse_str(&one.id).is_ok()
                                && one
                                    .mail_nickname
                                    .as_deref()
                                    .is_some_and(|held| held.eq_ignore_ascii_case(&nickname)) =>
                        {
                            report.set("confirmedByReading", true);
                            one.id.clone()
                        }
                        _ => {
                            return Err(unknown(
                                "create a group".to_owned(),
                                reason,
                                "Look for it with 'entra group search' before running again: a second run would create a second group",
                            ));
                        }
                    }
                }
            };
            report.set("outcome", "created");
            report.set("groupId", id.clone());
            report.write(
                writer,
                output,
                &format!(
                    "Created the {kind} group {:?} (group {id}).",
                    sanitize(name)
                ),
            )
        }
        GroupEdit::Update {
            key,
            name,
            description,
            flags,
        } => {
            let group = graph.get_group(key).await?;
            let id = usable_id(&group)?;
            let guard: Guard = graph.get_group_properties(id, GUARD_FIELDS).await?;
            if let Some(reason) = refusal(false, false, &group, &guard) {
                return Err(EntraError::NotWritable {
                    name: group.group.display_name.clone(),
                    id: group.group.id.clone(),
                    reason,
                });
            }
            let mut properties = Map::new();
            let mut changes = Vec::new();
            if let Some(name) = name.as_deref().map(str::trim) {
                if name != group.group.display_name {
                    properties.insert("displayName".into(), Value::from(name));
                    changes.push(format!("name it {:?}", sanitize(name)));
                }
            }
            if let Some(description) = description {
                if *description != group.description {
                    properties.insert(
                        "description".into(),
                        if description.is_empty() {
                            Value::Null
                        } else {
                            Value::from(description.as_str())
                        },
                    );
                    changes.push(if description.is_empty() {
                        "clear its description".to_owned()
                    } else {
                        format!("describe it as {:?}", sanitize(description))
                    });
                }
            }
            let label = format!(
                "{} ({} group {id})",
                sanitize(&group.group.display_name),
                group.group.kind().label()
            );
            let mut report = ChangeReport::new("group-update")
                .field("groupId", id.to_string())
                .text("displayName", &group.group.display_name)
                .field("changed", properties.keys().cloned().collect::<Vec<_>>())
                .field("values", Value::Object(properties.clone()));
            if properties.is_empty() {
                report.set("outcome", "unchanged");
                return report.write(
                    writer,
                    output,
                    &format!("{label} already has those values. Nothing was sent."),
                );
            }
            let plan = format!("change {label}: {}", changes.join(" and "));
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(asker, *flags, &plan, "", "yes", "yes")?;
            if let Sent::Unknown(reason) = sent(graph.update_group(id, &properties).await, NEEDS)? {
                // A read by object id does not lag, so it settles the matter.
                let now: Value = graph
                    .get_group_properties(id, &["id", "displayName", "description"])
                    .await
                    .map_err(|_| settle_failed(id, &reason))?;
                // An answer that is not this group proves nothing about it.
                let same_group = now["id"]
                    .as_str()
                    .is_some_and(|found| found.eq_ignore_ascii_case(&id.to_string()));
                if !same_group {
                    return Err(settle_failed(id, &reason));
                }
                // The property must be in the answer: one that is left
                // out is not one that was cleared.
                let matches = properties.iter().all(|(property, wanted)| {
                    match (now.get(property.as_str()), wanted) {
                        (None, _) => false,
                        (Some(have), Value::Null) => {
                            have.is_null() || have.as_str().is_some_and(str::is_empty)
                        }
                        (Some(have), wanted) => have == wanted,
                    }
                });
                if !matches {
                    return Err(settle_failed(id, &reason));
                }
                report.set("confirmedByReading", true);
            }
            report.set("outcome", "updated");
            report.write(writer, output, &format!("Changed {label}."))
        }
    }
}

fn settle_failed(id: Uuid, reason: &str) -> EntraError {
    unknown(
        format!("change group {id}"),
        reason.to_owned(),
        "See the group with 'entra group get'. Running the same command again is safe",
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use wiremock::matchers::{body_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::{nobody, options, Typed};
    use crate::output::OutputFormat;

    const GROUP: &str = "00000000-0000-4000-8000-000000000001";
    const OWNER: &str = "00000000-0000-4000-8000-0000000000b1";

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    async fn run(
        server: &MockServer,
        edit: &GroupEdit,
        asker: &mut dyn Confirm,
    ) -> (Result<()>, Value) {
        let mut written = Vec::new();
        let outcome = run_group_edit(
            &mut written,
            &options(OutputFormat::Json),
            &graph_for(server),
            edit,
            asker,
        )
        .await;
        (
            outcome,
            serde_json::from_slice(&written).unwrap_or(Value::Null),
        )
    }

    async fn changes(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() != "GET")
            .count()
    }

    /// Answers a search by mail nickname with one group that holds the
    /// nickname searched for, as Graph does when the filter is applied.
    struct Searched(Value);

    impl wiremock::Respond for Searched {
        fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
            let filter = request
                .url
                .query_pairs()
                .find(|(name, _)| name == "$filter")
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default();
            let nickname = filter
                .strip_prefix("mailNickname eq '")
                .and_then(|rest| rest.strip_suffix('\''))
                .unwrap_or_default();
            let mut group = self.0.clone();
            group["mailNickname"] = Value::from(nickname);
            ResponseTemplate::new(200).set_body_json(json!({ "value": [group] }))
        }
    }

    fn create(nickname: Option<&str>, m365: bool, owner: Option<&str>, yes: bool) -> GroupEdit {
        GroupEdit::Create {
            name: " Project Falcon ".into(),
            description: Some("The Falcon project".into()),
            mail_nickname: nickname.map(str::to_owned),
            m365,
            owner: owner.map(str::to_owned),
            flags: WriteFlags {
                yes,
                dry_run: false,
            },
        }
    }

    #[test]
    fn a_nickname_is_made_from_the_name_and_arguments_are_checked() {
        assert_eq!(
            nickname_from("Project  Falcon (EU)", "ab12cd34"),
            "project-falcon-eu-ab12cd34"
        );
        assert_eq!(nickname_from("Ünïcödé", "ab12cd34"), "n-c-d-ab12cd34");
        assert_eq!(nickname_from("日本", "ab12cd34"), "group-ab12cd34");
        assert_eq!(random_suffix().unwrap().len(), 8);
        assert!(create(Some("falcon.team_1"), false, None, true)
            .validate()
            .is_ok());
        assert!(create(Some("falcon team"), false, None, true)
            .validate()
            .is_err());
        assert!(create(None, false, Some("Alex Example"), true)
            .validate()
            .is_err());
        let nothing = GroupEdit::Update {
            key: GROUP.into(),
            name: None,
            description: None,
            flags: WriteFlags::default(),
        };
        assert!(nothing
            .validate()
            .unwrap_err()
            .to_string()
            .contains("nothing to change"));
        let named = GroupEdit::Update {
            key: "Project Falcon".into(),
            name: Some("x".into()),
            description: None,
            flags: WriteFlags::default(),
        };
        assert!(named.validate().is_err());
        assert_eq!(nothing.gate().command, "group update");
    }

    #[tokio::test]
    async fn a_security_group_is_created_once_with_its_first_owner() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .and(query_param("$filter", "mailNickname eq 'falcon'"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{OWNER}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": OWNER, "displayName": "Alex Example", "userPrincipalName": "alex@example.test"
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/groups"))
            .and(body_json(json!({
                "displayName": "Project Falcon",
                "description": "The Falcon project",
                "mailNickname": "falcon",
                "mailEnabled": false,
                "securityEnabled": true,
                "groupTypes": [],
                "owners@odata.bind": [format!("{}/v1.0/users/{OWNER}", server.uri())]
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": GROUP })))
            .expect(1)
            .mount(&server)
            .await;
        let mut asker = Typed(vec!["yes"], Vec::new());
        let (outcome, written) = run(
            &server,
            &create(Some("falcon"), false, Some(OWNER), false),
            &mut asker,
        )
        .await;
        outcome.unwrap();
        assert!(
            asker.1[0].contains("owned by Alex Example"),
            "{:?}",
            asker.1
        );
        assert_eq!(written["results"]["outcome"], "created");
        assert_eq!(written["results"]["groupId"], GROUP);
        assert_eq!(written["results"]["kind"], "security");
    }

    #[tokio::test]
    async fn a_taken_nickname_is_refused_and_an_unknown_outcome_is_settled_by_the_nickname() {
        let taken = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "value": [{ "id": GROUP }] })),
            )
            .mount(&taken)
            .await;
        let (outcome, _) = run(
            &taken,
            &create(Some("falcon"), true, None, true),
            &mut nobody(),
        )
        .await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("already has that mail nickname"));
        assert_eq!(changes(&taken).await, 0);

        // A generated nickname is not looked up first; after a 503 the one
        // search finds the group this run made.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/groups"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .respond_with(Searched(json!({ "id": GROUP })))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, written) = run(&server, &create(None, true, None, true), &mut nobody()).await;
        outcome.unwrap();
        assert_eq!(written["results"]["outcome"], "created");
        assert_eq!(written["results"]["kind"], "microsoft365");
        assert!(written["results"]["mailNickname"]
            .as_str()
            .unwrap()
            .starts_with("project-falcon-"));

        let lost = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&lost)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .mount(&lost)
            .await;
        let (outcome, _) = run(&lost, &create(None, false, None, true), &mut nobody()).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
        assert!(error.to_string().contains("second group"));
    }

    async fn mount_group(server: &MockServer, synced: bool) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{GROUP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": GROUP, "displayName": "Project Falcon", "description": "Old",
                "mailEnabled": false, "securityEnabled": true, "groupTypes": [],
                "onPremisesSyncEnabled": synced, "membershipRule": null, "isAssignableToRole": null
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn only_what_differs_is_sent_and_a_synced_group_is_refused() {
        let server = MockServer::start().await;
        mount_group(&server, false).await;
        Mock::given(method("PATCH"))
            .and(path(format!("/v1.0/groups/{GROUP}")))
            .and(body_json(json!({ "description": null })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let update = |name: Option<&str>, description: Option<&str>| GroupEdit::Update {
            key: GROUP.into(),
            name: name.map(str::to_owned),
            description: description.map(str::to_owned),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let (outcome, written) = run(
            &server,
            &update(Some("Project Falcon"), Some("")),
            &mut nobody(),
        )
        .await;
        outcome.unwrap();
        assert_eq!(written["results"]["outcome"], "updated");
        assert_eq!(written["results"]["changed"], json!(["description"]));
        let (outcome, written) = run(
            &server,
            &update(Some("Project Falcon"), Some("Old")),
            &mut nobody(),
        )
        .await;
        outcome.unwrap();
        assert_eq!(written["results"]["outcome"], "unchanged");
        assert_eq!(changes(&server).await, 1);

        let synced = MockServer::start().await;
        mount_group(&synced, true).await;
        let (outcome, _) = run(&synced, &update(Some("New"), None), &mut nobody()).await;
        assert_eq!(outcome.unwrap_err().metadata().0, "NotWritable");
        assert_eq!(changes(&synced).await, 0);
    }

    #[tokio::test]
    async fn a_lost_create_is_settled_only_by_one_group_under_a_generated_nickname() {
        // Two groups under the nickname, or one without an id, settle nothing.
        for found in [
            json!([{ "id": GROUP }, { "id": OWNER }]),
            json!([{ "id": "" }]),
            // One group, whose nickname is not the one searched for: a
            // filter that was not applied.
            json!([{ "id": GROUP, "mailNickname": "another-group" }]),
            json!([{ "id": GROUP }]),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1.0/groups"))
                .respond_with(ResponseTemplate::new(503))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1.0/groups"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": found })))
                .mount(&server)
                .await;
            let (outcome, _) = run(&server, &create(None, false, None, true), &mut nobody()).await;
            assert_eq!(outcome.unwrap_err().metadata().0, "WriteOutcomeUnknown");
        }

        // A nickname the operator chose is free before the request and is
        // never searched for afterwards: a group found under it then could
        // be somebody else's.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .and(query_param("$filter", "mailNickname eq 'falcon'"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/groups"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, _) = run(
            &server,
            &create(Some("falcon"), false, None, true),
            &mut nobody(),
        )
        .await;
        assert_eq!(outcome.unwrap_err().metadata().0, "WriteOutcomeUnknown");

        // An accepted request whose answer holds no id is settled the same
        // way, by the nickname that was posted.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/groups"))
            .respond_with(ResponseTemplate::new(201).set_body_string("{"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .respond_with(Searched(json!({ "id": GROUP })))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, written) =
            run(&server, &create(None, false, None, true), &mut nobody()).await;
        outcome.unwrap();
        assert_eq!(written["results"]["groupId"], GROUP);
        assert_eq!(written["results"]["confirmedByReading"], true);
        let requests = server.received_requests().await.unwrap();
        let posted: Value = serde_json::from_slice(&requests[0].body).unwrap();
        let searched = requests[1]
            .url
            .query_pairs()
            .find(|(name, _)| name == "$filter")
            .unwrap()
            .1
            .into_owned();
        assert_eq!(
            searched,
            format!(
                "mailNickname eq '{}'",
                posted["mailNickname"].as_str().unwrap()
            )
        );
    }

    #[tokio::test]
    async fn a_lost_update_is_settled_only_by_an_answer_that_holds_the_property() {
        let update = GroupEdit::Update {
            key: GROUP.into(),
            name: None,
            description: Some(String::new()),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        for (after, settled) in [
            // The description is not in the answer: nothing is known.
            (json!({ "id": GROUP }), false),
            (json!({ "id": GROUP, "description": "Old" }), false),
            (json!({ "id": OWNER, "description": null }), false),
            (json!({ "id": GROUP, "description": null }), true),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/groups/{GROUP}")))
                .and(query_param("$select", "id,displayName,description"))
                .respond_with(ResponseTemplate::new(200).set_body_json(after))
                .mount(&server)
                .await;
            mount_group(&server, false).await;
            Mock::given(method("PATCH"))
                .and(path(format!("/v1.0/groups/{GROUP}")))
                .respond_with(ResponseTemplate::new(504))
                .expect(1)
                .mount(&server)
                .await;
            let (outcome, written) = run(&server, &update, &mut nobody()).await;
            if settled {
                outcome.unwrap();
                assert_eq!(written["results"]["outcome"], "updated");
                assert_eq!(written["results"]["confirmedByReading"], true);
                assert_eq!(written["results"]["values"], json!({ "description": null }));
            } else {
                assert_eq!(outcome.unwrap_err().metadata().0, "WriteOutcomeUnknown");
            }
        }
    }
}
