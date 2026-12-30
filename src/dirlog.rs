//! The `entra log audit` command: the directory audit log, which records
//! who changed what in Microsoft Entra ID. It only reads.
//!
//! This is the log of the directory itself, read with the everyday sign-in.
//! The unified audit log of Microsoft 365, with its own sign-in, is the
//! `audit` commands.

use std::io::Write;

use clap::{Args, Subcommand};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::Value;

use crate::error::{EntraError, Result};
use crate::graph::{odata_literal, Access, GraphClient};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

const READ: Access = Access {
    action: "read the directory audit log",
    scope: "AuditLog.Read.All",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --directory' (or sign in again with 'entra auth login --directory')",
};

/// The most records one command reads.
const MAX_RECORDS: usize = 5000;

#[derive(Debug, Clone, Args)]
pub struct LogArgs {
    #[command(subcommand)]
    pub command: LogCommand,
}

#[derive(Debug, Clone, Args)]
pub struct AuditLog {
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = 1,
        help = "How many days back to read; a tenant without a premium licence keeps 7"
    )]
    pub days: u32,
    #[arg(
        long,
        value_name = "NAME",
        help = "Only one category, such as GroupManagement, UserManagement or RoleManagement"
    )]
    pub category: Option<String>,
    #[arg(
        long,
        value_name = "TEXT",
        help = "Only one activity, by its exact name, such as \"Add member to group\""
    )]
    pub activity: Option<String>,
    #[arg(
        long,
        value_name = "SIGN-IN-NAME",
        help = "Only what this person did, by sign-in name"
    )]
    pub actor: Option<String>,
    #[arg(
        long,
        value_name = "ID",
        help = "Only what was done to this object, by object id"
    )]
    pub target: Option<String>,
    #[arg(
        short = 'n',
        long,
        value_name = "N",
        default_value_t = 100,
        help = "Most records to show, newest first"
    )]
    pub top: usize,
}

#[derive(Debug, Clone, Subcommand)]
pub enum LogCommand {
    #[command(
        about = "Show who changed what in the directory, newest first",
        long_about = "\
Show the directory audit log: each change made in Microsoft Entra ID, with \
when, who or what made it, what it was made to, and whether it worked. \
Changes made with this tool appear here too, usually within a few minutes.

JSON keeps the properties each change modified, with their old and new \
values, under targets.

Needs AuditLog.Read.All, which 'entra auth login --directory' requests, and \
a role such as Reports Reader. A tenant without a premium licence keeps 7 \
days.",
        after_help = "\
Examples:
  entra log audit
  entra log audit --days 7 --category GroupManagement
  entra log audit --actor admin@example.com --json
  entra log audit --target 00000000-0000-4000-8000-000000000000"
    )]
    Audit(AuditLog),
}

impl LogCommand {
    pub fn validate(&self) -> Result<()> {
        let Self::Audit(args) = self;
        if args.days == 0 || args.days > 30 {
            return Err(EntraError::message("--days takes 1 to 30"));
        }
        if args.top == 0 || args.top > MAX_RECORDS {
            return Err(EntraError::message(format!(
                "--top takes 1 to {MAX_RECORDS}"
            )));
        }
        for (flag, value) in [
            ("--category", &args.category),
            ("--activity", &args.activity),
            ("--actor", &args.actor),
        ] {
            if let Some(value) = value {
                if value.trim().is_empty() {
                    return Err(EntraError::message(format!("{flag} is empty")));
                }
                odata_literal(value)?;
            }
        }
        if let Some(target) = &args.target {
            if uuid::Uuid::parse_str(target.trim()).is_err() {
                return Err(EntraError::message("--target takes an object id"));
            }
        }
        Ok(())
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        Some(columns::DIRECTORY_AUDIT)
    }
}

/// One property a change modified.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Modified {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub old_value: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub new_value: String,
}

/// One object a change was made to.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_principal_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub modified: Vec<Modified>,
}

/// One record of the directory audit log.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRow {
    pub id: String,
    pub activity_date_time: String,
    pub activity: String,
    pub category: String,
    pub result: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub result_reason: String,
    /// The person's sign-in name, or the application's name.
    pub actor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub actor_id: String,
    pub actor_is_application: bool,
    pub targets: Vec<Target>,
}

fn text(value: &Value, pointer: &str) -> String {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

impl AuditRow {
    fn from_graph(record: &Value) -> Self {
        let user = text(record, "/initiatedBy/user/userPrincipalName");
        let user_name = text(record, "/initiatedBy/user/displayName");
        let app = text(record, "/initiatedBy/app/displayName");
        let by_app = record
            .pointer("/initiatedBy/user")
            .is_none_or(Value::is_null);
        let targets = record["targetResources"]
            .as_array()
            .map(|targets| {
                targets
                    .iter()
                    .map(|target| Target {
                        id: text(target, "/id"),
                        kind: text(target, "/type"),
                        display_name: text(target, "/displayName"),
                        user_principal_name: text(target, "/userPrincipalName"),
                        modified: target["modifiedProperties"]
                            .as_array()
                            .map(|properties| {
                                properties
                                    .iter()
                                    .map(|property| Modified {
                                        name: text(property, "/displayName"),
                                        old_value: text(property, "/oldValue"),
                                        new_value: text(property, "/newValue"),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            id: text(record, "/id"),
            activity_date_time: text(record, "/activityDateTime"),
            activity: text(record, "/activityDisplayName"),
            category: text(record, "/category"),
            result: text(record, "/result"),
            result_reason: text(record, "/resultReason"),
            actor: if by_app {
                app
            } else if user.is_empty() {
                user_name
            } else {
                user
            },
            actor_id: if by_app {
                text(record, "/initiatedBy/app/servicePrincipalId")
            } else {
                text(record, "/initiatedBy/user/id")
            },
            actor_is_application: by_app,
            targets,
        }
    }

    /// Everything in a record but its ids and times is directory text.
    fn wrap_untrusted(&self, id: &str) -> Self {
        let wrap = |text: &str| crate::model::wrap_text(text, id);
        Self {
            activity: wrap(&self.activity),
            result_reason: wrap(&self.result_reason),
            actor: wrap(&self.actor),
            targets: self
                .targets
                .iter()
                .map(|target| Target {
                    display_name: wrap(&target.display_name),
                    user_principal_name: wrap(&target.user_principal_name),
                    modified: target
                        .modified
                        .iter()
                        .map(|modified| Modified {
                            name: wrap(&modified.name),
                            old_value: wrap(&modified.old_value),
                            new_value: wrap(&modified.new_value),
                        })
                        .collect(),
                    ..target.clone()
                })
                .collect(),
            ..self.clone()
        }
    }

    /// The targets as one cell: each by name, else sign-in name, else id.
    fn target_cell(&self) -> String {
        self.targets
            .iter()
            .map(|target| {
                [
                    &target.display_name,
                    &target.user_principal_name,
                    &target.id,
                ]
                .into_iter()
                .find(|text| !text.is_empty())
                .map(|text| sanitize(text))
                .unwrap_or_default()
            })
            .filter(|cell| !cell.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The `$filter` for the arguments, with every value as an OData literal.
fn filter(args: &AuditLog, now: Timestamp) -> Result<String> {
    let since = now
        .checked_sub(SignedDuration::from_hours(24 * i64::from(args.days)))
        .map_err(|_| EntraError::message("--days reaches back too far"))?;
    // Whole seconds: Graph refuses a fraction in this filter.
    let since = Timestamp::from_second(since.as_second())
        .map_err(|_| EntraError::message("--days reaches back too far"))?;
    let mut parts = vec![format!("activityDateTime ge {since}")];
    if let Some(category) = &args.category {
        parts.push(format!("category eq '{}'", odata_literal(category.trim())?));
    }
    if let Some(activity) = &args.activity {
        parts.push(format!(
            "activityDisplayName eq '{}'",
            odata_literal(activity.trim())?
        ));
    }
    if let Some(actor) = &args.actor {
        parts.push(format!(
            "initiatedBy/user/userPrincipalName eq '{}'",
            odata_literal(actor.trim())?
        ));
    }
    if let Some(target) = &args.target {
        let id = uuid::Uuid::parse_str(target.trim())
            .map_err(|_| EntraError::message("--target takes an object id"))?;
        parts.push(format!("targetResources/any(t:t/id eq '{id}')"));
    }
    Ok(parts.join(" and "))
}

pub async fn run_log(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    command: &LogCommand,
    now: Timestamp,
) -> Result<()> {
    let LogCommand::Audit(args) = command;
    let filter = filter(args, now)?;
    // Graph pages this log by `$top`, so ask for no more than is shown.
    let page = args.top.min(999).to_string();
    let records: Vec<Value> = graph
        .read_list(
            &["auditLogs", "directoryAudits"],
            &[
                ("$filter", &filter),
                ("$orderby", "activityDateTime desc"),
                ("$top", &page),
            ],
            Some(args.top),
            READ,
        )
        .await?;
    let rows: Vec<AuditRow> = records.iter().map(AuditRow::from_graph).collect();
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(&rows, AuditRow::wrap_untrusted)?;
        return write_pretty_json(writer, &value);
    }
    if rows.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No change matches in the directory audit log.")?;
        return Ok(());
    }
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                sanitize(&row.activity_date_time),
                sanitize(&row.activity),
                sanitize(&row.result),
                sanitize(&row.actor),
                row.target_cell(),
                sanitize(&row.category),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::DIRECTORY_AUDIT, &table)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::options;

    fn args() -> AuditLog {
        AuditLog {
            days: 7,
            category: Some("GroupManagement".into()),
            activity: None,
            actor: Some("o'neil@example.test".into()),
            target: Some("00000000-0000-4000-8000-000000000001".into()),
            top: 2,
        }
    }

    #[test]
    fn the_filter_quotes_every_value_and_counts_back_whole_days() {
        let now: Timestamp = "2026-12-30T12:00:00.5Z".parse().unwrap();
        assert_eq!(
            filter(&args(), now).unwrap(),
            "activityDateTime ge 2026-12-23T12:00:00Z and category eq 'GroupManagement' and initiatedBy/user/userPrincipalName eq 'o''neil@example.test' and targetResources/any(t:t/id eq '00000000-0000-4000-8000-000000000001')"
        );
        for bad in [
            AuditLog { days: 0, ..args() },
            AuditLog { days: 31, ..args() },
            AuditLog { top: 0, ..args() },
            AuditLog {
                target: Some("a group".into()),
                ..args()
            },
            AuditLog {
                category: Some(" ".into()),
                ..args()
            },
        ] {
            assert!(LogCommand::Audit(bad).validate().is_err());
        }
        assert!(LogCommand::Audit(args()).validate().is_ok());
    }

    #[test]
    fn an_unsupported_role_names_the_role_and_not_consent() {
        let error = EntraError::Graph {
            status: 403,
            code: "Authentication_RequestFromUnsupportedUserRole".into(),
            message: "User is not in the allowed roles".into(),
        }
        .access_refused(READ.action, READ.scope, READ.remedy);
        assert!(matches!(error, EntraError::AccountNotAllowed { .. }));
        let text = error.to_string();
        assert!(text.contains("Reports Reader"), "{text}");
        assert!(!text.contains("administrator consent"), "{text}");
    }

    #[tokio::test]
    async fn records_name_the_actor_and_the_targets_and_keep_what_changed() {
        let server = MockServer::start().await;
        // The shape a live tenant returned for a member added to a group
        // and for a change an application made, with the ids replaced.
        Mock::given(method("GET"))
            .and(path("/v1.0/auditLogs/directoryAudits"))
            .and(query_param("$orderby", "activityDateTime desc"))
            .and(query_param("$top", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                {
                    "id": "Directory_00000000-0000-4000-8000-0000000000a1_AAAAA_1",
                    "category": "GroupManagement",
                    "result": "success",
                    "resultReason": "",
                    "activityDisplayName": "Add member to group",
                    "activityDateTime": "2026-12-30T11:48:39.1234567Z",
                    "initiatedBy": { "app": null, "user": {
                        "id": "00000000-0000-4000-8000-000000000002",
                        "displayName": null,
                        "userPrincipalName": "admin@example.test"
                    }},
                    "targetResources": [
                        { "id": "00000000-0000-4000-8000-000000000003", "displayName": null,
                          "type": "User", "userPrincipalName": "riley@example.test",
                          "modifiedProperties": [
                            { "displayName": "Group.DisplayName", "oldValue": null, "newValue": "\"Old\tProject\"" }
                          ] },
                        { "id": "00000000-0000-4000-8000-000000000001", "displayName": null,
                          "type": "Group", "userPrincipalName": null, "modifiedProperties": [] }
                    ]
                },
                {
                    "id": "Directory_00000000-0000-4000-8000-0000000000a2_BBBBB_2",
                    "category": "UserManagement",
                    "result": "failure",
                    "resultReason": "Not allowed",
                    "activityDisplayName": "Update user",
                    "activityDateTime": "2026-12-30T10:00:00Z",
                    "initiatedBy": { "user": null, "app": {
                        "displayName": "Sync service",
                        "servicePrincipalId": "00000000-0000-4000-8000-000000000004"
                    }},
                    "targetResources": [
                        { "id": "00000000-0000-4000-8000-000000000003", "displayName": "Riley Example",
                          "type": "User", "userPrincipalName": "riley@example.test" }
                    ]
                }
            ]})))
            .expect(2)
            .mount(&server)
            .await;
        let graph = GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap());
        let now: Timestamp = "2026-12-30T12:00:00Z".parse().unwrap();
        let command = LogCommand::Audit(args());
        let mut plain = Vec::new();
        run_log(
            &mut plain,
            &options(OutputFormat::Plain),
            &graph,
            &command,
            now,
        )
        .await
        .unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "2026-12-30T11:48:39.1234567Z\tAdd member to group\tsuccess\tadmin@example.test\triley@example.test, 00000000-0000-4000-8000-000000000001\tGroupManagement\n\
             2026-12-30T10:00:00Z\tUpdate user\tfailure\tSync service\tRiley Example\tUserManagement\n"
        );
        let wrapped = OutputOptions {
            wrap_untrusted: true,
            ..options(OutputFormat::Json)
        };
        let mut written = Vec::new();
        run_log(&mut written, &wrapped, &graph, &command, now)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&written).unwrap();
        let first = &value["results"][0];
        assert_eq!(first["actorIsApplication"], false);
        assert_eq!(first["actorId"], "00000000-0000-4000-8000-000000000002");
        let changed = first["targets"][0]["modified"][0]["newValue"]
            .as_str()
            .unwrap();
        assert!(changed.starts_with("[UNTRUSTED:") && changed.contains("Old\tProject"));
        assert_eq!(value["results"][1]["actorIsApplication"], true);
        assert!(value["results"][1]["actor"]
            .as_str()
            .unwrap()
            .contains("Sync service"));
    }
}
