//! The `entra app` commands: app registrations, the secrets and
//! certificates that are about to expire, who consented to what, and who is
//! assigned to an enterprise application. These only read; the commands
//! that change an application are in `app_write.rs`.

use std::collections::BTreeMap;
use std::io::Write;

use clap::{Args, Subcommand};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app_write::AppChange;
use crate::change::{Confirm, Gate};
use crate::error::{EntraError, Result};
use crate::graph::{Access, GraphClient};
use crate::model::{null_to_default, wrap_text};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

pub(crate) const READ: Access = Access {
    action: "read applications",
    scope: "Application.Read.All",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --apps' (or sign in again with 'entra auth login --directory --apps')",
};

pub(crate) const GRANTS: Access = Access {
    action: "read consent grants",
    scope: "DelegatedPermissionGrant.Read.All",
    remedy: READ.remedy,
};

#[derive(Debug, Clone, Args)]
pub struct AppArgs {
    #[command(subcommand)]
    pub command: AppCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AppCommand {
    #[command(
        about = "List the app registrations, with how many secrets and certificates each has",
        long_about = "\
List the tenant's app registrations with their sign-in audience, how many \
client secrets and certificates each holds, and when the next one expires.

Needs Application.Read.All: sign in with 'entra auth login --directory \
--apps'.",
        after_help = "\
Examples:
  entra app list
  entra app credentials --within 30"
    )]
    List,
    #[command(
        about = "List client secrets and certificates, soonest to expire first",
        long_about = "\
List every client secret and certificate of the tenant's app registrations, \
with the days left before it expires; a negative number is how long ago it \
expired. --within keeps the ones that have expired or expire within that \
many days. The secret values themselves are never returned by Microsoft \
Graph.",
        after_help = "\
Examples:
  entra app credentials --within 30
  entra app credentials --within 60 --json"
    )]
    Credentials {
        #[arg(
            long,
            value_name = "DAYS",
            help = "Only credentials that have expired or expire within this many days"
        )]
        within: Option<u32>,
    },
    #[command(
        about = "List the delegated permissions applications were granted",
        long_about = "\
List the delegated permission grants: which application may act for whom on \
which API, with which scopes. A grant for everyone is administrator consent \
for the whole tenant; a grant for one person names that person's object id.

Needs DelegatedPermissionGrant.Read.All and Application.Read.All: sign in \
with 'entra auth login --directory --apps'."
    )]
    Grants,
    #[command(
        about = "List who is assigned to an enterprise application",
        long_about = "\
List the people, groups and service principals assigned to an enterprise \
application, which is what decides who may sign in to it when it requires \
assignment. Name the application by its application (client) id or by the \
object id of its service principal.",
        after_help = "\
Examples:
  entra app assignments 00000000-0000-4000-8000-000000000000"
    )]
    Assignments {
        #[arg(
            value_name = "APP",
            help = "The application (client) id, or the service principal's object id"
        )]
        app: String,
    },
    #[command(
        about = "Show one application in full",
        long_about = "\
Show one application: its registration with redirect addresses, secrets and \
certificates (never their values), owners and declared permissions, and \
whether it has an enterprise application in this tenant, is enabled and \
requires assignment. Name it by application (client) id or object id.",
        after_help = "\
Examples:
  entra app get 00000000-0000-4000-8000-000000000000
  entra app get 00000000-0000-4000-8000-000000000000 --json"
    )]
    Get {
        #[arg(
            value_name = "APP",
            help = "The application (client) id or the object id"
        )]
        app: String,
    },
    #[command(
        about = "List the deleted applications that can still be restored",
        long_about = "\
List the app registrations and enterprise applications deleted within the \
last 30 days, which 'entra app restore' can bring back by object id. \
Deleting a registration deletes its enterprise application too, and each \
is restored by itself."
    )]
    Deleted,
    #[command(flatten)]
    Change(AppChange),
}

impl AppCommand {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Assignments { app } => {
                if Uuid::parse_str(app.trim()).is_err() {
                    return Err(EntraError::message(
                        "an application is named by its application (client) id or its service principal's object id; find it with 'entra app list' or 'entra app grants'",
                    ));
                }
                Ok(())
            }
            Self::Get { app } => crate::app_write::check_app(app).map(|_| ()),
            Self::Change(change) => change.validate(),
            _ => Ok(()),
        }
    }

    pub fn gate(&self) -> Option<Gate> {
        match self {
            Self::Change(change) => Some(change.gate()),
            _ => None,
        }
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::List => Some(columns::APPS),
            Self::Credentials { .. } => Some(columns::APP_CREDENTIALS),
            Self::Grants => Some(columns::APP_GRANTS),
            Self::Assignments { .. } => Some(columns::APP_ASSIGNMENTS),
            Self::Deleted => Some(columns::APPS_DELETED),
            Self::Get { .. } | Self::Change(_) => None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Credential {
    #[serde(default, deserialize_with = "null_to_default")]
    key_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
    #[serde(default, deserialize_with = "null_to_default")]
    start_date_time: String,
    #[serde(default, deserialize_with = "null_to_default")]
    end_date_time: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Application {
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
    password_credentials: Vec<Credential>,
    #[serde(default, deserialize_with = "null_to_default")]
    key_credentials: Vec<Credential>,
}

/// Whole days from `now` until `when`, rounded down, so a credential that
/// expired an hour ago has -1 days left. `None` when Graph gave no time.
pub(crate) fn days_until(now: Timestamp, when: &str) -> Option<i64> {
    let then: Timestamp = when.parse().ok()?;
    Some((then.as_second() - now.as_second()).div_euclid(86_400))
}

/// The moment a credential ends, when Graph gave one that can be read.
fn end_of(when: &str) -> Option<Timestamp> {
    when.parse().ok()
}

/// One app registration.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRow {
    pub id: String,
    pub app_id: String,
    pub display_name: String,
    pub sign_in_audience: String,
    pub secrets: usize,
    pub certificates: usize,
    /// The earliest end of a credential that has not expired yet.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_expiry: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_date_time: String,
}

/// One client secret or certificate of an app registration.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRow {
    pub app_display_name: String,
    pub app_id: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub key_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub start_date_time: String,
    pub end_date_time: String,
    pub days_left: Option<i64>,
}

async fn applications(graph: &GraphClient) -> Result<Vec<Application>> {
    graph
        .read_list(
            &["applications"],
            &[
                (
                    "$select",
                    "id,appId,displayName,signInAudience,createdDateTime,passwordCredentials,keyCredentials",
                ),
                ("$top", "999"),
            ],
            None,
            READ,
        )
        .await
}

fn credential_rows(
    apps: &[Application],
    now: Timestamp,
    within: Option<u32>,
) -> Vec<CredentialRow> {
    let mut rows: Vec<CredentialRow> = apps
        .iter()
        .flat_map(|app| {
            let kinds = [
                ("secret", &app.password_credentials),
                ("certificate", &app.key_credentials),
            ];
            kinds.into_iter().flat_map(move |(kind, credentials)| {
                credentials.iter().map(move |credential| CredentialRow {
                    app_display_name: app.display_name.clone(),
                    app_id: app.app_id.clone(),
                    kind,
                    display_name: credential.display_name.clone(),
                    key_id: credential.key_id.clone(),
                    start_date_time: credential.start_date_time.clone(),
                    end_date_time: credential.end_date_time.clone(),
                    days_left: days_until(now, &credential.end_date_time),
                })
            })
        })
        // To the second, not the whole day: `--within 30` at noon must not
        // include a credential that ends in 30 days and 23 hours.
        .filter(|row| match (within, end_of(&row.end_date_time)) {
            (Some(days), Some(end)) => {
                end.as_second() - now.as_second() <= i64::from(days) * 86_400
            }
            // A credential with no readable end cannot be shown to be safe.
            (Some(_), None) => true,
            (None, _) => true,
        })
        .collect();
    rows.sort_by_cached_key(|row| {
        (
            end_of(&row.end_date_time).map_or(i128::MIN, Timestamp::as_nanosecond),
            row.app_display_name.to_lowercase(),
        )
    });
    rows
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServicePrincipal {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    app_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Grant {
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
    #[serde(default, deserialize_with = "null_to_default")]
    scope: String,
}

/// One delegated permission grant, with the names of the two applications.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRow {
    pub id: String,
    pub client_id: String,
    pub client_display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_app_id: String,
    pub resource_id: String,
    pub resource_display_name: String,
    pub consent_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub principal_id: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleAssignment {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    principal_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    principal_display_name: String,
    #[serde(default, deserialize_with = "null_to_default")]
    principal_type: String,
    #[serde(default, deserialize_with = "null_to_default")]
    app_role_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    created_date_time: String,
}

/// One principal assigned to an enterprise application.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignedRow {
    pub principal_id: String,
    pub principal_display_name: String,
    pub principal_type: String,
    pub app_role_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_date_time: String,
    pub assignment_id: String,
}

/// Finds the service principal an id means: its own object id, or the
/// application (client) id it was made from.
async fn service_principal(graph: &GraphClient, id: Uuid) -> Result<ServicePrincipal> {
    let select = ("$select", "id,appId,displayName");
    let direct: Result<ServicePrincipal> = graph
        .read_one(&["servicePrincipals", &id.to_string()], &[select], READ)
        .await;
    match direct {
        Ok(found) => return Ok(found),
        Err(error) if !error.is_not_found() => return Err(error),
        Err(_) => {}
    }
    let filter = format!("appId eq '{id}'");
    let found: Vec<ServicePrincipal> = graph
        .read_list(
            &["servicePrincipals"],
            &[select, ("$filter", &filter)],
            Some(2),
            READ,
        )
        .await?;
    found.into_iter().next().ok_or_else(|| {
        EntraError::message(format!(
            "no enterprise application has the application id or object id {id}"
        ))
    })
}

pub async fn run_app(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    command: &AppCommand,
    now: Timestamp,
    asker: &mut dyn Confirm,
) -> Result<()> {
    match command {
        AppCommand::Get { app } => crate::app_write::show(writer, output, graph, app, now).await,
        AppCommand::Deleted => crate::app_write::show_deleted(writer, output, graph).await,
        AppCommand::Change(change) => {
            crate::app_write::run_app_change(writer, output, graph, change, now, asker).await
        }
        AppCommand::List => {
            let apps = applications(graph).await?;
            let mut rows: Vec<AppRow> = apps
                .iter()
                .map(|app| {
                    let next = app
                        .password_credentials
                        .iter()
                        .chain(&app.key_credentials)
                        .filter_map(|credential| {
                            let end = end_of(&credential.end_date_time)?;
                            (end > now).then_some((end, credential.end_date_time.clone()))
                        })
                        .min_by_key(|(end, _)| *end)
                        .map(|(_, text)| text)
                        .unwrap_or_default();
                    AppRow {
                        id: app.id.clone(),
                        app_id: app.app_id.clone(),
                        display_name: app.display_name.clone(),
                        sign_in_audience: app.sign_in_audience.clone(),
                        secrets: app.password_credentials.len(),
                        certificates: app.key_credentials.len(),
                        next_expiry: next,
                        created_date_time: app.created_date_time.clone(),
                    }
                })
                .collect();
            rows.sort_by_key(|row| row.display_name.to_lowercase());
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, |row, id| AppRow {
                    display_name: wrap_text(&row.display_name, id),
                    ..row.clone()
                })?;
                return write_pretty_json(writer, &value);
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        sanitize(&row.display_name),
                        sanitize(&row.sign_in_audience),
                        row.secrets.to_string(),
                        row.certificates.to_string(),
                        sanitize(&row.next_expiry),
                        sanitize(&row.app_id),
                    ]
                })
                .collect();
            if table.is_empty() && output.format == OutputFormat::Table {
                writeln!(writer, "The tenant has no app registrations.")?;
                return Ok(());
            }
            write_rows(&mut writer, output, columns::APPS, &table)
        }
        AppCommand::Credentials { within } => {
            let apps = applications(graph).await?;
            let rows = credential_rows(&apps, now, *within);
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, |row, id| CredentialRow {
                    app_display_name: wrap_text(&row.app_display_name, id),
                    display_name: wrap_text(&row.display_name, id),
                    ..row.clone()
                })?;
                return write_pretty_json(writer, &value);
            }
            if rows.is_empty() && output.format == OutputFormat::Table {
                writeln!(writer, "No client secret or certificate matches.")?;
                return Ok(());
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        sanitize(&row.app_display_name),
                        row.kind.to_owned(),
                        sanitize(&row.display_name),
                        sanitize(&row.end_date_time),
                        row.days_left
                            .map(|days| days.to_string())
                            .unwrap_or_default(),
                        sanitize(&row.app_id),
                    ]
                })
                .collect();
            write_rows(&mut writer, output, columns::APP_CREDENTIALS, &table)
        }
        AppCommand::Grants => {
            let grants: Vec<Grant> = graph
                .read_list(
                    &["oauth2PermissionGrants"],
                    &[("$top", "999")],
                    None,
                    GRANTS,
                )
                .await?;
            let principals: Vec<ServicePrincipal> = graph
                .read_list(
                    &["servicePrincipals"],
                    &[("$select", "id,appId,displayName"), ("$top", "999")],
                    None,
                    READ,
                )
                .await?;
            let known: BTreeMap<&str, &ServicePrincipal> = principals
                .iter()
                .map(|principal| (principal.id.as_str(), principal))
                .collect();
            let name = |id: &str| {
                known
                    .get(id)
                    .map(|principal| principal.display_name.clone())
                    .unwrap_or_default()
            };
            let mut rows: Vec<GrantRow> = grants
                .iter()
                .map(|grant| GrantRow {
                    id: grant.id.clone(),
                    client_id: grant.client_id.clone(),
                    client_display_name: name(&grant.client_id),
                    client_app_id: known
                        .get(grant.client_id.as_str())
                        .map(|principal| principal.app_id.clone())
                        .unwrap_or_default(),
                    resource_id: grant.resource_id.clone(),
                    resource_display_name: name(&grant.resource_id),
                    consent_type: grant.consent_type.clone(),
                    principal_id: grant.principal_id.clone(),
                    scopes: grant.scope.split_whitespace().map(str::to_owned).collect(),
                })
                .collect();
            rows.sort_by(|a, b| {
                (
                    a.client_display_name.to_lowercase(),
                    &a.resource_display_name,
                    &a.principal_id,
                )
                    .cmp(&(
                        b.client_display_name.to_lowercase(),
                        &b.resource_display_name,
                        &b.principal_id,
                    ))
            });
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, |row, id| GrantRow {
                    client_display_name: wrap_text(&row.client_display_name, id),
                    resource_display_name: wrap_text(&row.resource_display_name, id),
                    // A scope is named by whoever publishes the API, which
                    // may be another organisation.
                    scopes: row
                        .scopes
                        .iter()
                        .map(|scope| wrap_text(scope, id))
                        .collect(),
                    ..row.clone()
                })?;
                return write_pretty_json(writer, &value);
            }
            if rows.is_empty() && output.format == OutputFormat::Table {
                writeln!(writer, "No delegated permission has been granted.")?;
                return Ok(());
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        sanitize(&row.client_display_name),
                        sanitize(&row.resource_display_name),
                        if row.consent_type == "AllPrincipals" {
                            "everyone".to_owned()
                        } else {
                            "one person".to_owned()
                        },
                        sanitize(&row.principal_id),
                        sanitize(&row.scopes.join(" ")),
                    ]
                })
                .collect();
            write_rows(&mut writer, output, columns::APP_GRANTS, &table)
        }
        AppCommand::Assignments { app } => {
            let id = Uuid::parse_str(app.trim())
                .map_err(|_| EntraError::message("an application is named by an id"))?;
            let principal = service_principal(graph, id).await?;
            let assigned: Vec<RoleAssignment> = graph
                .read_list(
                    &["servicePrincipals", &principal.id, "appRoleAssignedTo"],
                    &[("$top", "999")],
                    None,
                    READ,
                )
                .await?;
            let mut rows: Vec<AssignedRow> = assigned
                .into_iter()
                .map(|assignment| AssignedRow {
                    principal_id: assignment.principal_id,
                    principal_display_name: assignment.principal_display_name,
                    principal_type: assignment.principal_type,
                    app_role_id: assignment.app_role_id,
                    created_date_time: assignment.created_date_time,
                    assignment_id: assignment.id,
                })
                .collect();
            rows.sort_by_key(|row| row.principal_display_name.to_lowercase());
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, |row, id| AssignedRow {
                    principal_display_name: wrap_text(&row.principal_display_name, id),
                    ..row.clone()
                })?;
                return write_pretty_json(writer, &value);
            }
            if rows.is_empty() && output.format == OutputFormat::Table {
                writeln!(
                    writer,
                    "Nobody is assigned to {}.",
                    sanitize(&principal.display_name)
                )?;
                return Ok(());
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        sanitize(&row.principal_display_name),
                        sanitize(&row.principal_type),
                        sanitize(&row.created_date_time),
                        sanitize(&row.principal_id),
                    ]
                })
                .collect();
            write_rows(&mut writer, output, columns::APP_ASSIGNMENTS, &table)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{json, Value};
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::options;

    const APP: &str = "00000000-0000-4000-8000-0000000000c1";
    const SP: &str = "00000000-0000-4000-8000-0000000000c2";
    const API: &str = "00000000-0000-4000-8000-0000000000c3";

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    fn now() -> Timestamp {
        "2026-12-30T12:00:00Z".parse().unwrap()
    }

    async fn run(server: &MockServer, command: &AppCommand, format: OutputFormat) -> String {
        let mut written = Vec::new();
        run_app(
            &mut written,
            &options(format),
            &graph_for(server),
            command,
            now(),
            &mut crate::change::testing::nobody(),
        )
        .await
        .unwrap();
        String::from_utf8(written).unwrap()
    }

    async fn mount_apps(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/v1.0/applications"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                {
                    "id": "00000000-0000-4000-8000-0000000000d1", "appId": APP,
                    "displayName": "Payroll sync", "signInAudience": "AzureADMyOrg",
                    "createdDateTime": "2025-01-01T00:00:00Z",
                    "passwordCredentials": [
                        { "keyId": "00000000-0000-4000-8000-0000000000e1", "displayName": "old",
                          "startDateTime": "2025-01-01T00:00:00Z", "endDateTime": "2026-12-30T11:00:00Z" },
                        { "keyId": "00000000-0000-4000-8000-0000000000e2", "displayName": "new",
                          "startDateTime": "2026-12-01T00:00:00Z", "endDateTime": "2027-01-09T12:00:00Z" }
                    ],
                    "keyCredentials": [
                        { "keyId": "00000000-0000-4000-8000-0000000000e3", "displayName": "CN=payroll",
                          "startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2028-01-01T00:00:00Z" }
                    ]
                },
                {
                    "id": "00000000-0000-4000-8000-0000000000d2", "appId": API,
                    "displayName": "No credentials", "signInAudience": "AzureADMyOrg",
                    "passwordCredentials": [], "keyCredentials": null
                }
            ]})))
            .mount(server)
            .await;
    }

    #[test]
    fn days_left_round_down_so_a_just_expired_credential_is_negative() {
        assert_eq!(days_until(now(), "2026-12-30T11:00:00Z"), Some(-1));
        assert_eq!(days_until(now(), "2026-12-30T13:00:00Z"), Some(0));
        assert_eq!(days_until(now(), "2027-01-09T12:00:00Z"), Some(10));
        assert_eq!(days_until(now(), ""), None);
    }

    #[tokio::test]
    async fn apps_and_their_credentials_are_listed_soonest_to_expire_first() {
        let server = MockServer::start().await;
        mount_apps(&server).await;
        let list = run(&server, &AppCommand::List, OutputFormat::Plain).await;
        assert_eq!(
            list,
            format!(
                "No credentials\tAzureADMyOrg\t0\t0\t\t{API}\nPayroll sync\tAzureADMyOrg\t2\t1\t2027-01-09T12:00:00Z\t{APP}\n"
            )
        );
        let all = run(
            &server,
            &AppCommand::Credentials { within: None },
            OutputFormat::Plain,
        )
        .await;
        assert_eq!(
            all,
            format!(
                "Payroll sync\tsecret\told\t2026-12-30T11:00:00Z\t-1\t{APP}\nPayroll sync\tsecret\tnew\t2027-01-09T12:00:00Z\t10\t{APP}\nPayroll sync\tcertificate\tCN=payroll\t2028-01-01T00:00:00Z\t366\t{APP}\n"
            )
        );
        let soon = run(
            &server,
            &AppCommand::Credentials { within: Some(30) },
            OutputFormat::Json,
        )
        .await;
        let value: Value = serde_json::from_str(&soon).unwrap();
        assert_eq!(value["count"], 2);
        assert_eq!(value["results"][0]["daysLeft"], -1);
        assert_eq!(value["results"][1]["kind"], "secret");
    }

    #[tokio::test]
    async fn grants_name_both_applications_and_assignments_find_the_app_by_client_id() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/oauth2PermissionGrants"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{
                "id": "grant-1", "clientId": SP, "resourceId": API,
                "consentType": "AllPrincipals", "principalId": null,
                "scope": " User.Read  Group.Read.All"
            }]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$top", "999"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                { "id": SP, "appId": APP, "displayName": "Payroll sync" },
                { "id": API, "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph" }
            ]})))
            .mount(&server)
            .await;
        let grants = run(&server, &AppCommand::Grants, OutputFormat::Plain).await;
        assert_eq!(
            grants,
            "Payroll sync\tMicrosoft Graph\teveryone\t\tUser.Read Group.Read.All\n"
        );
        // Whoever publishes an API names its scopes, so they are marked
        // one by one with the application names.
        let mut written = Vec::new();
        let wrapping = OutputOptions {
            wrap_untrusted: true,
            ..options(OutputFormat::Json)
        };
        run_app(
            &mut written,
            &wrapping,
            &graph_for(&server),
            &AppCommand::Grants,
            now(),
            &mut crate::change::testing::nobody(),
        )
        .await
        .unwrap();
        let value: Value = serde_json::from_slice(&written).unwrap();
        let scopes = value["results"][0]["scopes"].as_array().unwrap();
        assert_eq!(scopes.len(), 2);
        for scope in scopes {
            let scope = scope.as_str().unwrap();
            assert!(scope.starts_with("[UNTRUSTED:"), "{scope}");
        }
        assert!(scopes[0].as_str().unwrap().contains("User.Read"));

        // The client id is not the service principal's object id: the first
        // read misses and the filter finds it.
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{APP}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": { "code": "Request_ResourceNotFound", "message": "no" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/servicePrincipals"))
            .and(query_param("$filter", format!("appId eq '{APP}'")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                { "id": SP, "appId": APP, "displayName": "Payroll sync" }
            ]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/servicePrincipals/{SP}/appRoleAssignedTo")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [{
                "id": "assignment-1", "principalId": API, "principalDisplayName": "Alex\u{200b} Example",
                "principalType": "User", "appRoleId": "00000000-0000-0000-0000-000000000000",
                "createdDateTime": "2026-12-01T00:00:00Z"
            }]})))
            .mount(&server)
            .await;
        let assigned = run(
            &server,
            &AppCommand::Assignments { app: APP.into() },
            OutputFormat::Plain,
        )
        .await;
        assert_eq!(
            assigned,
            format!("Alex Example\tUser\t2026-12-01T00:00:00Z\t{API}\n")
        );
        assert!(AppCommand::Assignments {
            app: "Payroll".into()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn expiry_is_compared_to_the_second_and_ordered_by_the_moment() {
        let app = |name: &str, end: &str| Application {
            display_name: name.to_owned(),
            password_credentials: vec![Credential {
                end_date_time: end.to_owned(),
                ..Credential::default()
            }],
            ..Application::default()
        };
        // `now` is noon on 30 December.
        let apps = [
            app("Later", "2027-01-29T18:00:00Z"),
            app("Zulu", "2027-01-29T09:00:00Z"),
            app("Alpha", "2027-01-29T11:00:00Z"),
        ];
        let within: Vec<String> = credential_rows(&apps, now(), Some(30))
            .into_iter()
            .map(|row| row.app_display_name)
            .collect();
        // 30 days and 6 hours away is outside 30 days; the two inside come
        // in the order they end, not by name.
        assert_eq!(within, ["Zulu", "Alpha"]);
    }
}
