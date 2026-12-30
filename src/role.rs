//! The `entra role` commands: the directory roles, who holds them, and the
//! two commands that give a role and take one away.
//!
//! Only active assignments over the whole tenant or an administrative unit
//! are read. Assignments a person can activate through Privileged Identity
//! Management need a Microsoft Entra ID P2 licence and are not shown.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::change::{confirm, sent, unknown, ChangeReport, Confirm, Gate, Needs, Sent, WriteFlags};
use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, Access, GraphClient};
use crate::group_write::resolve_target;
use crate::model::{null_to_default, wrap_text, DirectoryObject};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

const READ: Access = Access {
    action: "read directory roles",
    scope: "RoleManagement.Read.Directory",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --roles' (or sign in again with 'entra auth login --directory --roles')",
};

const WRITE_REMEDY: &str = "Have an administrator grant it, then run 'entra auth refresh --roles-write'. The signed-in account must also be a Privileged Role Administrator or Global Administrator";

#[derive(Debug, Clone, Args)]
pub struct RoleArgs {
    #[command(subcommand)]
    pub command: RoleCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RoleCommand {
    #[command(
        about = "List the directory roles that someone holds, with how many hold each",
        long_about = "\
List the directory roles, such as Global Administrator, with how many \
principals hold each. Roles nobody holds are left out unless --all is given.

Only active assignments are counted. An assignment a person can activate \
through Privileged Identity Management needs a Microsoft Entra ID P2 licence \
and is not shown.

Needs RoleManagement.Read.Directory: sign in with 'entra auth login \
--directory --roles'.",
        after_help = "\
Examples:
  entra role list
  entra role assignments \"Global Administrator\""
    )]
    List {
        #[arg(long, help = "Include the roles nobody holds")]
        all: bool,
    },
    #[command(
        about = "List who holds directory roles",
        long_about = "\
List the role assignments: one row for each principal that holds a role. \
Name a role to see only its holders, and --user to see only one person's \
roles. A person who holds a role through a group is not listed; the group \
is.",
        after_help = "\
Examples:
  entra role assignments
  entra role assignments \"User Administrator\"
  entra role assignments --user alex@example.com"
    )]
    Assignments {
        #[arg(
            value_name = "ROLE",
            help = "A role's name or id; every role unless given"
        )]
        role: Option<String>,
        #[arg(
            long,
            value_name = "USER",
            help = "Only the roles of this person, by sign-in name, email address or object id"
        )]
        user: Option<String>,
    },
    #[command(
        about = "Give a principal a directory role (changes the directory)",
        long_about = "\
Give a person, a role-assignable group or a service principal a directory \
role over the whole tenant. The role is active at once and stays until it is \
removed.

This changes the directory. The command reads the role and the principal, \
shows what it is about to do and asks you to type the role's name; --yes \
skips the question and --dry-run sends nothing. The request is sent once and \
never repeated. --no-write refuses the command.

Needs RoleManagement.ReadWrite.Directory: sign in with 'entra auth login \
--directory --roles-write', as a Privileged Role Administrator or Global \
Administrator.",
        after_help = "\
Examples:
  entra role assign \"Groups Administrator\" alex@example.com --dry-run"
    )]
    Assign {
        #[arg(value_name = "ROLE", help = "The role's name or id")]
        role: String,
        #[arg(
            value_name = "PRINCIPAL",
            help = "A person's sign-in name, email address or object id; a group or service principal by object id"
        )]
        principal: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
    #[command(
        about = "Take a directory role away from a principal (changes the directory)",
        long_about = "\
Remove a principal's assignment of a directory role over the whole tenant. \
The same confirmation, --yes, --dry-run and --no-write as 'entra role \
assign', except that it asks for yes. It refuses to take a role away from \
the account it is signed in with, which could lock you out."
    )]
    Remove {
        #[arg(value_name = "ROLE", help = "The role's name or id")]
        role: String,
        #[arg(
            value_name = "PRINCIPAL",
            help = "A person's sign-in name, email address or object id; a group or service principal by object id"
        )]
        principal: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
}

fn check_role(role: &str) -> Result<()> {
    if role.trim().is_empty() {
        return Err(EntraError::message(
            "the role is empty; pass a name from 'entra role list --all' or its id",
        ));
    }
    odata_literal(role)?;
    Ok(())
}

fn check_principal(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        return Err(EntraError::message(
            "the principal is empty; pass a sign-in name, email address or object id",
        ));
    }
    if is_name_key(key) {
        return Err(EntraError::message(format!(
            "{:?} is neither an address nor an object id. A role is given to, or taken from, a sign-in name, email address or object id, never a name",
            sanitize(key)
        )));
    }
    odata_literal(key)?;
    Ok(())
}

impl RoleCommand {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::List { .. } => Ok(()),
            Self::Assignments { role, user } => {
                if let Some(role) = role {
                    check_role(role)?;
                }
                if let Some(user) = user {
                    check_principal(user)?;
                }
                Ok(())
            }
            Self::Assign {
                role, principal, ..
            }
            | Self::Remove {
                role, principal, ..
            } => {
                check_role(role)?;
                check_principal(principal)
            }
        }
    }

    pub fn gate(&self) -> Option<Gate> {
        match self {
            Self::Assign { flags, .. } => Some(Gate {
                command: "role assign",
                effect: "gives a directory role",
                flags: *flags,
            }),
            Self::Remove { flags, .. } => Some(Gate {
                command: "role remove",
                effect: "takes a directory role away",
                flags: *flags,
            }),
            _ => None,
        }
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::List { .. } => Some(columns::ROLES),
            Self::Assignments { .. } => Some(columns::ROLE_ASSIGNMENTS),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Definition {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
    #[serde(default, deserialize_with = "null_to_default")]
    description: String,
    #[serde(default)]
    is_built_in: Option<bool>,
    #[serde(default, deserialize_with = "null_to_default")]
    template_id: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Assignment {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    role_definition_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    principal_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    directory_scope_id: String,
    #[serde(default)]
    principal: Option<DirectoryObject>,
}

async fn definitions(graph: &GraphClient) -> Result<Vec<Definition>> {
    graph
        .read_list(
            &["roleManagement", "directory", "roleDefinitions"],
            &[("$select", "id,displayName,description,isBuiltIn,templateId")],
            None,
            READ,
        )
        .await
}

async fn assignments(graph: &GraphClient, filter: Option<&str>) -> Result<Vec<Assignment>> {
    let mut query = vec![("$expand", "principal")];
    if let Some(filter) = filter {
        query.push(("$filter", filter));
    }
    graph
        .read_list(
            &["roleManagement", "directory", "roleAssignments"],
            &query,
            None,
            READ,
        )
        .await
}

/// Finds the one role a name or id means. A name must match in full,
/// ignoring case; an id may be the role's id or its template id.
fn find_role<'a>(roles: &'a [Definition], wanted: &str) -> Result<&'a Definition> {
    let wanted = wanted.trim();
    let matches: Vec<&Definition> = roles
        .iter()
        .filter(|role| {
            role.id.eq_ignore_ascii_case(wanted)
                || role.template_id.eq_ignore_ascii_case(wanted)
                || role.display_name.to_lowercase() == wanted.to_lowercase()
        })
        .collect();
    match matches.as_slice() {
        [role] => Ok(role),
        [] => Err(EntraError::message(format!(
            "no directory role is named {:?}; see the names with 'entra role list --all'",
            sanitize(wanted)
        ))),
        _ => Err(EntraError::message(format!(
            "more than one directory role is named {:?}; pass the role's id from 'entra role list --all'",
            sanitize(wanted)
        ))),
    }
}

/// One role with how many principals hold it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleRow {
    pub id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// `None` for a held role the definitions leave out.
    pub built_in: Option<bool>,
    pub holders: usize,
}

/// One principal holding one role.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentRow {
    pub role_id: String,
    pub role: String,
    pub principal_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_principal_name: String,
    pub principal_type: String,
    pub directory_scope_id: String,
    pub assignment_id: String,
}

/// A role's name for the table. A role Microsoft Graph does not list has
/// none; its id is in the row.
fn role_cell(name: &str) -> String {
    if name.is_empty() {
        "(unlisted role)".to_owned()
    } else {
        sanitize(name)
    }
}

fn principal_type(principal: Option<&DirectoryObject>) -> String {
    principal
        .and_then(|object| serde_json::to_value(object.member_type()).ok())
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "other".to_owned())
}

pub async fn run_role(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    command: &RoleCommand,
    asker: &mut dyn Confirm,
) -> Result<()> {
    match command {
        RoleCommand::List { all } => {
            let roles = definitions(graph).await?;
            let held = assignments(graph, None).await?;
            // A principal that holds a role over several scopes is one
            // holder, and Graph does not promise one spelling of an id.
            let mut holders: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for assignment in &held {
                holders
                    .entry(assignment.role_definition_id.to_lowercase())
                    .or_default()
                    .insert(assignment.principal_id.to_lowercase());
            }
            let counts: BTreeMap<&str, usize> = holders
                .iter()
                .map(|(id, principals)| (id.as_str(), principals.len()))
                .collect();
            let mut rows: Vec<RoleRow> = roles
                .iter()
                .map(|role| RoleRow {
                    id: role.id.clone(),
                    display_name: role.display_name.clone(),
                    description: role.description.clone(),
                    built_in: Some(role.is_built_in.unwrap_or(false)),
                    holders: counts
                        .get(role.id.to_lowercase().as_str())
                        .copied()
                        .unwrap_or(0),
                })
                .filter(|row| *all || row.holders > 0)
                .collect();
            // Microsoft keeps some roles of its own services out of the
            // list of definitions. One that is held is shown all the same.
            for (id, holders) in &counts {
                if !roles.iter().any(|role| role.id.eq_ignore_ascii_case(id)) {
                    rows.push(RoleRow {
                        id: (*id).to_owned(),
                        display_name: String::new(),
                        description: String::new(),
                        // Nothing says whose role this is.
                        built_in: None,
                        holders: *holders,
                    });
                }
            }
            rows.sort_by(|a, b| {
                b.holders.cmp(&a.holders).then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
            });
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, |row, id| RoleRow {
                    display_name: wrap_text(&row.display_name, id),
                    description: wrap_text(&row.description, id),
                    ..row.clone()
                })?;
                return write_pretty_json(writer, &value);
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        role_cell(&row.display_name),
                        row.holders.to_string(),
                        match row.built_in {
                            Some(true) => "yes",
                            Some(false) => "no",
                            None => "",
                        }
                        .to_owned(),
                        sanitize(&row.id),
                    ]
                })
                .collect();
            write_rows(&mut writer, output, columns::ROLES, &table)
        }
        RoleCommand::Assignments { role, user } => {
            let roles = definitions(graph).await?;
            let wanted = match role {
                None => None,
                Some(role) => match find_role(&roles, role) {
                    Ok(found) => Some(found.id.clone()),
                    // 'role list' shows held roles that the definitions
                    // leave out, by id, so that id must work here.
                    Err(_) if Uuid::parse_str(role.trim()).is_ok() => Some(role.trim().to_owned()),
                    Err(error) => return Err(error),
                },
            };
            let principal = match user {
                Some(user) => Some(resolve_target(graph, user).await?.id),
                None => None,
            };
            let filter = principal.map(|id| format!("principalId eq '{id}'"));
            let held = assignments(graph, filter.as_deref()).await?;
            let names: BTreeMap<String, &str> = roles
                .iter()
                .map(|role| (role.id.to_lowercase(), role.display_name.as_str()))
                .collect();
            let mut rows: Vec<AssignmentRow> = held
                .iter()
                .filter(|assignment| {
                    wanted
                        .as_deref()
                        .is_none_or(|id| assignment.role_definition_id.eq_ignore_ascii_case(id))
                })
                .map(|assignment| {
                    let principal = assignment.principal.as_ref();
                    AssignmentRow {
                        role_id: assignment.role_definition_id.clone(),
                        role: names
                            .get(assignment.role_definition_id.to_lowercase().as_str())
                            .copied()
                            .unwrap_or_default()
                            .to_owned(),
                        principal_id: assignment.principal_id.clone(),
                        display_name: principal
                            .map(|object| object.display_name.clone())
                            .unwrap_or_default(),
                        user_principal_name: principal
                            .map(|object| object.user_principal_name.clone())
                            .unwrap_or_default(),
                        principal_type: principal_type(principal),
                        directory_scope_id: assignment.directory_scope_id.clone(),
                        assignment_id: assignment.id.clone(),
                    }
                })
                .collect();
            rows.sort_by(|a, b| {
                (a.role.to_lowercase(), a.display_name.to_lowercase())
                    .cmp(&(b.role.to_lowercase(), b.display_name.to_lowercase()))
            });
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, |row, id| AssignmentRow {
                    role: wrap_text(&row.role, id),
                    display_name: wrap_text(&row.display_name, id),
                    ..row.clone()
                })?;
                return write_pretty_json(writer, &value);
            }
            if rows.is_empty() && output.format == OutputFormat::Table {
                writeln!(writer, "No role assignment matches.")?;
                return Ok(());
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        role_cell(&row.role),
                        sanitize(&row.display_name),
                        sanitize(&row.user_principal_name),
                        sanitize(&row.principal_type),
                        if row.directory_scope_id == "/" {
                            "tenant".to_owned()
                        } else {
                            sanitize(&row.directory_scope_id)
                        },
                        sanitize(&row.principal_id),
                    ]
                })
                .collect();
            write_rows(&mut writer, output, columns::ROLE_ASSIGNMENTS, &table)
        }
        RoleCommand::Assign {
            role,
            principal,
            flags,
        } => change(writer, output, graph, role, principal, true, *flags, asker).await,
        RoleCommand::Remove {
            role,
            principal,
            flags,
        } => change(writer, output, graph, role, principal, false, *flags, asker).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn change(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    role: &str,
    principal: &str,
    assign: bool,
    flags: WriteFlags,
    asker: &mut dyn Confirm,
) -> Result<()> {
    let roles = definitions(graph).await?;
    let role = find_role(&roles, role)?;
    let role_id = Uuid::parse_str(&role.id)
        .map_err(|_| EntraError::message("Graph returned the role without a usable id"))?;
    let target = resolve_target(graph, principal).await?;
    let role_name = sanitize(&role.display_name);
    // What this principal holds of this role over the whole tenant now.
    let filter = format!(
        "principalId eq '{}' and roleDefinitionId eq '{role_id}'",
        target.id
    );
    // Only a row that names this principal and this role is acted on,
    // whatever the filter returned: the id of one is what a removal deletes.
    let theirs: Vec<Assignment> = assignments(graph, Some(&filter))
        .await?
        .into_iter()
        .filter(|assignment| {
            assignment
                .principal_id
                .eq_ignore_ascii_case(&target.id.to_string())
                && assignment.role_definition_id.eq_ignore_ascii_case(&role.id)
        })
        .collect();
    // An assignment without its scope is neither tenant-wide nor narrower
    // as far as this command can tell, so it decides nothing from it.
    if theirs
        .iter()
        .any(|assignment| assignment.directory_scope_id.trim().is_empty())
    {
        return Err(EntraError::message(
            "Graph returned an assignment of this role without its scope, so entra cannot tell whether the principal holds it over the whole tenant. Nothing was sent",
        ));
    }
    let (held, scoped): (Vec<Assignment>, Vec<Assignment>) = theirs
        .into_iter()
        .partition(|assignment| assignment.directory_scope_id == "/");
    let action = if assign { "role-assign" } else { "role-remove" };
    let mut report = ChangeReport::new(action)
        .field("roleId", role.id.clone())
        .text("role", &role.display_name)
        .field("principalId", target.id.to_string())
        .text("displayName", &target.display_name)
        .field("userPrincipalName", target.user_principal_name.clone());
    let narrower = if scoped.is_empty() {
        String::new()
    } else {
        format!(
            " It holds the role over {} narrower scope(s), which this command does not change; see 'entra role assignments --user'.",
            scoped.len()
        )
    };
    if assign == !held.is_empty() {
        report.set("outcome", "unchanged");
        report.set("remainingTenantWide", held.len());
        report.set("remainingScoped", scoped.len());
        return report.write(
            writer,
            output,
            &format!(
                "{} {} the role {role_name} over the whole tenant. Nothing was sent.{narrower}",
                target.label(),
                if assign {
                    "already holds"
                } else {
                    "does not hold"
                }
            ),
        );
    }
    if !assign {
        // An id that could not reach a route is found before the question.
        crate::graph::opaque_id(&held[0].id)?;
        if graph.signed_in_id().await? == target.id {
            return Err(EntraError::NotWritable {
                name: target.display_name.clone(),
                id: target.id.to_string(),
                reason: "it is the account this command is signed in with, and taking one of its own roles away could lock you out",
            });
        }
    }
    let plan = if assign {
        format!(
            "give {} the directory role {role_name} over the whole tenant",
            target.label()
        )
    } else {
        format!(
            "take the directory role {role_name} away from {}",
            target.label()
        )
    };
    if flags.dry_run {
        return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
    }
    if assign {
        confirm(
            asker,
            flags,
            &plan,
            "The role is active at once and stays until it is removed.",
            role.display_name.trim(),
            "the role's name",
        )?;
    } else {
        confirm(asker, flags, &plan, "", "yes", "yes")?;
    }
    let needs = Needs {
        attempt: if assign {
            "give a directory role"
        } else {
            "take a directory role away"
        },
        scope: "RoleManagement.ReadWrite.Directory",
        remedy: WRITE_REMEDY,
    };
    let outcome = if assign {
        graph.assign_role(role_id, target.id).await
    } else {
        graph.remove_role_assignment(&held[0].id).await
    };
    if let Sent::Unknown(reason) = sent(outcome, needs)? {
        return Err(unknown(
            format!(
                "{} role {role_id} {} principal {}",
                if assign { "give" } else { "take" },
                if assign { "to" } else { "from" },
                target.id
            ),
            reason,
            "See what the principal holds with 'entra role assignments --user'. Running the same command again is safe",
        ));
    }
    report.set("outcome", if assign { "assigned" } else { "removed" });
    let sentence = if assign {
        format!(
            "{} now holds the directory role {role_name} over the whole tenant.",
            target.label()
        )
    } else {
        report.set("remainingTenantWide", held.len() - 1);
        report.set("remainingScoped", scoped.len());
        // Graph listed more than one tenant-wide assignment of the role:
        // one is gone and the principal still holds the role.
        if held.len() > 1 {
            format!(
                "Removed one of {} assignments of the directory role {role_name} that {} holds over the whole tenant; it still holds the role. Run the command again for the next.{narrower}",
                held.len(),
                target.label()
            )
        } else {
            format!(
                "{} no longer holds the directory role {role_name} over the whole tenant.{narrower}",
                target.label()
            )
        }
    };
    report.write(writer, output, &sentence)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{json, Value};
    use wiremock::matchers::{body_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::{nobody, options, Typed};

    const ADMIN_ROLE: &str = "00000000-0000-4000-8000-0000000000a1";
    const HELP_ROLE: &str = "00000000-0000-4000-8000-0000000000a2";
    const UNLISTED_ROLE: &str = "00000000-0000-4000-8000-0000000000a3";
    const PERSON: &str = "00000000-0000-4000-8000-0000000000b1";
    const ME: &str = "00000000-0000-4000-8000-0000000000b2";

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    async fn mount_roles(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/v1.0/roleManagement/directory/roleDefinitions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                { "id": ADMIN_ROLE, "displayName": "Global Administrator", "description": "Everything",
                  "isBuiltIn": true, "templateId": ADMIN_ROLE },
                { "id": HELP_ROLE, "displayName": "Helpdesk Administrator", "description": null,
                  "isBuiltIn": true, "templateId": HELP_ROLE }
            ]})))
            .mount(server)
            .await;
    }

    fn assignment(id: &str, role: &str, principal: &str, name: &str) -> Value {
        json!({
            "id": id,
            "roleDefinitionId": role,
            "principalId": principal,
            "directoryScopeId": "/",
            "principal": {
                "@odata.type": "#microsoft.graph.user",
                "id": principal,
                "displayName": name,
                "userPrincipalName": format!("{}@example.test", name.to_lowercase())
            }
        })
    }

    async fn mount_assignments(server: &MockServer, filter: Option<&str>, rows: Vec<Value>) {
        let mock = Mock::given(method("GET"))
            .and(path("/v1.0/roleManagement/directory/roleAssignments"))
            .and(query_param("$expand", "principal"));
        let mock = match filter {
            Some(filter) => mock.and(query_param("$filter", filter)),
            None => mock,
        };
        mock.respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": rows })))
            .mount(server)
            .await;
    }

    async fn mount_person(server: &MockServer, id: &str) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directoryObjects/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": "#microsoft.graph.user",
                "id": id,
                "displayName": "Alex",
                "userPrincipalName": "alex@example.test"
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": ME })))
            .mount(server)
            .await;
    }

    async fn run(
        server: &MockServer,
        command: &RoleCommand,
        asker: &mut dyn Confirm,
        format: OutputFormat,
    ) -> (Result<()>, String) {
        let mut written = Vec::new();
        let outcome = run_role(
            &mut written,
            &options(format),
            &graph_for(server),
            command,
            asker,
        )
        .await;
        (outcome, String::from_utf8(written).unwrap())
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

    #[tokio::test]
    async fn roles_are_listed_with_their_holders_and_assignments_name_the_principal() {
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_assignments(
            &server,
            None,
            vec![
                assignment("a1-_x", ADMIN_ROLE, PERSON, "Alex"),
                // A live tenant held assignments of roles that the list of
                // definitions leaves out.
                assignment("a2", UNLISTED_ROLE, ME, "Portal"),
            ],
        )
        .await;
        let list = RoleCommand::List { all: false };
        let (outcome, written) = run(&server, &list, &mut nobody(), OutputFormat::Plain).await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!(
                "(unlisted role)\t1\t\t{UNLISTED_ROLE}\nGlobal Administrator\t1\tyes\t{ADMIN_ROLE}\n"
            )
        );
        let all = RoleCommand::List { all: true };
        let (_, written) = run(&server, &all, &mut nobody(), OutputFormat::Json).await;
        assert_eq!(serde_json::from_str::<Value>(&written).unwrap()["count"], 3);
        let every = RoleCommand::Assignments {
            role: None,
            user: None,
        };
        let (_, written) = run(&server, &every, &mut nobody(), OutputFormat::Plain).await;
        assert!(
            written.starts_with(&format!(
                "(unlisted role)\tPortal\tportal@example.test\tuser\ttenant\t{ME}\n"
            )),
            "{written}"
        );

        let by_role = RoleCommand::Assignments {
            role: Some("global administrator".into()),
            user: None,
        };
        let (outcome, written) = run(&server, &by_role, &mut nobody(), OutputFormat::Plain).await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!("Global Administrator\tAlex\talex@example.test\tuser\ttenant\t{PERSON}\n")
        );
        let unknown = RoleCommand::Assignments {
            role: Some("Nonesuch".into()),
            user: None,
        };
        let (outcome, _) = run(&server, &unknown, &mut nobody(), OutputFormat::Plain).await;
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("entra role list --all"));
    }

    #[tokio::test]
    async fn a_role_is_given_after_its_name_is_typed_and_only_when_not_already_held() {
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        let filter = format!("principalId eq '{PERSON}' and roleDefinitionId eq '{HELP_ROLE}'");
        mount_assignments(&server, Some(&filter), vec![]).await;
        Mock::given(method("POST"))
            .and(path("/v1.0/roleManagement/directory/roleAssignments"))
            .and(body_json(json!({
                "@odata.type": "#microsoft.graph.unifiedRoleAssignment",
                "roleDefinitionId": HELP_ROLE,
                "principalId": PERSON,
                "directoryScopeId": "/"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": "new-1" })))
            .expect(1)
            .mount(&server)
            .await;
        let assign = RoleCommand::Assign {
            role: "Helpdesk Administrator".into(),
            principal: PERSON.into(),
            flags: WriteFlags::default(),
        };
        let mut wrong = Typed(vec!["yes"], Vec::new());
        let (outcome, _) = run(&server, &assign, &mut wrong, OutputFormat::Json).await;
        assert!(outcome.unwrap_err().to_string().contains("not confirmed"));
        assert_eq!(changes(&server).await, 0);
        let mut right = Typed(vec!["helpdesk administrator"], Vec::new());
        let (outcome, written) = run(&server, &assign, &mut right, OutputFormat::Json).await;
        outcome.unwrap();
        let report = &serde_json::from_str::<Value>(&written).unwrap()["results"];
        assert_eq!(report["outcome"], "assigned");
        assert_eq!(report["role"], "Helpdesk Administrator");

        // Already held: nothing is sent.
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        mount_assignments(
            &server,
            Some(&filter),
            vec![assignment("held-1", HELP_ROLE, PERSON, "Alex")],
        )
        .await;
        let sure = RoleCommand::Assign {
            role: HELP_ROLE.into(),
            principal: PERSON.into(),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let (outcome, written) = run(&server, &sure, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(written.contains("already holds"), "{written}");
        assert_eq!(changes(&server).await, 0);
    }

    #[tokio::test]
    async fn a_role_is_removed_by_its_assignment_id_but_never_from_the_signed_in_account() {
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        let filter = format!("principalId eq '{PERSON}' and roleDefinitionId eq '{ADMIN_ROLE}'");
        mount_assignments(
            &server,
            Some(&filter),
            vec![assignment("held-1_x", ADMIN_ROLE, PERSON, "Alex")],
        )
        .await;
        Mock::given(method("DELETE"))
            .and(path(
                "/v1.0/roleManagement/directory/roleAssignments/held-1_x",
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let remove = RoleCommand::Remove {
            role: "Global Administrator".into(),
            principal: PERSON.into(),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let (outcome, written) = run(&server, &remove, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(written.contains("no longer holds the directory role Global Administrator"));

        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, ME).await;
        let filter = format!("principalId eq '{ME}' and roleDefinitionId eq '{ADMIN_ROLE}'");
        mount_assignments(
            &server,
            Some(&filter),
            vec![assignment("held-2", ADMIN_ROLE, ME, "Alex")],
        )
        .await;
        let own = RoleCommand::Remove {
            role: "Global Administrator".into(),
            principal: ME.into(),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let (outcome, _) = run(&server, &own, &mut nobody(), OutputFormat::Table).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("lock you out"));
        assert_eq!(changes(&server).await, 0);
    }

    #[test]
    fn a_principal_is_never_a_name() {
        let assign = RoleCommand::Assign {
            role: "Global Administrator".into(),
            principal: "Alex Example".into(),
            flags: WriteFlags::default(),
        };
        assert!(assign
            .validate()
            .unwrap_err()
            .to_string()
            .contains("never a name"));
        assert_eq!(assign.gate().unwrap().command, "role assign");
        assert!(RoleCommand::List { all: false }.gate().is_none());
    }

    #[tokio::test]
    async fn a_removal_acts_only_on_the_assignment_of_this_person_and_role_and_says_what_stays() {
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        let filter = format!("principalId eq '{PERSON}' and roleDefinitionId eq '{ADMIN_ROLE}'");
        let mut scoped = assignment("scoped-1", ADMIN_ROLE, PERSON, "Alex");
        scoped["directoryScopeId"] =
            json!("/administrativeUnits/00000000-0000-4000-8000-0000000000d1");
        mount_assignments(
            &server,
            Some(&filter),
            vec![
                // Rows the filter should never have returned: another
                // person's, and another role's. Neither may be deleted.
                assignment("other-person", ADMIN_ROLE, ME, "Sam"),
                assignment("other-role", HELP_ROLE, PERSON, "Alex"),
                scoped,
                assignment("held-1", ADMIN_ROLE, &PERSON.to_uppercase(), "Alex"),
            ],
        )
        .await;
        Mock::given(method("DELETE"))
            .and(path(
                "/v1.0/roleManagement/directory/roleAssignments/held-1",
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let remove = RoleCommand::Remove {
            role: "Global Administrator".into(),
            principal: PERSON.into(),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let (outcome, written) = run(&server, &remove, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(written.contains("over the whole tenant"), "{written}");
        assert!(written.contains("1 narrower scope"), "{written}");
        assert_eq!(changes(&server).await, 1);

        // Only rows of other people: nothing is held, and nothing is sent.
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        mount_assignments(
            &server,
            Some(&filter),
            vec![assignment("other-person", ADMIN_ROLE, ME, "Sam")],
        )
        .await;
        let (outcome, _) = run(&server, &remove, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert_eq!(changes(&server).await, 0);
    }

    #[tokio::test]
    async fn a_holder_over_two_scopes_counts_once_and_an_unlisted_role_can_be_asked_for_by_id() {
        let server = MockServer::start().await;
        mount_roles(&server).await;
        let mut scoped = assignment("a-2", &ADMIN_ROLE.to_uppercase(), PERSON, "Alex");
        scoped["directoryScopeId"] =
            json!("/administrativeUnits/00000000-0000-4000-8000-0000000000d1");
        mount_assignments(
            &server,
            None,
            vec![
                assignment("a-1", ADMIN_ROLE, PERSON, "Alex"),
                scoped,
                assignment("a-3", UNLISTED_ROLE, PERSON, "Alex"),
            ],
        )
        .await;
        let list = RoleCommand::List { all: false };
        let (outcome, written) = run(&server, &list, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let rows = serde_json::from_str::<Value>(&written).unwrap()["results"].clone();
        let admin = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == ADMIN_ROLE)
            .unwrap();
        assert_eq!(admin["holders"], 1);
        let unlisted = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == UNLISTED_ROLE)
            .unwrap();
        assert_eq!(unlisted["builtIn"], Value::Null);

        let by_id = RoleCommand::Assignments {
            role: Some(UNLISTED_ROLE.into()),
            user: None,
        };
        let (outcome, written) = run(&server, &by_id, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let rows = serde_json::from_str::<Value>(&written).unwrap();
        assert_eq!(rows["count"], 1);
        assert_eq!(rows["results"][0]["roleId"], UNLISTED_ROLE);
    }

    #[tokio::test]
    async fn an_assignment_without_its_scope_decides_nothing_and_a_second_one_is_said() {
        let filter = format!("principalId eq '{PERSON}' and roleDefinitionId eq '{ADMIN_ROLE}'");
        let remove = RoleCommand::Remove {
            role: "Global Administrator".into(),
            principal: PERSON.into(),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        let mut unscoped = assignment("held-1", ADMIN_ROLE, PERSON, "Alex");
        unscoped["directoryScopeId"] = Value::Null;
        mount_assignments(&server, Some(&filter), vec![unscoped]).await;
        for command in [
            remove.clone(),
            RoleCommand::Assign {
                role: "Global Administrator".into(),
                principal: PERSON.into(),
                flags: WriteFlags {
                    yes: true,
                    dry_run: false,
                },
            },
        ] {
            let (outcome, _) = run(&server, &command, &mut nobody(), OutputFormat::Json).await;
            let message = outcome.unwrap_err().to_string();
            assert!(message.contains("without its scope"), "{message}");
        }
        assert_eq!(changes(&server).await, 0);

        // Two tenant-wide assignments: one is removed, and the sentence
        // does not say the role is gone.
        let server = MockServer::start().await;
        mount_roles(&server).await;
        mount_person(&server, PERSON).await;
        mount_assignments(
            &server,
            Some(&filter),
            vec![
                assignment("held-1", ADMIN_ROLE, PERSON, "Alex"),
                assignment("held-2", ADMIN_ROLE, PERSON, "Alex"),
            ],
        )
        .await;
        Mock::given(method("DELETE"))
            .and(path(
                "/v1.0/roleManagement/directory/roleAssignments/held-1",
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, written) = run(&server, &remove, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Removed one of 2 assignments"),
            "{written}"
        );
        assert!(written.contains("it still holds the role"), "{written}");
        assert!(!written.contains("no longer holds"), "{written}");
    }
}
