//! The `entra group` commands that change the directory: `add-member`,
//! `add-owner`, `remove-member`, `remove-owner`, `delete` and `restore`.
//! They are the tool's only directory writes.
//!
//! Each command reads the group, refuses what it must not change, shows
//! what it is about to do, asks for confirmation, and then sends one request
//! through `GraphClient`, which never repeats it. `--no-write` refuses all
//! of them before any account lookup, prompt or network call, and none of
//! them moves to another account when the first is refused.

use std::io::Write;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use crate::change::{Confirm, TerminalConfirm, WriteFlags};
use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, GraphClient, GroupReference, WriteOutcome};
use crate::model::{present, GraphGroup, GroupKind, GroupSource, MemberType};
use crate::output::{sanitize, write_plain_fields, write_pretty_json, OutputFormat, OutputOptions};

/// What a refused write needs, for the error that names it.
const WRITE_SCOPE: &str = "Group.ReadWrite.All";
const WRITE_REMEDY: &str = "Have an administrator grant it, then run 'entra auth refresh --groups-write' (or sign in again with 'entra auth login --directory --groups-write'). The signed-in account must also own the group or hold a role that manages groups, such as Groups Administrator";

/// One change to a group, taken from the command line.
#[derive(Debug, Clone)]
pub struct GroupWrite {
    pub action: Action,
    pub group: String,
    /// The member or owner to remove; `None` for `delete`.
    pub target: Option<String>,
    pub flags: WriteFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    AddMember,
    AddOwner,
    RemoveMember,
    RemoveOwner,
    Delete,
    Restore,
}

impl Action {
    /// The command, for `--no-write` and messages.
    pub fn command(self) -> &'static str {
        match self {
            Self::AddMember => "group add-member",
            Self::AddOwner => "group add-owner",
            Self::RemoveMember => "group remove-member",
            Self::RemoveOwner => "group remove-owner",
            Self::Delete => "group delete",
            Self::Restore => "group restore",
        }
    }

    pub fn effect(self) -> &'static str {
        match self {
            Self::AddMember => "adds a member to a group in the tenant",
            Self::AddOwner => "adds an owner to a group in the tenant",
            Self::RemoveMember => "removes a member from a group in the tenant",
            Self::RemoveOwner => "removes an owner from a group in the tenant",
            Self::Delete => "deletes a group in the tenant",
            Self::Restore => "restores a deleted group in the tenant",
        }
    }

    /// What a refused request was trying to do.
    fn attempt(self) -> &'static str {
        match self {
            Self::AddMember => "add a group member",
            Self::AddOwner => "add a group owner",
            Self::RemoveMember => "remove a group member",
            Self::RemoveOwner => "remove a group owner",
            Self::Delete => "delete a group",
            Self::Restore => "restore a deleted group",
        }
    }

    /// The `outcome` of a report once the request has succeeded.
    fn done(self) -> &'static str {
        match self {
            Self::AddMember | Self::AddOwner => "added",
            Self::RemoveMember | Self::RemoveOwner => "removed",
            Self::Delete => "deleted",
            Self::Restore => "restored",
        }
    }

    fn reference(self) -> Option<GroupReference> {
        match self {
            Self::AddMember | Self::RemoveMember => Some(GroupReference::Members),
            Self::AddOwner | Self::RemoveOwner => Some(GroupReference::Owners),
            Self::Delete | Self::Restore => None,
        }
    }

    fn adds(self) -> bool {
        matches!(self, Self::AddMember | Self::AddOwner)
    }

    /// Whether the group's membership is what changes.
    fn changes_members(self) -> bool {
        matches!(self, Self::AddMember | Self::RemoveMember)
    }

    fn role(self) -> &'static str {
        match self {
            Self::AddOwner | Self::RemoveOwner => "owner",
            _ => "member",
        }
    }
}

impl GroupWrite {
    /// Checks the member or owner key before sign-in; the group key is
    /// checked with the other group commands. A name is refused: a write
    /// must not act on whoever a name happened to match.
    pub fn validate(&self) -> Result<()> {
        if self.action == Action::Restore && Uuid::parse_str(self.group.trim()).is_err() {
            return Err(EntraError::message(
                "a deleted group is restored by its object id; list deleted groups with 'entra group deleted'",
            ));
        }
        let Some(target) = &self.target else {
            return Ok(());
        };
        let role = self.action.role();
        let verb = if self.action.adds() { "add" } else { "remove" };
        if target.trim().is_empty() {
            return Err(EntraError::message(format!(
                "the {role} to {verb} is empty; pass their address or object id"
            )));
        }
        if is_name_key(target) {
            return Err(EntraError::message(format!(
                "{:?} is neither an address nor an object id. A {role} is named by sign-in name, email address or object id, never by name",
                sanitize(target)
            )));
        }
        odata_literal(target)?;
        Ok(())
    }

    /// What `--no-write` and `--no-input` need to know of this command.
    pub fn gate(&self) -> crate::change::Gate {
        crate::change::Gate {
            command: self.action.command(),
            effect: self.action.effect(),
            flags: self.flags,
        }
    }
}

/// The properties that decide whether a group may be changed, beyond those
/// `group get` reads.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Guard {
    #[serde(default)]
    id: String,
    // Each is `None` when the answer left the property out: Graph returns
    // null for a group that has none, so an absent one says nothing.
    #[serde(default, deserialize_with = "present")]
    membership_rule: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    is_assignable_to_role: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present")]
    on_premises_sync_enabled: Option<Option<bool>>,
}

pub(crate) const GUARD_FIELDS: &[&str] = &[
    "id",
    "membershipRule",
    "isAssignableToRole",
    "onPremisesSyncEnabled",
];

/// Why this command must not change the group, if it must not.
pub(crate) fn refusal(
    changes_members: bool,
    deleted: bool,
    group: &GraphGroup,
    guard: &Guard,
) -> Option<&'static str> {
    // Graph returns a deleted security group with `securityEnabled` false,
    // so only a group that is not deleted must show what kind it is.
    if !deleted && group.group.kind() == GroupKind::Other {
        return Some(
            "Graph did not say what kind of group it is, so it cannot be told from one that Exchange manages",
        );
    }
    // The guard is a second read. It must be of this group, and it must
    // hold every property the checks below rest on.
    if !guard.id.eq_ignore_ascii_case(&group.group.id) {
        return Some("Graph answered the read of its protections with another object");
    }
    let (Some(rule), Some(assignable), Some(synced)) = (
        &guard.membership_rule,
        guard.is_assignable_to_role,
        guard.on_premises_sync_enabled,
    ) else {
        return Some(
            "Graph did not say whether it is synchronised, holds directory roles or has a membership rule",
        );
    };
    if group.group.source() == GroupSource::OnPremises || synced == Some(true) {
        return Some("it is synchronised from on-premises Active Directory and is changed there");
    }
    if matches!(
        group.group.kind(),
        GroupKind::Distribution | GroupKind::MailSecurity
    ) {
        return Some(
            "Exchange manages distribution lists and mail-enabled security groups, and Microsoft Graph cannot change them",
        );
    }
    if assignable == Some(true) {
        return Some(
            "it can be assigned to directory roles, and this tool does not change such groups",
        );
    }
    let dynamic = rule.as_deref().is_some_and(|rule| !rule.trim().is_empty())
        || group
            .group
            .group_types
            .iter()
            .any(|kind| kind.eq_ignore_ascii_case("DynamicMembership"));
    if dynamic && changes_members {
        return Some("its membership follows a rule, so its members cannot be changed by hand");
    }
    None
}

/// The member or owner to remove, as resolved before the write.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Target {
    pub(crate) id: Uuid,
    pub(crate) display_name: String,
    pub(crate) user_principal_name: String,
    pub(crate) member_type: MemberType,
}

impl Target {
    /// The object as a person reads it: its name and sign-in name when
    /// Graph returned them, and always its type and object id.
    pub(crate) fn label(&self) -> String {
        let name = sanitize(&self.display_name);
        let sign_in = sanitize(&self.user_principal_name);
        let kind = serde_json::to_value(self.member_type)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default();
        match (name.is_empty(), sign_in.is_empty()) {
            (false, false) => format!("{name} <{sign_in}> ({kind} {})", self.id),
            (false, true) => format!("{name} ({kind} {})", self.id),
            _ => format!("{kind} {}", self.id),
        }
    }
}

pub(crate) async fn resolve_target(graph: &GraphClient, key: &str) -> Result<Target> {
    if let Ok(id) = Uuid::parse_str(key.trim()) {
        let object = graph.get_directory_object(id).await?;
        return Ok(Target {
            id,
            member_type: object.member_type(),
            display_name: object.display_name,
            user_principal_name: object.user_principal_name,
        });
    }
    let user = graph.get_user(key).await?;
    let id = Uuid::parse_str(&user.id)
        .map_err(|_| EntraError::message("Graph returned the person without a usable object id"))?;
    Ok(Target {
        id,
        display_name: user.display_name,
        user_principal_name: user.user_principal_name,
        member_type: MemberType::User,
    })
}

/// What a write command reports. `outcome` is `added`, `removed`,
/// `deleted`, `restored` or `dry-run`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteReport {
    pub action: Action,
    pub outcome: &'static str,
    pub group_id: String,
    pub group_display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_user_principal_name: String,
    /// Set when a delete or a restore had no answer and reading the group
    /// again showed that it had worked.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub confirmed_by_reading: bool,
    /// Set to false by a dry run that names a member or owner: whether they
    /// are one now was not read. The lists lag behind changes, and Graph
    /// itself refuses an add or a removal that does not fit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership_checked: Option<bool>,
}

impl WriteReport {
    pub fn wrap_untrusted(&self, id: &str) -> Self {
        let wrap = |text: &str| {
            if text.is_empty() {
                String::new()
            } else {
                format!("[UNTRUSTED:{id}]{text}[/UNTRUSTED:{id}]")
            }
        };
        let mut out = self.clone();
        out.group_display_name = wrap(&out.group_display_name);
        out.target_display_name = wrap(&out.target_display_name);
        out
    }
}

/// Runs one group write under the client's one identity.
pub async fn run_group_write(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    write: &GroupWrite,
    confirm: &mut dyn Confirm,
) -> Result<()> {
    let action = write.action;
    // A deleted group is read from the deleted items. Graph keeps its
    // rule and its role assignability there, as a live tenant showed, so a
    // role-assignable group is refused deleted as well.
    let (group, guard) = if action == Action::Restore {
        let id = Uuid::parse_str(write.group.trim())
            .map_err(|_| EntraError::message("a deleted group is restored by its object id"))?;
        let group = graph.get_deleted_group(id).await?;
        let guard = graph.get_deleted_group_properties(id, GUARD_FIELDS).await?;
        (group, guard)
    } else {
        let group = graph.get_group(&write.group).await?;
        let id = usable_id(&group)?;
        let guard = graph.get_group_properties(id, GUARD_FIELDS).await?;
        (group, guard)
    };
    let group_id = usable_id(&group)?;
    let deleted = action == Action::Restore;
    if let Some(reason) = refusal(action.changes_members(), deleted, &group, &guard) {
        return Err(EntraError::NotWritable {
            name: group.group.display_name.clone(),
            id: group.group.id.clone(),
            reason,
        });
    }
    let target = match &write.target {
        Some(key) => Some(resolve_target(graph, key).await?),
        None => None,
    };
    // A deleted group has no kind to show: Graph blanks what tells it.
    let group_label = if action == Action::Restore {
        format!("{} (group {group_id})", sanitize(&group.group.display_name))
    } else {
        format!(
            "{} ({} group {group_id})",
            sanitize(&group.group.display_name),
            group.group.kind().label()
        )
    };
    let role = action.role();
    // What will be sent, decided once: the plan shown, the request and the
    // sentence printed all come from this.
    let step = match (action, &target) {
        (Action::AddMember | Action::AddOwner, Some(target)) => Step::Add(target),
        (Action::RemoveMember | Action::RemoveOwner, Some(target)) => Step::Remove(target),
        (Action::Delete, None) => Step::Delete,
        (Action::Restore, None) => Step::Restore,
        _ => {
            return Err(EntraError::message(
                "the command and what it names do not fit together, so nothing was sent",
            ))
        }
    };
    let plan = match step {
        Step::Add(target) => format!("add {} to the {role}s of {group_label}", target.label()),
        Step::Remove(target) => {
            format!(
                "remove {} from the {role}s of {group_label}",
                target.label()
            )
        }
        Step::Delete => format!("delete {group_label}"),
        Step::Restore => format!("restore the deleted {group_label}"),
    };
    let mut report = WriteReport {
        action,
        outcome: "dry-run",
        group_id: group.group.id.clone(),
        group_display_name: group.group.display_name.clone(),
        target_id: target
            .as_ref()
            .map(|target| target.id.to_string())
            .unwrap_or_default(),
        target_display_name: target
            .as_ref()
            .map(|target| target.display_name.clone())
            .unwrap_or_default(),
        target_user_principal_name: target
            .as_ref()
            .map(|target| target.user_principal_name.clone())
            .unwrap_or_default(),
        confirmed_by_reading: false,
        membership_checked: None,
    };
    if write.flags.dry_run {
        let unchecked = match step {
            Step::Add(_) => format!(
                " Whether they are already a direct {role} was not checked; Graph refuses the change if they are."
            ),
            Step::Remove(_) => format!(
                " Whether they are a direct {role} was not checked; Graph refuses the change if they are not."
            ),
            Step::Delete | Step::Restore => String::new(),
        };
        report.membership_checked = (!unchecked.is_empty()).then_some(false);
        return write_report(
            &mut writer,
            output,
            &report,
            &format!("Would {plan}. Nothing was sent.{unchecked}"),
        );
    }
    if !write.flags.yes {
        confirmed(confirm, action, &plan, &group)?;
    }
    let reference = action.reference();
    let (outcome, action_text) = match (step, reference) {
        (Step::Add(target), Some(reference)) => (
            graph
                .add_group_reference(group_id, reference, target.id)
                .await,
            format!("add {role} {} to group {group_id}", target.id),
        ),
        (Step::Remove(target), Some(reference)) => (
            graph
                .remove_group_reference(group_id, reference, target.id)
                .await,
            format!("remove {role} {} from group {group_id}", target.id),
        ),
        (Step::Delete, None) => (
            graph.delete_group(group_id).await,
            format!("delete group {group_id}"),
        ),
        (Step::Restore, None) => (
            graph.restore_deleted(group_id).await,
            format!("restore group {group_id}"),
        ),
        _ => {
            return Err(EntraError::message(
                "the command and what it names do not fit together, so nothing was sent",
            ))
        }
    };
    match outcome {
        WriteOutcome::Done(_) => {}
        WriteOutcome::NotSent(error) => {
            return Err(error.context("the request could not be sent, so nothing was changed"));
        }
        WriteOutcome::Refused(error) => return Err(refused(error, action)),
        WriteOutcome::Unknown { reason } => {
            // Reading a group by object id does not lag, so it settles a
            // delete or a restore. The member and owner lists do lag, so
            // nothing is read after an add or a removal.
            let settled = match step {
                Step::Delete => graph.group_exists(group_id).await.ok() == Some(false),
                Step::Restore => graph.group_exists(group_id).await.ok() == Some(true),
                Step::Add(_) | Step::Remove(_) => false,
            };
            if !settled {
                return Err(EntraError::WriteOutcomeUnknown {
                    action: action_text,
                    reason,
                    advice: match step {
                        Step::Add(_) => "Check with 'entra group members' or 'entra group owners' in a few minutes. Running the same command again is safe: an answer that the reference already exists means it was added",
                        Step::Remove(_) => "Check with 'entra group members' or 'entra group owners' in a few minutes. Running the same command again is safe: an answer that the object is not in the group means it was removed",
                        Step::Delete => "Read the group with 'entra group get' before trying again",
                        Step::Restore => "Read the group with 'entra group get': when it is found, the restore worked. Running the same command again is safe",
                    },
                });
            }
            report.confirmed_by_reading = true;
        }
    }
    report.outcome = action.done();
    let sentence = match step {
        Step::Add(target) => format!(
            "Added {} to the {role}s of {group_label}.",
            target.label()
        ),
        Step::Remove(target) => format!(
            "Removed {} from the {role}s of {group_label}.",
            target.label()
        ),
        Step::Delete => format!(
            "Deleted {group_label}. Microsoft Entra keeps a deleted group for 30 days; 'entra group restore {group_id}' brings it back."
        ),
        Step::Restore => format!("Restored {group_label}."),
    };
    write_report(&mut writer, output, &report, &sentence)
}

/// The one request a command sends.
#[derive(Clone, Copy)]
enum Step<'a> {
    Add(&'a Target),
    Remove(&'a Target),
    Delete,
    Restore,
}

pub(crate) fn usable_id(group: &GraphGroup) -> Result<Uuid> {
    Uuid::parse_str(&group.group.id)
        .map_err(|_| EntraError::message("Graph returned the group without a usable object id"))
}

/// Asks for the confirmation word. A delete takes the group's object id,
/// which nobody types by habit; every other change takes `yes`. An add says
/// what the new member or owner gains.
fn confirmed(
    confirm: &mut dyn Confirm,
    action: Action,
    plan: &str,
    group: &GraphGroup,
) -> Result<()> {
    let (word, prompt) = match action {
        Action::Delete => (
            group.group.id.clone(),
            format!("About to {plan}.\nType the group's object id to delete it: "),
        ),
        Action::AddMember => (
            "yes".to_owned(),
            format!("About to {plan}.\nA member gets whatever the group grants: applications, sites, licences.\nType yes to continue: "),
        ),
        Action::AddOwner => (
            "yes".to_owned(),
            format!("About to {plan}.\nAn owner can change the group's members and settings.\nType yes to continue: "),
        ),
        _ => (
            "yes".to_owned(),
            format!("About to {plan}.\nType yes to continue: "),
        ),
    };
    let typed = confirm.ask(&prompt)?;
    if typed.eq_ignore_ascii_case(&word) {
        Ok(())
    } else {
        Err(EntraError::message("not confirmed, so nothing was sent"))
    }
}

fn refused(error: EntraError, action: Action) -> EntraError {
    if error.is_permission() {
        return error.permission_with_scope(action.attempt(), WRITE_SCOPE, WRITE_REMEDY);
    }
    if error.is_not_found() && matches!(action, Action::RemoveMember | Action::RemoveOwner) {
        return error.context(format!(
            "Graph found no such direct {} in the group, so nothing was changed",
            action.role()
        ));
    }
    error.context("Graph refused the request, so nothing was changed")
}

fn write_report(
    mut writer: impl Write,
    output: &OutputOptions,
    report: &WriteReport,
    sentence: &str,
) -> Result<()> {
    match output.format {
        OutputFormat::Json => {
            let value = output.wrapped_json_value(report, WriteReport::wrap_untrusted)?;
            write_pretty_json(writer, &value)
        }
        OutputFormat::Plain => {
            let mut fields = vec![
                "action",
                "outcome",
                "groupId",
                "groupDisplayName",
                "targetId",
                "targetDisplayName",
                "targetUserPrincipalName",
            ];
            // As in JSON: present only when a read settled the outcome.
            if report.confirmed_by_reading {
                fields.push("confirmedByReading");
            }
            // As in JSON: present only in a dry run that names someone.
            if report.membership_checked.is_some() {
                fields.push("membershipChecked");
            }
            write_plain_fields(writer, report, &fields)
        }
        OutputFormat::Table => {
            writeln!(writer, "{sentence}")?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{json, Value};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::{nobody, options, Typed};

    const GROUP: &str = "00000000-0000-4000-8000-000000000001";
    const PERSON: &str = "00000000-0000-4000-8000-000000000002";

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    fn write(action: Action, target: Option<&str>, flags: WriteFlags) -> GroupWrite {
        GroupWrite {
            action,
            group: GROUP.into(),
            target: target.map(str::to_owned),
            flags,
        }
    }

    const YES: WriteFlags = WriteFlags {
        yes: true,
        dry_run: false,
    };
    const ASK: WriteFlags = WriteFlags {
        yes: false,
        dry_run: false,
    };

    /// A cloud security group, as `group get` and the guard read it.
    async fn mount_group(server: &MockServer, change: impl Fn(&mut Value)) {
        let mut group = json!({
            "id": GROUP,
            "displayName": "Old Project",
            "mail": null,
            "mailEnabled": false,
            "securityEnabled": true,
            "groupTypes": [],
            "onPremisesSyncEnabled": null,
            "membershipRule": null,
            "isAssignableToRole": null
        });
        change(&mut group);
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{GROUP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(group))
            .mount(server)
            .await;
    }

    async fn mount_person(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directoryObjects/{PERSON}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": "#microsoft.graph.user",
                "id": PERSON,
                "displayName": "Morgan Example",
                "userPrincipalName": "morgan@example.test",
                "accountEnabled": false,
                "userType": "Member"
            })))
            .mount(server)
            .await;
    }

    async fn mount_delete(server: &MockServer, route: &str, response: ResponseTemplate) {
        Mock::given(method("DELETE"))
            .and(path(route.to_owned()))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
    }

    fn member_route() -> String {
        format!("/v1.0/groups/{GROUP}/members/{PERSON}/$ref")
    }

    async fn deletes_sent(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() != "GET")
            .count()
    }

    async fn run(
        server: &MockServer,
        write: &GroupWrite,
        confirm: &mut dyn Confirm,
        format: OutputFormat,
    ) -> (Result<()>, String) {
        let mut written = Vec::new();
        let outcome = run_group_write(
            &mut written,
            &options(format),
            &graph_for(server),
            write,
            confirm,
        )
        .await;
        (outcome, String::from_utf8(written).unwrap())
    }

    #[test]
    fn a_member_is_named_by_address_or_object_id_never_by_name() {
        let named = write(Action::RemoveMember, Some("Morgan Example"), YES);
        let message = named.validate().unwrap_err().to_string();
        assert!(message.contains("never by name"), "{message}");
        let empty = write(Action::RemoveOwner, Some("  "), YES);
        assert!(empty.validate().unwrap_err().to_string().contains("owner"));
        assert!(write(Action::RemoveMember, Some(PERSON), YES)
            .validate()
            .is_ok());
        assert!(write(Action::RemoveMember, Some("m@example.test"), YES)
            .validate()
            .is_ok());
        assert!(write(Action::Delete, None, YES).validate().is_ok());
    }

    #[tokio::test]
    async fn a_member_is_removed_with_one_delete_of_its_reference() {
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_person(&server).await;
        mount_delete(&server, &member_route(), ResponseTemplate::new(204)).await;
        let request = write(Action::RemoveMember, Some(PERSON), YES);
        let (outcome, written) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let value: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(
            value["results"],
            json!({
                "action": "remove-member",
                "outcome": "removed",
                "groupId": GROUP,
                "groupDisplayName": "Old Project",
                "targetId": PERSON,
                "targetDisplayName": "Morgan Example",
                "targetUserPrincipalName": "morgan@example.test"
            })
        );
        assert_eq!(deletes_sent(&server).await, 1);
    }

    #[tokio::test]
    async fn an_owner_is_removed_from_the_owners_route_and_a_person_is_found_by_address() {
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/morgan@example.test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": PERSON,
                "displayName": "Morgan Example",
                "userPrincipalName": "morgan@example.test"
            })))
            .mount(&server)
            .await;
        mount_delete(
            &server,
            &format!("/v1.0/groups/{GROUP}/owners/{PERSON}/$ref"),
            ResponseTemplate::new(204),
        )
        .await;
        let request = write(Action::RemoveOwner, Some("morgan@example.test"), YES);
        let (outcome, written) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Removed Morgan Example <morgan@example.test>"),
            "{written}"
        );
        assert!(
            written.contains("from the owners of Old Project"),
            "{written}"
        );
    }

    #[tokio::test]
    async fn a_dry_run_and_an_unconfirmed_run_send_nothing() {
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_person(&server).await;
        let dry = write(
            Action::RemoveMember,
            Some(PERSON),
            WriteFlags {
                yes: false,
                dry_run: true,
            },
        );
        let mut asked = nobody();
        let (outcome, written) = run(&server, &dry, &mut asked, OutputFormat::Table).await;
        outcome.unwrap();
        assert!(
            written.starts_with("Would remove Morgan Example"),
            "{written}"
        );
        assert!(written.contains("Nothing was sent"));
        assert!(
            written.contains("a direct member was not checked"),
            "{written}"
        );
        assert!(asked.1.is_empty());
        let (outcome, written) = run(&server, &dry, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        assert!(
            written.contains("\"membershipChecked\": false"),
            "{written}"
        );
        let (outcome, written) = run(&server, &dry, &mut nobody(), OutputFormat::Plain).await;
        outcome.unwrap();
        assert!(written.ends_with("membershipChecked\tfalse\n"), "{written}");

        let mut declined = Typed(vec!["no"], Vec::new());
        let request = write(Action::RemoveMember, Some(PERSON), ASK);
        let (outcome, written) = run(&server, &request, &mut declined, OutputFormat::Table).await;
        assert!(outcome.unwrap_err().to_string().contains("not confirmed"));
        assert!(written.is_empty());
        assert!(declined.1[0].contains("Morgan Example") && declined.1[0].contains("Old Project"));
        assert_eq!(deletes_sent(&server).await, 0);
    }

    #[tokio::test]
    async fn a_delete_is_confirmed_by_typing_the_groups_object_id() {
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        let request = write(Action::Delete, None, ASK);
        // `yes`, and the group's name, are not enough.
        for wrong in ["yes", "Old Project"] {
            let (outcome, _) = run(
                &server,
                &request,
                &mut Typed(vec![wrong], Vec::new()),
                OutputFormat::Table,
            )
            .await;
            assert!(outcome.unwrap_err().to_string().contains("not confirmed"));
        }
        assert_eq!(deletes_sent(&server).await, 0);
        mount_delete(
            &server,
            &format!("/v1.0/groups/{GROUP}"),
            ResponseTemplate::new(204),
        )
        .await;
        let (outcome, written) = run(
            &server,
            &request,
            &mut Typed(vec![GROUP], Vec::new()),
            OutputFormat::Plain,
        )
        .await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!("action\tdelete\noutcome\tdeleted\ngroupId\t{GROUP}\ngroupDisplayName\tOld Project\ntargetId\t\ntargetDisplayName\t\ntargetUserPrincipalName\t\n")
        );
    }

    #[tokio::test]
    async fn groups_this_tool_must_not_change_are_refused_before_anything_is_sent() {
        type Change = fn(&mut Value);
        let cases: [(Action, Change, &str); 5] = [
            (
                Action::Delete,
                |group| group["onPremisesSyncEnabled"] = json!(true),
                "on-premises Active Directory",
            ),
            (
                Action::RemoveMember,
                |group| group["mailEnabled"] = json!(true),
                "Exchange manages",
            ),
            (
                Action::RemoveOwner,
                |group| {
                    group["mailEnabled"] = json!(true);
                    group["securityEnabled"] = json!(false);
                },
                "Exchange manages",
            ),
            (
                Action::Delete,
                |group| group["isAssignableToRole"] = json!(true),
                "directory roles",
            ),
            (
                Action::RemoveMember,
                |group| group["membershipRule"] = json!("user.department -eq \"Sales\""),
                "follows a rule",
            ),
        ];
        for (action, change, expected) in cases {
            let server = MockServer::start().await;
            mount_group(&server, change).await;
            let target = (action != Action::Delete).then_some(PERSON);
            let request = write(action, target, YES);
            let (outcome, written) =
                run(&server, &request, &mut nobody(), OutputFormat::Json).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.metadata().0, "NotWritable");
            let message = error.to_string();
            assert!(message.contains(expected), "{message}");
            assert!(message.contains("Nothing was sent") && written.is_empty());
            assert_eq!(deletes_sent(&server).await, 0);
            // The group's name is directory text, so it is marked.
            let marked = error.with_untrusted_marked("abc").to_string();
            assert!(
                marked.contains("[UNTRUSTED:abc]Old Project[/UNTRUSTED:abc]"),
                "{marked}"
            );
        }
        // A dynamic group can still lose an owner or be deleted.
        let server = MockServer::start().await;
        mount_group(&server, |group| {
            group["membershipRule"] = json!("user.department -eq \"Sales\"");
        })
        .await;
        mount_delete(
            &server,
            &format!("/v1.0/groups/{GROUP}"),
            ResponseTemplate::new(204),
        )
        .await;
        let (outcome, _) = run(
            &server,
            &write(Action::Delete, None, YES),
            &mut nobody(),
            OutputFormat::Json,
        )
        .await;
        outcome.unwrap();
    }

    #[tokio::test]
    async fn a_refusal_is_reported_once_and_never_sent_again() {
        let denied = json!({"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges to complete the operation."}});
        let missing = json!({"error": {"code": "Request_ResourceNotFound", "message": "Resource does not exist or one of its queried reference-property objects are not present."}});
        // The answer a live tenant gave when the last owner of a security
        // group was to be removed, ids replaced.
        let last_owner = json!({"error": {
            "code": "Request_BadRequest",
            "message": "The group must have at least one owner, hence this owner cannot be removed.",
            "innerError": {
                "date": "2026-12-30T12:03:00",
                "request-id": "00000000-0000-4000-8000-0000000000a1",
                "client-request-id": "00000000-0000-4000-8000-0000000000a1"
            }
        }});
        let cases = [
            (400, last_owner, "at least one owner", "Request_BadRequest"),
            (
                403,
                denied,
                "Group.ReadWrite.All",
                "Authorization_RequestDenied",
            ),
            (404, missing, "no such direct member", "ResourceNotFound"),
            (
                429,
                json!({"error": {"code": "TooManyRequests", "message": "slow down"}}),
                "nothing was changed",
                "TooManyRequests",
            ),
        ];
        for (status, body, expected, code) in cases {
            let server = MockServer::start().await;
            mount_group(&server, |_| {}).await;
            mount_person(&server).await;
            mount_delete(
                &server,
                &member_route(),
                ResponseTemplate::new(status).set_body_json(body),
            )
            .await;
            let request = write(Action::RemoveMember, Some(PERSON), YES);
            let (outcome, written) =
                run(&server, &request, &mut nobody(), OutputFormat::Json).await;
            let error = outcome.unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(error.metadata(), (code, status));
            assert!(written.is_empty());
            assert_eq!(deletes_sent(&server).await, 1);
        }
    }

    #[tokio::test]
    async fn an_unanswered_removal_is_unknown_and_an_unanswered_delete_is_settled_by_reading() {
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_person(&server).await;
        mount_delete(&server, &member_route(), ResponseTemplate::new(503)).await;
        let request = write(Action::RemoveMember, Some(PERSON), YES);
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
        let message = error.to_string();
        assert!(
            message.contains("did not send it again") && message.contains("503"),
            "{message}"
        );
        // No name reaches this error: it holds object ids only.
        assert!(!message.contains("Morgan") && !message.contains("Old Project"));
        assert_eq!(deletes_sent(&server).await, 1);

        // A delete that got no answer, with the group gone on reading again.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{GROUP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": GROUP, "displayName": "Old Project", "mailEnabled": false,
                "securityEnabled": true, "groupTypes": [], "membershipRule": null,
                "isAssignableToRole": null, "onPremisesSyncEnabled": null
            })))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{GROUP}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "gone"}
            })))
            .mount(&server)
            .await;
        mount_delete(
            &server,
            &format!("/v1.0/groups/{GROUP}"),
            ResponseTemplate::new(504),
        )
        .await;
        let request = write(Action::Delete, None, YES);
        let (outcome, written) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        outcome.unwrap();
        let value: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(value["results"]["outcome"], "deleted");
        assert_eq!(value["results"]["confirmedByReading"], true);
        assert_eq!(deletes_sent(&server).await, 1);

        // Still there on reading again: the outcome stays unknown.
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_delete(
            &server,
            &format!("/v1.0/groups/{GROUP}"),
            ResponseTemplate::new(500),
        )
        .await;
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        assert_eq!(outcome.unwrap_err().metadata().0, "WriteOutcomeUnknown");
        assert_eq!(deletes_sent(&server).await, 1);
    }

    async fn bodies_sent(server: &MockServer) -> Vec<(String, String, String)> {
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
                    String::from_utf8(request.body.clone()).unwrap(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn a_member_or_owner_is_added_with_one_post_naming_the_object() {
        for (action, relation) in [(Action::AddMember, "members"), (Action::AddOwner, "owners")] {
            let server = MockServer::start().await;
            mount_group(&server, |_| {}).await;
            mount_person(&server).await;
            Mock::given(method("POST"))
                .and(path(format!("/v1.0/groups/{GROUP}/{relation}/$ref")))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(&server)
                .await;
            let request = write(action, Some(PERSON), ASK);
            let mut typed = Typed(vec!["yes"], Vec::new());
            let (outcome, written) = run(&server, &request, &mut typed, OutputFormat::Json).await;
            outcome.unwrap();
            let value: Value = serde_json::from_str(&written).unwrap();
            assert_eq!(value["results"]["outcome"], "added");
            assert_eq!(value["results"]["targetId"], PERSON);
            // The confirmation says what the new member or owner gains.
            let gains = if action == Action::AddMember {
                "whatever the group grants"
            } else {
                "can change the group's members"
            };
            assert!(typed.1[0].contains(gains), "{}", typed.1[0]);
            let sent = bodies_sent(&server).await;
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, "POST");
            let body: Value = serde_json::from_str(&sent[0].2).unwrap();
            assert_eq!(
                body,
                json!({"@odata.id": format!("{}/v1.0/directoryObjects/{PERSON}", server.uri())})
            );
        }
    }

    #[tokio::test]
    async fn an_add_that_graph_refuses_or_does_not_answer_is_never_sent_again() {
        // The answer a live tenant gave for someone already in the group.
        let already = json!({"error": {
            "code": "Request_BadRequest",
            "message": "One or more added object references already exist for the following modified properties: 'members'."
        }});
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_person(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/groups/{GROUP}/members/$ref")))
            .respond_with(ResponseTemplate::new(400).set_body_json(already))
            .expect(1)
            .mount(&server)
            .await;
        let request = write(Action::AddMember, Some(PERSON), YES);
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata(), ("Request_BadRequest", 400));
        assert!(error.to_string().contains("nothing was changed"), "{error}");

        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_person(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1.0/groups/{GROUP}/members/$ref")))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
        assert!(
            error
                .to_string()
                .contains("already exists means it was added"),
            "{error}"
        );
        assert_eq!(deletes_sent(&server).await, 1);

        // A group whose membership follows a rule gains no member by hand,
        // but can gain an owner.
        let server = MockServer::start().await;
        mount_group(&server, |group| {
            group["membershipRule"] = json!("user.department -eq \"Sales\"");
        })
        .await;
        mount_person(&server).await;
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Json).await;
        assert_eq!(outcome.unwrap_err().metadata().0, "NotWritable");
        assert_eq!(deletes_sent(&server).await, 0);
        let owner = write(
            Action::AddOwner,
            Some(PERSON),
            WriteFlags {
                yes: false,
                dry_run: true,
            },
        );
        let (outcome, written) = run(&server, &owner, &mut nobody(), OutputFormat::Table).await;
        outcome.unwrap();
        assert!(written.starts_with("Would add Morgan Example"), "{written}");
    }

    async fn mount_deleted_group(server: &MockServer, odata_type: &str) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directory/deletedItems/{GROUP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": odata_type,
                "id": GROUP,
                "displayName": "Old Project",
                "mailEnabled": false,
                "securityEnabled": false,
                "groupTypes": [],
                "membershipRule": null,
                "isAssignableToRole": null,
                "onPremisesSyncEnabled": null,
                "deletedDateTime": "2026-12-30T11:33:04Z"
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_deleted_group_is_restored_by_object_id_with_one_post() {
        let by_address = GroupWrite {
            action: Action::Restore,
            group: "old@example.test".into(),
            target: None,
            flags: YES,
        };
        let message = by_address.validate().unwrap_err().to_string();
        assert!(message.contains("entra group deleted"), "{message}");

        let server = MockServer::start().await;
        mount_deleted_group(&server, "#microsoft.graph.group").await;
        let restore_route = format!("/v1.0/directory/deletedItems/{GROUP}/restore");
        // A POST with no body must still say its length: Graph answered
        // one without it with 411.
        Mock::given(method("POST"))
            .and(path(restore_route.clone()))
            .and(wiremock::matchers::header("content-length", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": GROUP})))
            .expect(1)
            .mount(&server)
            .await;
        let request = write(Action::Restore, None, ASK);
        let mut typed = Typed(vec!["yes"], Vec::new());
        let (outcome, written) = run(&server, &request, &mut typed, OutputFormat::Table).await;
        outcome.unwrap();
        assert_eq!(written, format!("Restored Old Project (group {GROUP}).\n"));
        assert_eq!(
            bodies_sent(&server).await,
            vec![("POST".to_owned(), restore_route, String::new())]
        );

        // A deleted object that is not a group is not restored here.
        let server = MockServer::start().await;
        mount_deleted_group(&server, "#microsoft.graph.user").await;
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
        assert!(outcome.unwrap_err().to_string().contains("is not a group"));
        assert_eq!(deletes_sent(&server).await, 0);
    }

    #[tokio::test]
    async fn an_unanswered_restore_is_settled_by_reading_the_group() {
        let request = write(Action::Restore, None, YES);
        for (status, restored) in [(200, true), (404, false)] {
            let server = MockServer::start().await;
            mount_deleted_group(&server, "#microsoft.graph.group").await;
            Mock::given(method("POST"))
                .and(path(format!(
                    "/v1.0/directory/deletedItems/{GROUP}/restore"
                )))
                .respond_with(ResponseTemplate::new(504))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/groups/{GROUP}")))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "id": GROUP,
                    "error": {"code": "Request_ResourceNotFound", "message": "gone"}
                })))
                .mount(&server)
                .await;
            let (outcome, written) =
                run(&server, &request, &mut nobody(), OutputFormat::Json).await;
            if restored {
                outcome.unwrap();
                let value: Value = serde_json::from_str(&written).unwrap();
                assert_eq!(value["results"]["outcome"], "restored");
                assert_eq!(value["results"]["confirmedByReading"], true);
            } else {
                let error = outcome.unwrap_err();
                assert_eq!(error.metadata().0, "WriteOutcomeUnknown");
                assert!(error.to_string().contains("restore group"), "{error}");
            }
            assert_eq!(deletes_sent(&server).await, 1);
        }
    }

    #[tokio::test]
    async fn wrapped_json_marks_the_names() {
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        mount_person(&server).await;
        mount_delete(&server, &member_route(), ResponseTemplate::new(204)).await;
        let request = write(Action::RemoveMember, Some(PERSON), YES);
        let wrapped = OutputOptions {
            wrap_untrusted: true,
            ..options(OutputFormat::Json)
        };
        let mut written = Vec::new();
        run_group_write(
            &mut written,
            &wrapped,
            &graph_for(&server),
            &request,
            &mut nobody(),
        )
        .await
        .unwrap();
        let value: Value = serde_json::from_slice(&written).unwrap();
        let results = &value["results"];
        assert!(results["groupDisplayName"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert!(results["targetDisplayName"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert_eq!(results["targetUserPrincipalName"], "morgan@example.test");
    }

    #[tokio::test]
    async fn a_deleted_group_that_can_hold_roles_is_not_restored() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directory/deletedItems/{GROUP}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": "#microsoft.graph.group",
                "id": GROUP,
                "displayName": "Old Project",
                "mailEnabled": false,
                "securityEnabled": false,
                "groupTypes": [],
                "isAssignableToRole": true,
                "membershipRule": null,
                "onPremisesSyncEnabled": null
            })))
            .mount(&server)
            .await;
        let request = write(Action::Restore, None, YES);
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("directory roles"), "{error}");
        assert_eq!(deletes_sent(&server).await, 0);
    }

    #[tokio::test]
    async fn a_group_of_unknown_kind_or_with_a_dynamic_type_is_not_changed() {
        // Graph did not say whether it is mail-enabled or a security group.
        let server = MockServer::start().await;
        mount_group(&server, |group| {
            group["mailEnabled"] = Value::Null;
            group["securityEnabled"] = Value::Null;
        })
        .await;
        mount_person(&server).await;
        let request = write(Action::RemoveMember, Some(PERSON), YES);
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("what kind of group"), "{error}");

        // The type says dynamic although no rule came back.
        let server = MockServer::start().await;
        mount_group(&server, |group| {
            group["groupTypes"] = json!(["DynamicMembership"]);
        })
        .await;
        mount_person(&server).await;
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
        let error = outcome.unwrap_err();
        assert_eq!(error.metadata().0, "NotWritable");
        assert!(error.to_string().contains("follows a rule"), "{error}");
        assert_eq!(deletes_sent(&server).await, 0);
    }

    #[tokio::test]
    async fn the_protection_read_must_be_of_this_group_and_say_everything() {
        let request = write(Action::Delete, None, YES);
        // The same route serves both reads, so the answer is this group
        // without one property, then this group's id replaced.
        for (change, reason) in [
            (
                Box::new(|group: &mut Value| {
                    group.as_object_mut().unwrap().remove("isAssignableToRole");
                }) as Box<dyn Fn(&mut Value)>,
                "did not say",
            ),
            (
                Box::new(|group: &mut Value| {
                    group
                        .as_object_mut()
                        .unwrap()
                        .remove("onPremisesSyncEnabled");
                }),
                "did not say",
            ),
            (
                Box::new(|group: &mut Value| {
                    group.as_object_mut().unwrap().remove("membershipRule");
                }),
                "did not say",
            ),
        ] {
            let server = MockServer::start().await;
            mount_group(&server, change).await;
            let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
            let error = outcome.unwrap_err();
            assert_eq!(error.metadata().0, "NotWritable");
            assert!(error.to_string().contains(reason), "{error}");
            assert_eq!(deletes_sent(&server).await, 0);
        }

        // Asked for one group by id, answered with another: nothing is
        // read further and nothing is sent.
        let server = MockServer::start().await;
        mount_group(&server, |group| {
            group["id"] = json!(PERSON);
        })
        .await;
        let (outcome, _) = run(&server, &request, &mut nobody(), OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("another object"), "{message}");
        assert_eq!(deletes_sent(&server).await, 0);

        // A member named by id whose read returns another object.
        let server = MockServer::start().await;
        mount_group(&server, |_| {}).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directoryObjects/{PERSON}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.type": "#microsoft.graph.user",
                "id": GROUP,
                "displayName": "Somebody Else"
            })))
            .mount(&server)
            .await;
        let remove = write(Action::RemoveMember, Some(PERSON), YES);
        let (outcome, _) = run(&server, &remove, &mut nobody(), OutputFormat::Table).await;
        let message = outcome.unwrap_err().to_string();
        assert!(message.contains("another object"), "{message}");
        assert_eq!(deletes_sent(&server).await, 0);
    }
}
