//! `entra group list`: every group in the directory with its owner and
//! member counts, and the findings that make a cloud group a candidate for
//! pruning. The rows are derived records with no `raw`. Every read goes
//! through `GraphClient`; nothing here changes the directory.
//!
//! The groups are listed in one paged read. Owners and members are then
//! read per cloud group, because Graph refuses to expand either on the list
//! for a sign-in that holds `GroupMember.Read.All` (seen live: 403
//! `Authorization_RequestDenied`).

use std::collections::HashMap;
use std::io::Write;

use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::error::{EntraError, Result};
use crate::graph::GraphClient;
use crate::model::{Group, GroupKind, GroupSource, MemberType};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

/// How many groups have their owners and members read at once.
const CONCURRENT_GROUPS: usize = 8;

/// The properties read for each listed group.
pub const LIST_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "mail",
    "mailEnabled",
    "securityEnabled",
    "groupTypes",
    "onPremisesSyncEnabled",
    "createdDateTime",
    "renewedDateTime",
    "expirationDateTime",
    "membershipRule",
    "isAssignableToRole",
    "resourceProvisioningOptions",
    "assignedLicenses",
];
/// What is read of each owner and member: enough to count enabled people
/// and guests, and nothing that names anyone.
pub const RELATED_FIELDS: &[&str] = &["id", "accountEnabled", "userType"];

#[derive(Debug, Clone, Args)]
pub struct GroupList {
    #[arg(long, value_enum, help = "Show only groups of this kind")]
    pub kind: Option<GroupKind>,
    #[arg(
        long,
        value_enum,
        help = "Show only groups managed in the cloud, or only those synchronised from on-premises Active Directory"
    )]
    pub source: Option<GroupSource>,
    #[arg(long, help = "Show only groups with at least one finding")]
    pub flagged: bool,
    #[arg(
        long,
        value_enum,
        value_name = "FINDING",
        help = "Show only groups with this finding (repeatable; a group with any of them is shown). Reads only the owners or only the members when no finding named needs the other; the findings shown then leave out the side that was not read"
    )]
    pub finding: Vec<Finding>,
    #[arg(
        long,
        help = "Add the last activity of each Microsoft 365 group, from Microsoft's usage report (needs Reports.Read.All)"
    )]
    pub activity: bool,
}

/// A row of Microsoft's activity report for Microsoft 365 groups.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportedGroup {
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    last_activity_date: Option<String>,
    #[serde(default)]
    report_refresh_date: Option<String>,
}

/// What the activity report says about one group.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    /// `null` when the report has the group and gives no date.
    pub last_activity_date: Option<String>,
    /// The latest day the report covers.
    pub report_refresh_date: Option<String>,
}

/// The report by object id, in lower case.
fn activity_by_group(report: Vec<ReportedGroup>) -> HashMap<String, Activity> {
    let day = |date: Option<String>| date.filter(|date| !date.trim().is_empty());
    let mut found: HashMap<String, Activity> = HashMap::new();
    for row in report {
        let Some(id) = row.group_id.filter(|id| !id.trim().is_empty()) else {
            continue;
        };
        let activity = found.entry(id.trim().to_lowercase()).or_default();
        // The dates are ISO 8601, so the later one sorts last.
        activity.last_activity_date = activity
            .last_activity_date
            .take()
            .max(day(row.last_activity_date));
        activity.report_refresh_date = activity
            .report_refresh_date
            .take()
            .max(day(row.report_refresh_date));
    }
    found
}

/// Whether the directory has Microsoft 365 groups and `activity` has none of
/// them.
fn matches_no_group(activity: &HashMap<String, Activity>, groups: &[ListedGroup]) -> bool {
    let mut m365 = groups
        .iter()
        .filter(|group| group.group.kind() == GroupKind::M365)
        .peekable();
    m365.peek().is_some()
        && !m365.any(|group| activity.contains_key(&group.group.id.to_lowercase()))
}

/// Reads the activity report's rows against the listed groups. A report that
/// conceals names conceals the ids as well, and every group would then look
/// unreported, so one that matches no group is refused unless the tenant's
/// setting says that names are shown: the report lags, and may hold only
/// groups deleted since.
async fn join_activity(
    graph: &GraphClient,
    report: Vec<ReportedGroup>,
    groups: &[ListedGroup],
) -> Result<HashMap<String, Activity>> {
    if report.is_empty() {
        eprintln!(
            "notice: Microsoft's activity report holds no groups, so no activity is shown; a new tenant's reports can take some days"
        );
        return Ok(HashMap::new());
    }
    let activity = activity_by_group(report);
    if matches_no_group(&activity, groups) {
        // A refusal stays one, so that another account can be tried.
        let settings = graph.report_settings().await.map_err(|error| {
            error.context(
                "the activity report matches none of the directory's Microsoft 365 groups, most likely because the tenant conceals names in usage reports, but that setting could not be read. Run the command without --activity to list the groups",
            )
        })?;
        if settings.display_concealed_names {
            return Err(EntraError::message(
                "the activity report matches none of the directory's Microsoft 365 groups, because the tenant conceals names in usage reports. An administrator can show names in the Microsoft 365 admin centre, under Settings > Org settings > Services > Reports. Run the command without --activity to list the groups",
            ));
        }
        eprintln!(
            "notice: Microsoft's activity report has none of the directory's Microsoft 365 groups yet, so no activity is shown; it lags by some days"
        );
    }
    Ok(activity)
}

/// A reason a cloud group may be a candidate for pruning. A finding is a
/// fact about the directory, never a verdict: the group may still be in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Finding {
    /// Graph returned no owner.
    NoOwner,
    /// Every owner is a person whose account is disabled.
    NoEnabledOwner,
    /// The group has no direct member.
    NoMembers,
    /// Every direct member is a person whose account is disabled.
    NoEnabledMember,
}

impl Finding {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoOwner => "no-owner",
            Self::NoEnabledOwner => "no-enabled-owner",
            Self::NoMembers => "no-members",
            Self::NoEnabledMember => "no-enabled-member",
        }
    }
}

/// One owner or member, as far as it is read.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Related {
    #[serde(rename = "@odata.type", default)]
    odata_type: Option<String>,
    #[serde(default)]
    account_enabled: Option<bool>,
    #[serde(default)]
    user_type: Option<String>,
}

/// A group as the list returns it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedGroup {
    #[serde(flatten)]
    group: Group,
    #[serde(default)]
    created_date_time: Option<String>,
    #[serde(default)]
    renewed_date_time: Option<String>,
    #[serde(default)]
    expiration_date_time: Option<String>,
    #[serde(default)]
    membership_rule: Option<String>,
    #[serde(default)]
    is_assignable_to_role: Option<bool>,
    #[serde(default)]
    resource_provisioning_options: Option<Vec<String>>,
    #[serde(default)]
    assigned_licenses: Option<Vec<serde_json::Value>>,
}

/// A group's owners or direct members. `count` is Graph's exact count. The
/// other numbers describe the first `listed` of them, which is all of them
/// unless the group has more than `RELATION_SAMPLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tally {
    pub count: usize,
    pub listed: usize,
    pub enabled_users: usize,
    pub disabled_users: usize,
    pub guests: usize,
    pub groups: usize,
    /// Objects that are neither people nor groups, such as service
    /// principals and devices, and people whose enabled state Graph did not
    /// return.
    pub other: usize,
}

impl Tally {
    fn of(count: usize, related: &[Related]) -> Self {
        let mut tally = Self {
            // A count below what was listed would be Graph's index lagging.
            count: count.max(related.len()),
            listed: related.len(),
            enabled_users: 0,
            disabled_users: 0,
            guests: 0,
            groups: 0,
            other: 0,
        };
        for object in related {
            let kind = MemberType::from_odata_type(object.odata_type.as_deref().unwrap_or(""));
            match (kind, object.account_enabled) {
                (MemberType::User, Some(true)) => tally.enabled_users += 1,
                (MemberType::User, Some(false)) => tally.disabled_users += 1,
                (MemberType::Group, _) => tally.groups += 1,
                _ => tally.other += 1,
            }
            if kind == MemberType::User
                && object
                    .user_type
                    .as_deref()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("Guest"))
            {
                tally.guests += 1;
            }
        }
        tally
    }

    /// Whether every one is a person with a disabled account. A group with
    /// more than were listed is never said to be.
    fn all_disabled(&self) -> bool {
        self.count > 0 && self.listed == self.count && self.disabled_users == self.count
    }
}

/// One row of `group list`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupReview {
    pub id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mail: String,
    pub kind: GroupKind,
    pub source: GroupSource,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_date_time: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub renewed_date_time: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expiration_date_time: String,
    /// Membership follows a rule, so nobody adds or removes members by hand.
    pub dynamic: bool,
    pub role_assignable: bool,
    /// A Microsoft Teams team is attached.
    pub team: bool,
    /// How many licences the group assigns to its members.
    pub licences: usize,
    /// `null` when the owners were not read: the group is managed on
    /// premises, Exchange keeps its owners, or it was deleted meanwhile.
    pub owners: Option<Tally>,
    /// `null` when the members were not read: the group is managed on
    /// premises, or it was deleted meanwhile.
    pub members: Option<Tally>,
    /// Only with `--activity`; `null` when the report has no row for the
    /// group, which it has only for Microsoft 365 groups.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<Option<Activity>>,
    pub findings: Vec<Finding>,
}

impl GroupReview {
    fn new(listed: ListedGroup, owners: Option<Tally>, members: Option<Tally>) -> Self {
        let kind = listed.group.kind();
        let source = listed.group.source();
        let mut findings = Vec::new();
        match owners {
            Some(owners) if owners.count == 0 => findings.push(Finding::NoOwner),
            Some(owners) if owners.all_disabled() => findings.push(Finding::NoEnabledOwner),
            _ => {}
        }
        match members {
            Some(members) if members.count == 0 => findings.push(Finding::NoMembers),
            Some(members) if members.all_disabled() => findings.push(Finding::NoEnabledMember),
            _ => {}
        }
        // The type marks a dynamic group even when no rule came back,
        // as the commands that change members read it.
        let dynamic = listed
            .membership_rule
            .as_deref()
            .is_some_and(|rule| !rule.trim().is_empty())
            || listed
                .group
                .group_types
                .iter()
                .any(|kind| kind.eq_ignore_ascii_case("DynamicMembership"));
        Self {
            kind,
            source,
            id: listed.group.id,
            display_name: listed.group.display_name,
            mail: listed.group.mail,
            created_date_time: listed.created_date_time.unwrap_or_default(),
            renewed_date_time: listed.renewed_date_time.unwrap_or_default(),
            expiration_date_time: listed.expiration_date_time.unwrap_or_default(),
            dynamic,
            role_assignable: listed.is_assignable_to_role == Some(true),
            team: listed
                .resource_provisioning_options
                .unwrap_or_default()
                .iter()
                .any(|option| option.eq_ignore_ascii_case("Team")),
            licences: listed
                .assigned_licenses
                .map_or(0, |licences| licences.len()),
            owners,
            members,
            activity: None,
            findings,
        }
    }

    pub fn wrap_untrusted(&self, id: &str) -> Self {
        let mut out = self.clone();
        if !out.display_name.is_empty() {
            out.display_name = format!("[UNTRUSTED:{id}]{}[/UNTRUSTED:{id}]", out.display_name);
        }
        out
    }
}

impl ListedGroup {
    /// A group synchronised from Active Directory is changed there, so
    /// nothing more is read of it.
    fn reads_members(&self) -> bool {
        self.group.source() == GroupSource::Cloud
    }

    /// Active Directory's managedBy owns a synchronised group, and Exchange
    /// keeps the owners of distribution lists and mail-enabled security
    /// groups. Graph returns no owner for either, which would read as none.
    fn reads_owners(&self) -> bool {
        self.reads_members() && matches!(self.group.kind(), GroupKind::Security | GroupKind::M365)
    }
}

impl GroupList {
    /// The filters that need only the listed group, applied before its
    /// owners and members are read.
    fn selects(&self, group: &ListedGroup) -> bool {
        self.kind.is_none_or(|kind| group.group.kind() == kind)
            && self
                .source
                .is_none_or(|source| group.group.source() == source)
    }

    /// Checks the options before sign-in.
    pub fn validate(&self) -> Result<()> {
        if self.activity && self.kind.is_some_and(|kind| kind != GroupKind::M365) {
            return Err(EntraError::message(
                "--activity covers Microsoft 365 groups only; use it with --kind m365, or without --kind",
            ));
        }
        Ok(())
    }

    /// Which of a group's owners and members the output needs. Naming only
    /// findings about one of them leaves the other unread, which halves the
    /// requests or better.
    fn needs(&self) -> Needed {
        let about_owners =
            |finding: &Finding| matches!(finding, Finding::NoOwner | Finding::NoEnabledOwner);
        Needed {
            owners: self.finding.is_empty() || self.finding.iter().any(about_owners),
            members: self.finding.is_empty()
                || self.finding.iter().any(|finding| !about_owners(finding)),
        }
    }

    fn keeps(&self, row: &GroupReview) -> bool {
        (!self.flagged || !row.findings.is_empty())
            && (self.finding.is_empty()
                || self
                    .finding
                    .iter()
                    .any(|finding| row.findings.contains(finding)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needed {
    owners: bool,
    members: bool,
}

async fn tally(graph: &GraphClient, id: &str, relation: &str) -> Result<Option<Tally>> {
    let read = graph
        .group_relation_counted::<Related>(id, relation, RELATED_FIELDS)
        .await?;
    Ok(read.map(|(count, related)| Tally::of(count, &related)))
}

/// One group's row, with whether Graph showed any of its owners or members
/// and the refusal when it would not.
struct Reviewed {
    row: GroupReview,
    shown: bool,
    refusal: Option<EntraError>,
}

async fn review_one(graph: GraphClient, group: ListedGroup, needed: Needed) -> Result<Reviewed> {
    let mut refusal = None;
    let mut owners = None;
    let mut members = None;
    if needed.owners && group.reads_owners() {
        match tally(&graph, &group.group.id, "owners").await {
            Ok(read) => owners = read,
            Err(error) if error.is_permission() => refusal = Some(error),
            Err(error) => return Err(error),
        }
    }
    if needed.members && group.reads_members() {
        match tally(&graph, &group.group.id, "members").await {
            Ok(read) => members = read,
            Err(error) if error.is_permission() => refusal = Some(error),
            Err(error) => return Err(error),
        }
    }
    let shown = owners.is_some() || members.is_some();
    Ok(Reviewed {
        row: GroupReview::new(group, owners, members),
        shown,
        refusal,
    })
}

/// Reads the owners and members of each group, at most `CONCURRENT_GROUPS`
/// groups at a time, into rows ordered by name and then object id, since
/// group names are not unique. The first failure stops the rest, and every
/// read has finished before it is returned, so a retry under another account
/// never overlaps a request still running under this one.
///
/// Graph can refuse one group and show the rest, as it does for a group with
/// hidden membership. Such a group keeps its row, with what was refused not
/// read, and its object id is returned beside the rows. When Graph has shown
/// no group at all, the refusal is the sign-in's and ends the command. That
/// is decided only once every group was tried: the order in which reads
/// finish depends on the network, and the outcome must not.
pub async fn review(
    graph: &GraphClient,
    groups: Vec<ListedGroup>,
    needed: Needed,
) -> Result<(Vec<GroupReview>, Vec<String>)> {
    if groups.iter().any(|group| group.group.id.is_empty()) {
        return Err(EntraError::message(
            "Graph returned a group without its object id",
        ));
    }
    let (reader, mut progress) = graph.count_items(groups.len(), "groups");
    let mut rows = Vec::with_capacity(groups.len());
    let mut pending = groups.into_iter();
    let mut running = JoinSet::new();
    let mut shown = false;
    let mut refused = Vec::new();
    let mut first_refusal = None;
    loop {
        while running.len() < CONCURRENT_GROUPS {
            let Some(group) = pending.next() else { break };
            running.spawn(review_one(reader.clone(), group, needed));
        }
        let Some(joined) = running.join_next().await else {
            break;
        };
        let outcome = joined
            .map_err(|error| EntraError::message(format!("reading a group failed: {error}")))
            .and_then(|row| row);
        match outcome {
            Ok(reviewed) => {
                shown |= reviewed.shown;
                if let Some(error) = reviewed.refusal {
                    refused.push(reviewed.row.id.clone());
                    first_refusal.get_or_insert(error);
                }
                rows.push(reviewed.row);
                progress.advance();
            }
            Err(error) => {
                running.shutdown().await;
                return Err(error);
            }
        }
    }
    if let (false, Some(error)) = (shown, first_refusal) {
        return Err(error);
    }
    refused.sort();
    rows.sort_by(|left, right| {
        left.display_name
            .to_lowercase()
            .cmp(&right.display_name.to_lowercase())
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok((rows, refused))
}

/// The notice for groups Graph would not show, naming the first few.
fn refused_notice(refused: &[String]) -> String {
    const NAMED: usize = 5;
    let more = match refused.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let named: Vec<String> = refused.iter().take(NAMED).map(|id| sanitize(id)).collect();
    format!(
        "notice: Graph refused to show the owners or members of {} of the groups, so they are shown as not read and get no finding for that: {}{more}. A group with hidden membership needs Member.Read.Hidden, which entra does not request. No other account was tried; --account names one that may read more",
        refused.len(),
        named.join(", ")
    )
}

pub async fn run_group_list(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    list: &GroupList,
) -> Result<()> {
    // First, so that a refusal does not come after minutes of other reads.
    let report: Option<Vec<ReportedGroup>> = if list.activity {
        Some(graph.group_activity_report().await?)
    } else {
        None
    };
    let mut groups: Vec<ListedGroup> = graph.list_groups(LIST_FIELDS).await?;
    let activity = match report {
        Some(report) => Some(join_activity(graph, report, &groups).await?),
        None => None,
    };
    groups.retain(|group| list.selects(group));
    let (mut rows, refused) = review(graph, groups, list.needs()).await?;
    if !refused.is_empty() {
        eprintln!("{}", refused_notice(&refused));
    }
    rows.retain(|row| list.keeps(row));
    if let Some(activity) = activity {
        for row in &mut rows {
            row.activity = Some(activity.get(&row.id.to_lowercase()).cloned());
        }
    }
    write_reviews(writer, output, &rows, list.activity)
}

fn count_cell(tally: Option<Tally>) -> String {
    tally.map_or_else(|| "-".to_owned(), |tally| tally.count.to_string())
}

/// The day of the last activity, `none` for a group the report has without
/// one, and `-` for a group it does not have.
fn activity_cell(activity: Option<&Activity>) -> String {
    match activity.map(|activity| activity.last_activity_date.as_deref()) {
        None => "-".to_owned(),
        Some(None) => "none".to_owned(),
        Some(Some(date)) => sanitize(date.get(..10).unwrap_or(date)),
    }
}

fn write_reviews(
    mut writer: impl Write,
    output: &OutputOptions,
    rows: &[GroupReview],
    activity: bool,
) -> Result<()> {
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(rows, GroupReview::wrap_untrusted)?;
        return write_pretty_json(writer, &value);
    }
    if rows.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No groups match.")?;
        return Ok(());
    }
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let findings: Vec<&str> = row.findings.iter().map(|finding| finding.label()).collect();
            let mut cells = vec![
                sanitize(&row.display_name),
                sanitize(&row.mail),
                row.kind.label().to_owned(),
                row.source.label().to_owned(),
                count_cell(row.owners),
                count_cell(row.members),
                sanitize(row.created_date_time.get(..10).unwrap_or("")),
            ];
            if activity {
                let known = row.activity.as_ref().and_then(Option::as_ref);
                cells.push(activity_cell(known));
            }
            cells.extend([findings.join(","), sanitize(&row.id)]);
            cells
        })
        .collect();
    let columns = if activity {
        columns::GROUP_LIST_ACTIVITY
    } else {
        columns::GROUP_LIST
    };
    write_rows(&mut writer, output, columns, &table)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{json, Value};
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::graph::RELATION_SAMPLE;

    fn options(format: OutputFormat) -> OutputOptions {
        OutputOptions {
            format,
            select: String::new(),
            results_only: false,
            wrap_untrusted: false,
            lookup: None,
            account: None,
            announced: Default::default(),
        }
    }

    fn all() -> GroupList {
        GroupList {
            kind: None,
            source: None,
            flagged: false,
            finding: Vec::new(),
            activity: false,
        }
    }

    async fn mount_report(server: &MockServer, rows: Value) {
        Mock::given(method("GET"))
            .and(path(
                "/beta/reports/getOffice365GroupsActivityDetail(period='D180')",
            ))
            .and(query_param("$format", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": rows })))
            .expect(1)
            .mount(server)
            .await;
    }

    fn m365(last: u32, name: &str) -> Value {
        let mut group = security(last, name);
        group["groupTypes"] = json!(["Unified"]);
        group["mailEnabled"] = json!(true);
        group["securityEnabled"] = json!(false);
        group
    }

    #[tokio::test]
    async fn activity_is_joined_by_object_id_and_shown_only_when_asked_for() {
        let server = MockServer::start().await;
        let groups = json!([
            m365(1, "a used"),
            m365(2, "b quiet"),
            m365(3, "c unreported"),
            security(4, "d security")
        ]);
        mount_list(&server, groups).await;
        for last in 1..=4 {
            mount_related(&server, last, "owners", json!([])).await;
            mount_related(&server, last, "members", json!([])).await;
        }
        let row = |id: String, date: Value| {
            json!({"groupId": id, "lastActivityDate": date, "reportRefreshDate": "2026-12-28",
                   "groupDisplayName": "x", "isDeleted": false, "reportPeriod": "180"})
        };
        let report = json!([
            row(id(1), json!("2026-12-01")),
            // A second row for one group: the later day counts.
            row(id(1), json!("2026-11-01")),
            row(id(2), json!(null)),
            row(id(77), json!("2026-12-02")),
        ]);
        mount_report(&server, report).await;
        let list = GroupList {
            activity: true,
            ..all()
        };
        let written = listed(&server, &list).await;
        let rows = &written["results"];
        assert_eq!(
            rows[0]["activity"],
            json!({"lastActivityDate": "2026-12-01", "reportRefreshDate": "2026-12-28"})
        );
        assert_eq!(rows[1]["activity"]["lastActivityDate"], Value::Null);
        assert!(rows[1]["activity"].is_object());
        assert_eq!(rows[2].get("activity"), Some(&Value::Null));
        assert_eq!(rows[3].get("activity"), Some(&Value::Null));
        // It is no finding, and takes none away.
        assert_eq!(rows[0]["findings"], json!(["no-owner", "no-members"]));
    }

    #[test]
    fn the_activity_column_tells_none_from_unreported() {
        let mut rows = vec![
            row(m365(1, "used"), None, None),
            row(m365(2, "quiet"), None, None),
            row(m365(3, "unreported"), None, None),
        ];
        rows[0].activity = Some(Some(Activity {
            last_activity_date: Some("2026-12-01".into()),
            report_refresh_date: None,
        }));
        rows[1].activity = Some(Some(Activity::default()));
        rows[2].activity = Some(None);
        let cells = |activity: bool| {
            let mut out = Vec::new();
            write_reviews(&mut out, &options(OutputFormat::Plain), &rows, activity).unwrap();
            String::from_utf8(out)
                .unwrap()
                .lines()
                .map(|line| line.split('\t').map(str::to_owned).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        let with = cells(true);
        assert_eq!(with[0].len(), columns::GROUP_LIST_ACTIVITY.len());
        let shown: Vec<&str> = with.iter().map(|line| line[7].as_str()).collect();
        assert_eq!(shown, ["2026-12-01", "none", "-"]);
        assert_eq!(with[0][9], id(1));
        // Without the option the columns are the ones scripts know.
        let without = cells(false);
        assert_eq!(without[0].len(), columns::GROUP_LIST.len());
        assert_eq!(without[0][8], id(1));
    }

    #[tokio::test]
    async fn a_report_that_cannot_be_matched_or_read_stops_before_the_group_reads() {
        let list = GroupList {
            activity: true,
            ..all()
        };
        let run = |server: MockServer| {
            let list = list.clone();
            async move {
                let mut written = Vec::new();
                let error = run_group_list(
                    &mut written,
                    &options(OutputFormat::Json),
                    &graph_for(&server),
                    &list,
                )
                .await
                .unwrap_err();
                assert!(written.is_empty());
                (error, server.received_requests().await.unwrap().len())
            }
        };
        // Concealed: opaque ids, or one id for every row.
        for concealed in ["4F2A9C0B", "00000000-0000-0000-0000-000000000000"] {
            let server = MockServer::start().await;
            mount_list(&server, json!([m365(1, "a")])).await;
            mount_report(
                &server,
                json!([{"groupId": concealed, "lastActivityDate": "2026-12-01"}]),
            )
            .await;
            let (error, requests) = run(server).await;
            // The setting could not be read here, which is not a "no".
            assert!(error.to_string().contains("most likely"), "{error}");
            assert_eq!(requests, 3);
        }
        // Refused: the reports sign-in is named, and nothing else was read.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "S2SUnauthorized", "message": "Invalid permission."}
            })))
            .mount(&server)
            .await;
        let (error, requests) = run(server).await;
        assert!(error.is_permission());
        assert!(error.to_string().contains("--reports"), "{error}");
        assert_eq!(requests, 1);
    }

    // Neither a refusal nor an answer without the setting says that names are
    // shown, and a refusal must stay one for another account to be tried.
    #[tokio::test]
    async fn settings_that_do_not_say_keep_their_own_error() {
        let denied = json!({"error": {"code": "S2SUnauthorized", "message": "no"}});
        for (status, body, refused) in [(403, denied, true), (200, json!({}), false)] {
            let server = MockServer::start().await;
            mount_list(&server, json!([m365(1, "a")])).await;
            mount_report(&server, json!([{"groupId": id(77)}])).await;
            Mock::given(method("GET"))
                .and(path("/v1.0/admin/reportSettings"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            let list = GroupList {
                activity: true,
                ..all()
            };
            let mut written = Vec::new();
            let output = options(OutputFormat::Json);
            let error = run_group_list(&mut written, &output, &graph_for(&server), &list)
                .await
                .unwrap_err();
            assert_eq!(error.is_authorization_failure(), refused, "{error}");
            assert!(error.to_string().contains("most likely"), "{error}");
            assert!(written.is_empty());
        }
    }

    #[test]
    fn groups_match_the_report_whatever_the_case_of_the_id() {
        let group_id = "00000000-0000-4000-8000-00000000abcd";
        let report = serde_json::from_value(json!([{"groupId": group_id.to_uppercase()}]));
        let found = activity_by_group(report.unwrap());
        let mut group = m365(1, "a");
        group["id"] = json!(group_id);
        let groups = [serde_json::from_value(group).unwrap()];
        assert!(found.contains_key(group_id));
        assert!(!matches_no_group(&found, &groups));
    }

    // The report lags, so a genuine one can hold only groups deleted since.
    #[tokio::test]
    async fn a_report_that_matches_no_group_is_refused_only_when_names_are_concealed() {
        for concealed in [true, false] {
            let server = MockServer::start().await;
            mount_list(&server, json!([m365(1, "new")])).await;
            mount_report(&server, json!([{"groupId": id(77)}])).await;
            Mock::given(method("GET"))
                .and(path("/v1.0/admin/reportSettings"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"displayConcealedNames": concealed})),
                )
                .expect(1)
                .mount(&server)
                .await;
            if !concealed {
                mount_related(&server, 1, "owners", json!([])).await;
                mount_related(&server, 1, "members", json!([])).await;
            }
            let list = GroupList {
                activity: true,
                ..all()
            };
            let mut written = Vec::new();
            let output = options(OutputFormat::Json);
            let outcome = run_group_list(&mut written, &output, &graph_for(&server), &list).await;
            if concealed {
                let error = outcome.unwrap_err().to_string();
                assert!(error.contains("because the tenant conceals"), "{error}");
                assert!(!error.contains("most likely"), "{error}");
                assert!(written.is_empty());
            } else {
                outcome.unwrap();
                let rows: Value = serde_json::from_slice(&written).unwrap();
                assert_eq!(rows["results"][0].get("activity"), Some(&Value::Null));
            }
        }
    }

    // A new tenant has no report yet. That says nothing about concealed
    // names, so the groups are listed and the setting is not read.
    #[tokio::test]
    async fn an_empty_report_lists_the_groups_without_activity() {
        let server = MockServer::start().await;
        mount_list(&server, json!([m365(1, "new")])).await;
        mount_report(&server, json!([])).await;
        mount_related(&server, 1, "owners", json!([])).await;
        mount_related(&server, 1, "members", json!([])).await;
        let list = GroupList {
            activity: true,
            ..all()
        };
        let written = listed(&server, &list).await;
        assert_eq!(written["count"], 1);
        assert_eq!(written["results"][0]["id"], json!(id(1)));
        assert_eq!(written["results"][0].get("activity"), Some(&Value::Null));
        let requests = server.received_requests().await.unwrap();
        assert!(requests
            .iter()
            .all(|request| request.url.path() != "/v1.0/admin/reportSettings"));
    }

    #[test]
    fn a_report_row_without_a_group_id_is_skipped() {
        let report: Vec<ReportedGroup> = serde_json::from_value(json!([
            {"lastActivityDate": "2026-12-03"},
            {"groupId": null, "lastActivityDate": "2026-12-03"},
            {"groupId": "", "lastActivityDate": "2026-12-03"},
            {"groupId": "  ", "lastActivityDate": "2026-12-03"},
            {"groupId": id(1), "lastActivityDate": "2026-12-01"},
        ]))
        .unwrap();
        let found = activity_by_group(report);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[&id(1)].last_activity_date.as_deref(),
            Some("2026-12-01")
        );
    }

    #[test]
    fn activity_is_refused_for_a_kind_the_report_does_not_cover() {
        let with = |kind| GroupList {
            activity: true,
            kind,
            ..all()
        };
        assert!(with(None).validate().is_ok());
        assert!(with(Some(GroupKind::M365)).validate().is_ok());
        assert!(with(Some(GroupKind::Security)).validate().is_err());
    }

    fn id(last: u32) -> String {
        format!("00000000-0000-4000-8000-{last:012}")
    }

    fn user(enabled: bool, guest: bool) -> Value {
        json!({
            "@odata.type": "#microsoft.graph.user",
            "id": id(900),
            "accountEnabled": enabled,
            "userType": if guest { "Guest" } else { "Member" }
        })
    }

    fn service_principal() -> Value {
        // What a live tenant returned for a service principal member.
        json!({"@odata.type": "#microsoft.graph.servicePrincipal", "id": id(901), "accountEnabled": true})
    }

    fn nested() -> Value {
        json!({"@odata.type": "#microsoft.graph.group", "id": id(902), "accountEnabled": null, "userType": null})
    }

    /// A security group as a live tenant listed it, ids and names replaced.
    fn security(last: u32, name: &str) -> Value {
        json!({
            "id": id(last),
            "displayName": name,
            "mail": null,
            "mailEnabled": false,
            "securityEnabled": true,
            "groupTypes": [],
            "onPremisesSyncEnabled": null,
            "createdDateTime": "2026-12-30T10:55:55Z",
            "renewedDateTime": "2026-12-30T10:55:55Z",
            "expirationDateTime": null,
            "membershipRule": null,
            "isAssignableToRole": null,
            "resourceProvisioningOptions": [],
            "assignedLicenses": []
        })
    }

    fn tally_of(related: Value) -> Tally {
        let related: Vec<Related> = serde_json::from_value(related).unwrap();
        Tally::of(related.len(), &related)
    }

    fn row(group: Value, owners: Option<Value>, members: Option<Value>) -> GroupReview {
        GroupReview::new(
            serde_json::from_value(group).unwrap(),
            owners.map(tally_of),
            members.map(tally_of),
        )
    }

    fn findings(row: &GroupReview) -> Vec<&'static str> {
        row.findings.iter().map(|finding| finding.label()).collect()
    }

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    /// Mounts one group's owners or members as an advanced query answers.
    async fn mount_related(server: &MockServer, last: u32, relation: &str, related: Value) {
        let count = related.as_array().unwrap().len();
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/{relation}", id(last))))
            .and(query_param("$count", "true"))
            .and(query_param("$top", RELATION_SAMPLE.to_string()))
            .and(query_param("$select", RELATED_FIELDS.join(",")))
            .and(header("ConsistencyLevel", "eventual"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"@odata.count": count, "value": related})),
            )
            .expect(1)
            .mount(server)
            .await;
    }

    async fn mount_list(server: &MockServer, groups: Value) {
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .and(query_param("$select", LIST_FIELDS.join(",")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": groups})))
            .expect(1)
            .mount(server)
            .await;
    }

    async fn listed(server: &MockServer, list: &GroupList) -> Value {
        let mut written = Vec::new();
        run_group_list(
            &mut written,
            &options(OutputFormat::Json),
            &graph_for(server),
            list,
        )
        .await
        .unwrap();
        serde_json::from_slice(&written).unwrap()
    }

    #[test]
    fn findings_follow_the_owners_and_members_graph_returned() {
        let one = || Some(json!([user(true, false)]));
        let healthy = row(
            security(1, "healthy"),
            one(),
            Some(json!([user(true, false), user(true, true)])),
        );
        assert!(healthy.findings.is_empty());
        assert_eq!(healthy.members.unwrap().guests, 1);
        assert_eq!(
            findings(&row(security(2, "ownerless"), Some(json!([])), one())),
            ["no-owner"]
        );
        assert_eq!(
            findings(&row(security(3, "empty"), one(), Some(json!([])))),
            ["no-members"]
        );
        assert_eq!(
            findings(&row(
                security(4, "orphan"),
                Some(json!([])),
                Some(json!([]))
            )),
            ["no-owner", "no-members"]
        );
        let disabled = || Some(json!([user(false, false)]));
        assert_eq!(
            findings(&row(security(5, "disabled"), disabled(), disabled())),
            ["no-enabled-owner", "no-enabled-member"]
        );
        // One enabled owner is enough, and a nested group or a service
        // principal may stand for enabled members nobody counted here.
        let mixed = row(
            security(6, "nested"),
            Some(json!([user(true, false), user(false, false)])),
            Some(json!([user(false, false), nested()])),
        );
        assert!(mixed.findings.is_empty());
        assert_eq!(mixed.members.unwrap().groups, 1);
        let robots = row(
            security(7, "robots"),
            one(),
            Some(json!([service_principal()])),
        );
        assert!(robots.findings.is_empty());
        assert_eq!(robots.members.unwrap().other, 1);
    }

    #[test]
    fn a_group_larger_than_the_sample_is_never_called_all_disabled() {
        let sample: Vec<Related> = (0..RELATION_SAMPLE)
            .map(|_| serde_json::from_value(user(false, false)).unwrap())
            .collect();
        let tally = Tally::of(RELATION_SAMPLE + 1, &sample);
        assert_eq!(
            (tally.count, tally.listed),
            (RELATION_SAMPLE + 1, RELATION_SAMPLE)
        );
        assert!(!tally.all_disabled());
        assert!(Tally::of(RELATION_SAMPLE, &sample).all_disabled());
        // An index that lags behind the list never gives a count below it.
        assert_eq!(Tally::of(0, &sample[..2]).count, 2);
    }

    // Seen live: a group whose members are all service principals. The
    // default member list returned none of them; the advanced query the tool
    // sends returned all 25 with the count.
    #[tokio::test]
    async fn the_list_reads_owners_and_members_of_each_cloud_group_as_an_advanced_query() {
        let server = MockServer::start().await;
        mount_list(
            &server,
            json!([security(1, "robots"), security(2, "orphan")]),
        )
        .await;
        let robots: Vec<Value> = (0..25).map(|_| service_principal()).collect();
        mount_related(&server, 1, "owners", json!([user(true, false)])).await;
        mount_related(&server, 1, "members", json!(robots)).await;
        mount_related(&server, 2, "owners", json!([])).await;
        mount_related(&server, 2, "members", json!([])).await;

        let value = listed(&server, &all()).await;
        assert_eq!(value["count"], 2);
        // Ordered by name, whatever order the reads finished in.
        assert_eq!(value["results"][0]["displayName"], "orphan");
        assert_eq!(
            value["results"][0]["findings"],
            json!(["no-owner", "no-members"])
        );
        assert_eq!(value["results"][1]["members"]["count"], 25);
        assert_eq!(value["results"][1]["members"]["other"], 25);
        assert_eq!(value["results"][1]["findings"], json!([]));
        let flagged = GroupList {
            flagged: true,
            ..all()
        };
        server.reset().await;
        mount_list(
            &server,
            json!([security(1, "robots"), security(2, "orphan")]),
        )
        .await;
        mount_related(&server, 1, "owners", json!([user(true, false)])).await;
        mount_related(&server, 1, "members", json!([user(true, false)])).await;
        mount_related(&server, 2, "owners", json!([])).await;
        mount_related(&server, 2, "members", json!([])).await;
        let value = listed(&server, &flagged).await;
        assert_eq!(value["count"], 1);
        assert_eq!(value["results"][0]["displayName"], "orphan");
    }

    #[tokio::test]
    async fn groups_administered_elsewhere_are_not_read_for_what_graph_does_not_hold() {
        let server = MockServer::start().await;
        let mut synced = security(1, "synced");
        synced["onPremisesSyncEnabled"] = json!(true);
        let mut list = security(2, "list");
        list["mailEnabled"] = json!(true);
        list["securityEnabled"] = json!(false);
        let mut team = security(3, "team");
        team["groupTypes"] = json!(["Unified"]);
        team["mailEnabled"] = json!(true);
        team["securityEnabled"] = json!(false);
        team["resourceProvisioningOptions"] = json!(["Team"]);
        mount_list(&server, json!([synced, list, team])).await;
        // Exchange keeps a distribution list's owners; its members are Graph's.
        mount_related(&server, 2, "members", json!([])).await;
        mount_related(&server, 3, "owners", json!([])).await;
        mount_related(&server, 3, "members", json!([user(true, false)])).await;

        let value = listed(&server, &all()).await;
        let rows = value["results"].as_array().unwrap();
        assert_eq!(rows[0]["displayName"], "list");
        assert_eq!(rows[0]["owners"], Value::Null);
        assert_eq!(rows[0]["findings"], json!(["no-members"]));
        // On-premises groups are changed in Active Directory: nothing more
        // is read of them, and the mock server would refuse an unmounted read.
        assert_eq!(rows[1]["source"], "on-premises");
        assert_eq!(rows[1]["owners"], Value::Null);
        assert_eq!(rows[1]["members"], Value::Null);
        assert_eq!(rows[1]["findings"], json!([]));
        assert_eq!(rows[2]["findings"], json!(["no-owner"]));
        assert_eq!(rows[2]["team"], true);
    }

    #[tokio::test]
    async fn kind_and_source_filters_apply_before_any_group_is_read() {
        let server = MockServer::start().await;
        let mut team = security(2, "team");
        team["groupTypes"] = json!(["Unified"]);
        mount_list(&server, json!([security(1, "sec"), team])).await;
        mount_related(&server, 2, "owners", json!([user(true, false)])).await;
        mount_related(&server, 2, "members", json!([])).await;
        // No read is mounted for the security group, so reading it would fail.
        let only = GroupList {
            kind: Some(GroupKind::M365),
            source: Some(GroupSource::Cloud),
            finding: vec![Finding::NoMembers, Finding::NoEnabledOwner],
            ..all()
        };
        let value = listed(&server, &only).await;
        assert_eq!(value["count"], 1);
        assert_eq!(value["results"][0]["displayName"], "team");
    }

    #[tokio::test]
    async fn a_finding_reads_only_what_it_needs() {
        for (finding, read, unread) in [
            (Finding::NoOwner, "owners", "members"),
            (Finding::NoMembers, "members", "owners"),
        ] {
            let server = MockServer::start().await;
            let mut list = security(2, "list");
            list["mailEnabled"] = json!(true);
            mount_list(&server, json!([security(1, "sec"), list])).await;
            // Only what the finding needs is mounted.
            mount_related(&server, 1, read, json!([])).await;
            if read == "members" {
                mount_related(&server, 2, read, json!([user(true, false)])).await;
            }
            let only = GroupList {
                finding: vec![finding],
                ..all()
            };
            let value = listed(&server, &only).await;
            assert_eq!(value["count"], 1);
            assert_eq!(value["results"][0][read]["count"], 0);
            assert_eq!(value["results"][0][unread], Value::Null);
            assert_eq!(value["results"][0]["findings"], json!([finding.label()]));
            let requests = server.received_requests().await.unwrap();
            assert!(requests
                .iter()
                .all(|request| !request.url.path().ends_with(unread)));
        }
        // Findings of both kinds, or none named, read both.
        for finding in [vec![], vec![Finding::NoEnabledOwner, Finding::NoMembers]] {
            let needed = GroupList { finding, ..all() }.needs();
            assert!(needed.owners && needed.members);
        }
    }

    #[tokio::test]
    async fn a_group_deleted_between_the_reads_has_unknown_owners_and_members() {
        let server = MockServer::start().await;
        mount_list(&server, json!([security(1, "gone")])).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/owners", id(1))))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "Resource does not exist."}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/members", id(1))))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "Resource does not exist."}
            })))
            .mount(&server)
            .await;
        let value = listed(&server, &all()).await;
        assert_eq!(value["results"][0]["members"], Value::Null);
        assert_eq!(value["results"][0]["findings"], json!([]));
    }

    #[tokio::test]
    async fn one_group_graph_will_not_show_does_not_end_the_listing() {
        let server = MockServer::start().await;
        mount_list(&server, json!([security(1, "hidden"), security(2, "seen")])).await;
        mount_related(&server, 1, "owners", json!([user(true, false)])).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/members", id(1))))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "no"}
            })))
            .mount(&server)
            .await;
        mount_related(&server, 2, "owners", json!([user(true, false)])).await;
        mount_related(&server, 2, "members", json!([])).await;
        let value = listed(&server, &all()).await;
        assert_eq!(value["count"], 2);
        assert_eq!(value["results"][0]["members"], Value::Null);
        assert_eq!(value["results"][0]["owners"]["count"], 1);
        assert_eq!(value["results"][0]["findings"], json!([]));
        assert_eq!(value["results"][1]["findings"], json!(["no-members"]));

        let many: Vec<String> = (1..=7).map(id).collect();
        let notice = refused_notice(&many);
        assert!(
            notice.contains(&id(5)) && !notice.contains(&id(6)),
            "{notice}"
        );
        assert!(notice.contains("and 2 more"), "{notice}");
        assert!(notice.contains("--account"), "{notice}");
    }

    #[tokio::test]
    async fn the_groups_read_are_counted_up_to_the_last_one() {
        use crate::graph::Progress;
        let server = MockServer::start().await;
        let groups: Vec<Value> = (1..=3)
            .map(|number| security(number, &format!("group {number}")))
            .collect();
        mount_list(&server, json!(groups)).await;
        for number in 1..=3 {
            mount_related(&server, number, "owners", json!([user(true, false)])).await;
            mount_related(&server, number, "members", json!([user(true, false)])).await;
        }
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = events.clone();
        let graph = graph_for(&server).with_progress(std::sync::Arc::new(move |progress| {
            recorded.lock().unwrap().push(progress)
        }));
        run_group_list(Vec::new(), &options(OutputFormat::Json), &graph, &all())
            .await
            .unwrap();
        let mut expected: Vec<Option<Progress>> = (0..=3)
            .map(|done| {
                Some(Progress::Items {
                    done,
                    total: 3,
                    noun: "groups",
                    records: None,
                })
            })
            .collect();
        expected.push(None);
        assert_eq!(*events.lock().unwrap(), expected);
    }

    #[tokio::test]
    async fn many_groups_graph_will_not_show_do_not_hide_a_later_one() {
        let server = MockServer::start().await;
        // More refused groups than are read at once, in both codes Graph
        // uses, all answered before the one that can be read.
        let last = CONCURRENT_GROUPS as u32 * 2 + 1;
        let groups: Vec<Value> = (1..=last)
            .map(|number| security(number, &format!("group {number:02}")))
            .collect();
        mount_list(&server, json!(groups)).await;
        mount_related(&server, last, "owners", json!([user(true, false)])).await;
        mount_related(&server, last, "members", json!([])).await;
        for (code, relation) in [
            ("accessDenied", "members"),
            ("Authorization_RequestDenied", "owners"),
        ] {
            Mock::given(method("GET"))
                .and(wiremock::matchers::path_regex(format!("/{relation}$")))
                .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                    "error": {"code": code, "message": "no"}
                })))
                .with_priority(9)
                .mount(&server)
                .await;
        }
        let value = listed(&server, &all()).await;
        assert_eq!(value["count"], last);
        assert_eq!(
            value["results"][last as usize - 1]["findings"],
            json!(["no-members"])
        );
        assert_eq!(value["results"][0]["owners"], Value::Null);
    }

    #[tokio::test]
    async fn a_refusal_names_the_group_permission_and_a_group_without_an_id_is_an_error() {
        let refused = ResponseTemplate::new(403).set_body_json(json!({
            "error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges to complete the operation."}
        }));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .respond_with(refused.clone())
            .mount(&server)
            .await;
        let graph = graph_for(&server);
        let error = run_group_list(Vec::new(), &options(OutputFormat::Json), &graph, &all())
            .await
            .unwrap_err();
        assert!(error.is_permission());
        assert!(
            error.to_string().contains("GroupMember.Read.All"),
            "{error}"
        );

        // A refusal part way through is the same typed refusal.
        server.reset().await;
        mount_list(&server, json!([security(1, "a")])).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/owners", id(1))))
            .respond_with(refused)
            .mount(&server)
            .await;
        let error = run_group_list(Vec::new(), &options(OutputFormat::Json), &graph, &all())
            .await
            .unwrap_err();
        assert!(error.is_permission(), "{error}");

        server.reset().await;
        let mut nameless = security(1, "x");
        nameless["id"] = Value::Null;
        mount_list(&server, json!([nameless])).await;
        let error = run_group_list(Vec::new(), &options(OutputFormat::Json), &graph, &all())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("without its object id"));
    }

    #[test]
    fn table_and_plain_rows_are_sanitised_and_json_keeps_the_name() {
        let reviewed = [row(
            security(1, "evil\u{202e}\tname"),
            Some(json!([])),
            Some(json!([user(true, false)])),
        )];
        let mut table = Vec::new();
        write_reviews(&mut table, &options(OutputFormat::Table), &reviewed, false).unwrap();
        let table = String::from_utf8(table).unwrap();
        assert!(table.contains("evil name"), "{table}");
        assert!(table.contains("no-owner") && table.contains("2026-12-30"));
        let mut plain = Vec::new();
        write_reviews(&mut plain, &options(OutputFormat::Plain), &reviewed, false).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            format!(
                "evil name\t\tsecurity\tcloud\t0\t1\t2026-12-30\tno-owner\t{}\n",
                id(1)
            )
        );
        let mut json_out = Vec::new();
        let wrapped = OutputOptions {
            wrap_untrusted: true,
            ..options(OutputFormat::Json)
        };
        write_reviews(&mut json_out, &wrapped, &reviewed, false).unwrap();
        let value: Value = serde_json::from_slice(&json_out).unwrap();
        let name = value["results"][0]["displayName"].as_str().unwrap();
        assert!(name.starts_with("[UNTRUSTED:") && name.contains("evil\u{202e}\tname"));
        assert_eq!(
            value["results"][0]["owners"],
            json!({"count": 0, "listed": 0, "enabledUsers": 0, "disabledUsers": 0, "guests": 0, "groups": 0, "other": 0})
        );
        assert_eq!(value["count"], 1);
        // Owners and members that were not read print as a dash.
        let unread = [row(security(2, "synced"), None, None)];
        let mut plain = Vec::new();
        write_reviews(&mut plain, &options(OutputFormat::Plain), &unread, false).unwrap();
        assert!(String::from_utf8(plain).unwrap().contains("\t-\t-\t"));
        let mut none = Vec::new();
        write_reviews(&mut none, &options(OutputFormat::Table), &[], false).unwrap();
        assert_eq!(String::from_utf8(none).unwrap(), "No groups match.\n");
    }

    #[tokio::test]
    async fn an_answer_without_a_list_is_an_error_and_a_next_link_is_never_all_disabled() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/owners", id(1))))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        let error = graph_for(&server)
            .group_relation_counted::<Related>(&id(1), "owners", RELATED_FIELDS)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("without a list"), "{error}");

        // One disabled person, a count of one, and more to come.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{}/members", id(1))))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.count": 1,
                "value": [user(false, false)],
                "@odata.nextLink": format!("{}/v1.0/groups/{}/members?$skiptoken=x", server.uri(), id(1))
            })))
            .mount(&server)
            .await;
        let (count, related) = graph_for(&server)
            .group_relation_counted::<Related>(&id(1), "members", RELATED_FIELDS)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(count, 2);
        assert!(!Tally::of(count, &related).all_disabled());
    }

    #[test]
    fn a_dynamic_group_is_marked_by_its_type_when_no_rule_came_back() {
        let mut group = security(1, "By rule");
        group["groupTypes"] = json!(["DynamicMembership"]);
        assert!(row(group, Some(json!([])), Some(json!([]))).dynamic);
        let mut group = security(2, "By rule too");
        group["membershipRule"] = json!("user.department -eq \"Sales\"");
        assert!(row(group, Some(json!([])), Some(json!([]))).dynamic);
        assert!(!row(security(3, "Assigned"), Some(json!([])), Some(json!([]))).dynamic);
    }
}
