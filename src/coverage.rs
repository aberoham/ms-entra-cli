//! `entra mfa coverage`: joins the MFA registration report, the tenant's
//! domains and their federation settings, Security Defaults and Conditional
//! Access policies into one row per enabled user, saying whether and why the
//! user can sign in without MFA. It describes policies; it does not evaluate
//! them as Entra ID does for a sign-in.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write};

use clap::Args;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::domains::{federated_domains, list_domains, Domain, Federation};
use crate::error::{EntraError, Result};
use crate::graph::{GraphClient, PrincipalKind};
use crate::mfa::Registration;
use crate::output::{
    columns, sanitize, untrusted_id, untrusted_notice, write_pretty_json, write_rows, OutputFormat,
    OutputOptions,
};
use crate::policy::{conditional_access_policies, security_defaults, ConditionalAccessPolicy};

#[derive(Debug, Clone, Args)]
pub struct CoverageArgs {
    #[arg(
        long,
        help = "Show only users who are, or may be, able to sign in without MFA"
    )]
    pub gaps_only: bool,
}

/// Why a user is in their class. Each value is a fixed label; JSON writes it
/// in kebab case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageClass {
    /// A method that can satisfy MFA is registered in Entra ID.
    Registered,
    /// Not registered; the domain is federated and Entra ID accepts the
    /// provider's MFA, whose own policy entra cannot read.
    FederatedIdpMfa,
    /// Not registered; the domain is federated but Entra ID rejects the
    /// provider's MFA, so it will ask for a method the user does not have.
    FederatedEntraMfaUnregistered,
    /// Not registered; Security Defaults is on.
    ManagedSecurityDefaults,
    /// Not registered; an enabled policy requires MFA for this user.
    ManagedPolicyCovered,
    /// Not registered; no enabled policy requires MFA for this user.
    ManagedUncovered,
    /// Not registered; whether a policy covers the user could not be decided.
    CoverageUnknown,
    GuestSecurityDefaults,
    GuestPolicyCovered,
    GuestUncovered,
    GuestCoverageUnknown,
}

impl CoverageClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::FederatedIdpMfa => "federated-idp-mfa",
            Self::FederatedEntraMfaUnregistered => "federated-entra-mfa-unregistered",
            Self::ManagedSecurityDefaults => "managed-security-defaults",
            Self::ManagedPolicyCovered => "managed-policy-covered",
            Self::ManagedUncovered => "managed-uncovered",
            Self::CoverageUnknown => "coverage-unknown",
            Self::GuestSecurityDefaults => "guest-security-defaults",
            Self::GuestPolicyCovered => "guest-policy-covered",
            Self::GuestUncovered => "guest-uncovered",
            Self::GuestCoverageUnknown => "guest-coverage-unknown",
        }
    }

    /// The classes `--gaps-only` keeps: users who can sign in without MFA,
    /// or whose coverage could not be decided. An unregistered user whom
    /// Entra ID requires MFA for, managed or federated, is not one.
    pub fn is_gap(self) -> bool {
        matches!(
            self,
            Self::ManagedUncovered
                | Self::CoverageUnknown
                | Self::GuestUncovered
                | Self::GuestCoverageUnknown
        )
    }
}

/// One user's row: the class and the facts that put the user there.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageRow {
    pub id: String,
    pub user_display_name: String,
    pub user_principal_name: String,
    pub user_type: String,
    pub class: CoverageClass,
    pub domain: String,
    pub authentication_type: String,
    pub federated_idp_mfa_behavior: Option<String>,
    /// Enabled policies that require MFA for this user and are counted.
    pub covering_policy_ids: Vec<String>,
    /// Enabled policies that require MFA but exclude this user.
    pub excluding_policy_ids: Vec<String>,
    /// Enabled policies that require MFA for this user only for some
    /// applications, client apps or conditions, so they are not counted.
    pub partial_policy_ids: Vec<String>,
    /// Why coverage could not be decided, for the unknown classes.
    pub reason: String,
}

impl CoverageRow {
    fn wrap_untrusted(&self, id: &str) -> Self {
        let mut out = self.clone();
        if !out.user_display_name.is_empty() {
            out.user_display_name =
                format!("[UNTRUSTED:{id}]{}[/UNTRUSTED:{id}]", out.user_display_name);
        }
        out
    }
}

/// Whether a user is in a set, possibly unknown with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    Unknown(String),
}

impl Answer {
    /// `Yes` if any part is yes; otherwise unknown if any part is unknown.
    fn any(parts: impl IntoIterator<Item = Answer>) -> Answer {
        let mut unknown = None;
        for part in parts {
            match part {
                Answer::Yes => return Answer::Yes,
                Answer::Unknown(reason) => {
                    unknown.get_or_insert(reason);
                }
                Answer::No => {}
            }
        }
        unknown.map_or(Answer::No, Answer::Unknown)
    }
}

/// The users known to be in a group or to hold a role, and, when some of
/// its membership could not be read, why. Known members stay definite even
/// when the set is incomplete.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members {
    pub known: HashSet<String>,
    pub incomplete: Option<String>,
}

impl Members {
    fn complete(known: HashSet<String>) -> Self {
        Self {
            known,
            incomplete: None,
        }
    }

    fn unreadable(reason: String) -> Self {
        Self {
            known: HashSet::new(),
            incomplete: Some(reason),
        }
    }
}

/// The members of the groups and roles policies target, by object id.
pub type Membership = HashMap<String, Members>;

/// Everything `classify` needs, already read from Graph.
pub struct CoverageInputs {
    pub registrations: Vec<Registration>,
    pub domains: Vec<Domain>,
    pub federation: Vec<Federation>,
    pub security_defaults: Option<bool>,
    pub policies: Vec<ConditionalAccessPolicy>,
    pub groups: Membership,
    pub roles: Membership,
}

/// A policy's user scope, read from its raw Graph object.
struct Scope<'a> {
    users: &'a Value,
}

const GUEST_NOTE: &str =
    "a guest or external user type selection decides it, and entra does not evaluate those";

/// Whether a guest or external user selection can include member accounts,
/// such as B2B collaboration members. An unknown type counts, because it may.
fn selects_external_members(selection: &Value) -> bool {
    let Some(types) = selection["guestOrExternalUserTypes"].as_str() else {
        return selection.is_object();
    };
    // Only internal and B2B collaboration guests are guests by user type;
    // every other type, or one entra does not know, may be a member.
    types.split(',').map(str::trim).any(|kind| {
        !matches!(
            kind,
            "internalGuest" | "b2bCollaborationGuest" | "none" | ""
        )
    })
}

impl Scope<'_> {
    fn ids(&self, key: &str) -> Vec<String> {
        self.users[key]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether one side (`include` or `exclude`) of the scope holds the user.
    fn holds(&self, side: &str, user: &Registration, inputs: &CoverageInputs) -> Answer {
        let users = self.ids(&format!("{side}Users"));
        let mut parts = Vec::new();
        if side == "include" && users.iter().any(|value| value == "All") {
            parts.push(Answer::Yes);
        }
        if users.iter().any(|value| value == &user.id) {
            parts.push(Answer::Yes);
        }
        let legacy = users.iter().any(|value| value == "GuestsOrExternalUsers");
        let selection = &self.users[format!("{side}GuestsOrExternalUsers")];
        // A member without #EXT# in its sign-in name is taken as internal.
        // An account converted to B2B keeps both, so a selection of external
        // members could hold it; the summary says so once rather than making
        // every member unknown.
        if (legacy || selection.is_object()) && is_external(user) {
            parts.push(Answer::Unknown(GUEST_NOTE.to_owned()));
        }
        for group in self.ids(&format!("{side}Groups")) {
            parts.push(member_of(&inputs.groups, &group, &user.id, "group"));
        }
        for role in self.ids(&format!("{side}Roles")) {
            parts.push(member_of(&inputs.roles, &role, &user.id, "directory role"));
        }
        Answer::any(parts)
    }

    /// Whether the policy applies to the user: included and not excluded.
    /// An exclusion wins over an inclusion.
    fn applies(&self, user: &Registration, inputs: &CoverageInputs) -> Answer {
        match (
            self.holds("include", user, inputs),
            self.holds("exclude", user, inputs),
        ) {
            (_, Answer::Yes) | (Answer::No, _) => Answer::No,
            (Answer::Yes, Answer::No) => Answer::Yes,
            (Answer::Unknown(reason), _) | (_, Answer::Unknown(reason)) => Answer::Unknown(reason),
        }
    }

    fn excludes(&self, user: &Registration, inputs: &CoverageInputs) -> bool {
        self.holds("exclude", user, inputs) == Answer::Yes
    }
}

fn member_of(sets: &Membership, id: &str, user: &str, kind: &str) -> Answer {
    match sets.get(id) {
        Some(members) if members.known.contains(user) => Answer::Yes,
        Some(Members {
            incomplete: Some(reason),
            ..
        }) => Answer::Unknown(reason.clone()),
        Some(_) => Answer::No,
        None => Answer::Unknown(format!("the members of {kind} {id} were not read")),
    }
}

/// Guests, and members whose sign-in name marks an external account.
fn is_external(user: &Registration) -> bool {
    !user.user_type.eq_ignore_ascii_case("member")
        || user
            .user_principal_name
            .to_ascii_uppercase()
            .contains("#EXT#")
}

/// Whether the grant can only be met with MFA: an MFA control or an MFA
/// authentication strength joined by AND, or OR alternatives that are all
/// MFA. `mfa OR compliantDevice` can be met without MFA.
fn grant_needs_mfa(controls: &Value) -> bool {
    let built_in: Vec<&str> = controls["builtInControls"]
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let strength = &controls["authenticationStrength"];
    let strength_is_mfa = strength["requirementsSatisfied"]
        .as_str()
        .is_some_and(|value| value.eq_ignore_ascii_case("mfa"));
    let has_mfa = strength_is_mfa
        || built_in
            .iter()
            .any(|control| control.eq_ignore_ascii_case("mfa"));
    if !has_mfa {
        return false;
    }
    // A missing operator is treated as OR, the reading that counts less.
    let and = controls["operator"]
        .as_str()
        .is_some_and(|operator| operator.eq_ignore_ascii_case("AND"));
    if and {
        return true;
    }
    let only_mfa_built_in = built_in
        .iter()
        .all(|control| control.eq_ignore_ascii_case("mfa"));
    let other_alternatives = controls["customAuthenticationFactors"]
        .as_array()
        .is_some_and(|items| !items.is_empty())
        || controls["termsOfUse"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        || (strength.is_object() && !strength_is_mfa);
    only_mfa_built_in && !other_alternatives
}

/// How a policy that requires MFA is counted for coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counting {
    /// Enabled, MFA cannot be avoided, all or Office 365 applications, every
    /// client app type, and no narrowing condition.
    Full,
    /// Enabled and requires MFA, but only in some cases.
    Partial,
    /// Not enabled, or does not require MFA.
    Ignored,
}

fn counting(policy: &ConditionalAccessPolicy) -> Counting {
    if !policy.state.eq_ignore_ascii_case("enabled") || !policy.requires_mfa {
        return Counting::Ignored;
    }
    let apps: Vec<&str> = policy.raw["conditions"]["applications"]["includeApplications"]
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let applications = &policy.raw["conditions"]["applications"];
    let excludes_some = applications["excludeApplications"]
        .as_array()
        .is_some_and(|items| !items.is_empty())
        || applications["applicationFilter"].is_object();
    let broad_apps = apps.iter().any(|app| matches!(*app, "All" | "Office365")) && !excludes_some;
    let types = &policy.client_app_types;
    let has = |wanted: &str| types.iter().any(|kind| kind.eq_ignore_ascii_case(wanted));
    // Without "all", every modern and legacy client type must be listed;
    // "easSupported" is the older spelling of Exchange ActiveSync. An empty
    // list is not counted, because it does not say what it covers.
    let every_client = has("all")
        || (has("browser")
            && has("mobileAppsAndDesktopClients")
            && (has("exchangeActiveSync") || has("easSupported"))
            && has("other"));
    if grant_needs_mfa(&policy.raw["grantControls"])
        && broad_apps
        && every_client
        && policy.conditions.is_empty()
    {
        Counting::Full
    } else {
        Counting::Partial
    }
}

/// The tenant domain a sign-in name belongs to: the domain itself or its
/// nearest parent among the tenant's domains.
fn domain_for<'a>(upn: &str, domains: &'a [Domain]) -> Option<&'a Domain> {
    let suffix = upn.rsplit_once('@')?.1.to_ascii_lowercase();
    let mut candidate = suffix.as_str();
    loop {
        if let Some(domain) = domains
            .iter()
            .find(|domain| domain.id.eq_ignore_ascii_case(candidate))
        {
            return Some(domain);
        }
        candidate = candidate.split_once('.')?.1;
    }
}

/// The federation settings that govern a domain: its own, or the nearest
/// parent's when Graph returned none for it.
fn federation_for<'a>(domain: &str, federation: &'a [Federation]) -> Option<&'a Federation> {
    let mut candidate = domain;
    loop {
        if let Some(settings) = federation
            .iter()
            .find(|row| row.domain.eq_ignore_ascii_case(candidate) && row.raw.is_some())
        {
            return Some(settings);
        }
        candidate = candidate.split_once('.')?.1;
    }
}

fn policy_coverage(user: &Registration, inputs: &CoverageInputs) -> (Answer, CoverageRow) {
    let mut row = base_row(user);
    let mut covered = Vec::new();
    for policy in &inputs.policies {
        let kind = counting(policy);
        if kind == Counting::Ignored {
            continue;
        }
        let scope = Scope {
            users: &policy.raw["conditions"]["users"],
        };
        match (kind, scope.applies(user, inputs)) {
            (Counting::Full, answer) => {
                if answer == Answer::Yes {
                    row.covering_policy_ids.push(policy.id.clone());
                }
                covered.push(answer);
            }
            (_, Answer::Yes) => row.partial_policy_ids.push(policy.id.clone()),
            _ => {}
        }
        if scope.excludes(user, inputs) {
            row.excluding_policy_ids.push(policy.id.clone());
        }
    }
    (Answer::any(covered), row)
}

fn unknown_class(user: &Registration) -> CoverageClass {
    if user.user_type.eq_ignore_ascii_case("guest") {
        CoverageClass::GuestCoverageUnknown
    } else {
        CoverageClass::CoverageUnknown
    }
}

fn base_row(user: &Registration) -> CoverageRow {
    CoverageRow {
        id: user.id.clone(),
        user_display_name: user.user_display_name.clone(),
        user_principal_name: user.user_principal_name.clone(),
        user_type: user.user_type.clone(),
        class: CoverageClass::Registered,
        domain: String::new(),
        authentication_type: String::new(),
        federated_idp_mfa_behavior: None,
        covering_policy_ids: Vec::new(),
        excluding_policy_ids: Vec::new(),
        partial_policy_ids: Vec::new(),
        reason: String::new(),
    }
}

/// Fills the row's domain and, for a federated domain, its
/// `federatedIdpMfaBehavior`, whatever the class. Guests have no tenant
/// domain.
fn fill_domain(row: &mut CoverageRow, user: &Registration, inputs: &CoverageInputs) {
    if user.user_type.eq_ignore_ascii_case("guest") {
        return;
    }
    let Some(domain) = domain_for(&user.user_principal_name, &inputs.domains) else {
        return;
    };
    row.domain = domain.id.clone();
    row.authentication_type = domain.authentication_type.clone();
    if domain.is_federated() {
        row.federated_idp_mfa_behavior = federation_for(&domain.id, &inputs.federation)
            .and_then(|settings| settings.federated_idp_mfa_behavior.clone());
    }
}

/// The `methodsRegistered` values counted as a registered MFA method.
const MFA_METHODS: &[&str] = &[
    "alternateMobilePhone",
    "fido2",
    "hardwareOneTimePasscode",
    "macOsSecureEnclaveKey",
    "microsoftAuthenticatorPasswordless",
    "microsoftAuthenticatorPush",
    "mobilePhone",
    "officePhone",
    "passKeyDeviceBound",
    "passKeyDeviceBoundAuthenticator",
    "passKeyDeviceBoundWindowsHello",
    "passKeySynced",
    "softwareOneTimePasscode",
    "windowsHelloForBusiness",
];

/// The `methodsRegistered` values known not to count. Email, security
/// questions and app passwords cannot satisfy MFA. A Temporary Access Pass
/// can, but it is a time-limited credential issued to get a user registered,
/// so it is deliberately left out.
const OTHER_METHODS: &[&str] = &[
    "appPassword",
    "email",
    "securityQuestion",
    "temporaryAccessPass",
];

fn listed(list: &[&str], method: &str) -> bool {
    list.iter().any(|known| known.eq_ignore_ascii_case(method))
}

/// Whether the user registered a method that can satisfy MFA, read from
/// `methodsRegistered` rather than `isMfaRegistered`, which a live tenant
/// reported false for every member, including members with such methods.
/// A value in neither list, such as a method Microsoft adds later or one it
/// does not document, leaves the answer unknown rather than reporting a gap;
/// `None` means the row has no list at all.
fn has_mfa_method(user: &Registration) -> Option<Answer> {
    let methods: Vec<&str> = user.raw["methodsRegistered"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if methods.iter().any(|method| listed(MFA_METHODS, method)) {
        return Some(Answer::Yes);
    }
    let unknown: Vec<&str> = methods
        .into_iter()
        .filter(|method| !listed(OTHER_METHODS, method))
        .collect();
    Some(if unknown.is_empty() {
        Answer::No
    } else {
        Answer::Unknown(format!(
            "methodsRegistered holds {}, which entra does not recognise as an MFA method or as one that is not",
            unknown.join(", ")
        ))
    })
}

fn classify_user(user: &Registration, inputs: &CoverageInputs) -> CoverageRow {
    let unknown_reason = match has_mfa_method(user) {
        Some(Answer::Yes) => {
            let mut row = base_row(user);
            fill_domain(&mut row, user, inputs);
            return row;
        }
        Some(Answer::No) => None,
        Some(Answer::Unknown(reason)) => Some(reason),
        None => Some("the registration report row has no methodsRegistered list".into()),
    };
    if let Some(reason) = unknown_reason {
        let mut row = base_row(user);
        fill_domain(&mut row, user, inputs);
        row.class = unknown_class(user);
        row.reason = reason;
        return row;
    }
    let guest = user.user_type.eq_ignore_ascii_case("guest");
    let domain = (!guest)
        .then(|| domain_for(&user.user_principal_name, &inputs.domains))
        .flatten();
    let (covered, mut row) = if inputs.security_defaults == Some(true) {
        (Answer::Yes, base_row(user))
    } else {
        policy_coverage(user, inputs)
    };
    fill_domain(&mut row, user, inputs);
    // Security Defaults not reported: a user no policy covers may still be
    // covered by it.
    let covered = match (inputs.security_defaults, covered) {
        (None, Answer::No) => {
            Answer::Unknown("Graph did not say whether Security Defaults is on".into())
        }
        (_, covered) => covered,
    };
    // federatedIdpMfaBehavior decides who performs MFA once Entra ID requires
    // it, so it matters only for a federated user whom Entra ID requires it
    // for. Without that requirement the user is uncovered like anyone else.
    if let Some(domain) = domain.filter(|domain| domain.is_federated()) {
        if covered == Answer::Yes {
            let has_settings = federation_for(&domain.id, &inputs.federation).is_some();
            classify_federated(&mut row, has_settings);
            return row;
        }
        if covered == Answer::No {
            row.reason = "federated domain; no Entra ID MFA requirement meets the coverage rules. Partial policies and the identity provider's own policy may still require MFA".into();
        }
    }
    row.class = match (guest, inputs.security_defaults == Some(true), covered) {
        (false, true, _) => CoverageClass::ManagedSecurityDefaults,
        (true, true, _) => CoverageClass::GuestSecurityDefaults,
        (false, false, Answer::Yes) => CoverageClass::ManagedPolicyCovered,
        (true, false, Answer::Yes) => CoverageClass::GuestPolicyCovered,
        (false, false, Answer::No) => CoverageClass::ManagedUncovered,
        (true, false, Answer::No) => CoverageClass::GuestUncovered,
        (false, false, Answer::Unknown(reason)) => {
            row.reason = reason;
            CoverageClass::CoverageUnknown
        }
        (true, false, Answer::Unknown(reason)) => {
            row.reason = reason;
            CoverageClass::GuestCoverageUnknown
        }
    };
    row
}

/// Classifies a federated user whom Entra ID requires MFA for, from the
/// domain's `federatedIdpMfaBehavior`, already on the row.
fn classify_federated(row: &mut CoverageRow, has_settings: bool) {
    match row.federated_idp_mfa_behavior.as_deref() {
        Some("acceptIfMfaDoneByFederatedIdp" | "enforceMfaByFederatedIdp") => {
            row.class = CoverageClass::FederatedIdpMfa;
        }
        Some("rejectMfaByFederatedIdp") => {
            row.class = CoverageClass::FederatedEntraMfaUnregistered;
        }
        Some(other) => {
            row.class = CoverageClass::CoverageUnknown;
            row.reason =
                format!("federatedIdpMfaBehavior has a value entra does not know: {other}");
        }
        None if !has_settings => {
            row.class = CoverageClass::CoverageUnknown;
            row.reason = "Graph returned no federation settings for the domain or a parent".into();
        }
        None => {
            row.class = CoverageClass::CoverageUnknown;
            row.reason = "federatedIdpMfaBehavior is unset, so Entra ID follows the legacy SupportsMfa setting, which Graph does not show".into();
        }
    }
}

/// Classifies every user in the registration report, ordered by sign-in
/// name.
pub fn classify(inputs: &CoverageInputs) -> Vec<CoverageRow> {
    let mut rows: Vec<CoverageRow> = inputs
        .registrations
        .iter()
        .map(|user| classify_user(user, inputs))
        .collect();
    rows.sort_by_key(|row| row.user_principal_name.to_lowercase());
    rows
}

/// The ids of the groups and directory roles that the policies which can
/// count for coverage name, on either side, so only those are read.
fn targets(policies: &[ConditionalAccessPolicy]) -> (Vec<String>, Vec<String>) {
    let ids = |keys: [&str; 2]| {
        let mut found: Vec<String> = policies
            .iter()
            .filter(|policy| counting(policy) != Counting::Ignored)
            .flat_map(|policy| {
                let users = &policy.raw["conditions"]["users"];
                keys.into_iter()
                    .flat_map(move |key| users[key].as_array().into_iter().flatten())
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        found.sort();
        found.dedup();
        found
    };
    (
        ids(["includeGroups", "excludeGroups"]),
        ids(["includeRoles", "excludeRoles"]),
    )
}

/// Reads group and role memberships for one command, remembering each group
/// and the first refusal of each kind, so a refused read is not repeated for
/// every later group or role.
#[derive(Default)]
struct MembershipReader {
    /// The object ids in the registration report. A role holder among them
    /// is a user, whatever Graph reported about its type.
    users: HashSet<String>,
    /// Whether the sign-in is known to hold a group read permission. A
    /// refusal then concerns that group alone, such as hidden membership.
    group_scope_held: bool,
    /// Whether any group read has succeeded, which also shows the refusal
    /// of another group is not about the permission.
    group_read_succeeded: bool,
    groups: Membership,
    group_refusal: Option<String>,
    role_refusal: Option<String>,
}

impl MembershipReader {
    /// A group's transitive members. A group that no longer exists has none.
    /// `principal_kind_unknown` is set for a role holder whose type Graph did
    /// not report: a 404 then means it is not a group, so it is a member.
    async fn group(
        &mut self,
        graph: &GraphClient,
        id: &str,
        principal_kind_unknown: bool,
    ) -> Result<Members> {
        if let Some(members) = self.groups.get(id) {
            return Ok(members.clone());
        }
        let members = match (&self.group_refusal, Uuid::parse_str(id)) {
            (Some(reason), _) => Members::unreadable(reason.clone()),
            (None, Err(_)) => Members::unreadable(format!("{id:?} is not a group object id")),
            (None, Ok(uuid)) => match graph.group_transitive_member_ids(uuid).await {
                Ok(members) => {
                    self.group_read_succeeded = true;
                    Members::complete(members.into_iter().collect())
                }
                Err(error) if error.is_not_found() && principal_kind_unknown => {
                    Members::complete(HashSet::from([id.to_owned()]))
                }
                Err(error) if error.is_not_found() => Members::default(),
                Err(error) if error.is_authorization_failure() => {
                    if self.group_scope_held || self.group_read_succeeded {
                        Members::unreadable(format!(
                            "the members of group {id} could not be read ({}); a group with hidden membership needs Member.Read.Hidden",
                            error.metadata().0
                        ))
                    } else {
                        let reason = format!(
                            "group members could not be read ({}); sign in with 'entra auth refresh --groups', adding --account if you passed one",
                            error.metadata().0
                        );
                        self.group_refusal = Some(reason.clone());
                        Members::unreadable(reason)
                    }
                }
                Err(error) => return Err(error),
            },
        };
        self.groups.insert(id.to_owned(), members.clone());
        Ok(members)
    }

    /// The users holding a directory role: users assigned directly, and the
    /// members of role-assignable groups assigned it. A group whose members
    /// could not be read leaves the set incomplete but keeps what is known.
    async fn role(&mut self, graph: &GraphClient, id: &str) -> Result<Members> {
        if let Some(reason) = &self.role_refusal {
            return Ok(Members::unreadable(reason.clone()));
        }
        let Ok(uuid) = Uuid::parse_str(id) else {
            return Ok(Members::unreadable(format!(
                "{id:?} is not a directory role id"
            )));
        };
        let principals = match graph.role_assignment_principals(uuid).await {
            Ok(principals) => principals,
            Err(error) if error.is_authorization_failure() => {
                let reason = format!(
                    "directory role assignments could not be read ({}); sign in with 'entra auth refresh --roles', adding --account if you passed one",
                    error.metadata().0
                );
                self.role_refusal = Some(reason.clone());
                return Ok(Members::unreadable(reason));
            }
            Err(error) => return Err(error),
        };
        // Counts only when this role is the one policy target.
        let (graph, mut progress) = graph.count_items(principals.len(), "role holders");
        let mut members = Members::default();
        for (principal, kind) in principals {
            match kind {
                PrincipalKind::Other => {
                    members.known.insert(principal);
                }
                PrincipalKind::Unreported if self.users.contains(&principal) => {
                    members.known.insert(principal);
                }
                PrincipalKind::Group | PrincipalKind::Unreported => {
                    let unknown = kind == PrincipalKind::Unreported;
                    let nested = self.group(&graph, &principal, unknown).await?;
                    members.known.extend(nested.known);
                    if let Some(reason) = nested.incomplete {
                        members.incomplete.get_or_insert(reason);
                    }
                }
            }
            progress.advance();
        }
        Ok(members)
    }
}

async fn read_memberships(
    graph: &GraphClient,
    users: HashSet<String>,
    group_scope_held: bool,
    group_ids: &[String],
    role_ids: &[String],
) -> Result<(Membership, Membership)> {
    let mut reader = MembershipReader {
        users,
        group_scope_held,
        ..MembershipReader::default()
    };
    let (graph, mut progress) =
        graph.count_items(group_ids.len() + role_ids.len(), "policy targets");
    let mut groups = Membership::new();
    for id in group_ids {
        groups.insert(id.clone(), reader.group(&graph, id, false).await?);
        progress.advance();
    }
    let mut roles = Membership::new();
    for id in role_ids {
        roles.insert(id.clone(), reader.role(&graph, id).await?);
        progress.advance();
    }
    Ok((groups, roles))
}

/// The scopes `mfa coverage` cannot run without, each with the names that
/// grant it, the first being the least-privileged, and the sign-in flag.
const REQUIRED: &[(&[&str], &str)] = &[
    (&["AuditLog.Read.All"], "--directory"),
    (
        &[
            "Domain.Read.All",
            "Domain.ReadWrite.All",
            "Directory.Read.All",
            "Directory.ReadWrite.All",
        ],
        "--domains",
    ),
    (
        &[
            "Domain-InternalFederation.Read.All",
            "Domain-InternalFederation.ReadWrite.All",
        ],
        "--domains",
    ),
    (&["Policy.Read.All"], "--policies"),
];

/// The scopes that let group and role targets be resolved; without them
/// those users are reported as unknown rather than refused.
const OPTIONAL: &[(&[&str], &str)] = &[
    (
        &[
            "GroupMember.Read.All",
            "GroupMember.ReadBasic.All",
            "Group.ReadBasic.All",
            "Group.Read.All",
            "GroupMember.ReadWrite.All",
            "Group.ReadWrite.All",
            "Directory.Read.All",
            "Directory.ReadWrite.All",
        ],
        "--groups",
    ),
    (
        &[
            "RoleManagement.Read.Directory",
            "RoleManagement.Read.All",
            "Directory.Read.All",
            "RoleManagement.ReadWrite.Directory",
            "Directory.ReadWrite.All",
        ],
        "--roles",
    ),
];

fn missing(granted: &str, wanted: &[(&[&str], &str)]) -> Vec<(String, String)> {
    let held: HashSet<String> = granted
        .split_whitespace()
        .filter_map(|scope| scope.rsplit('/').next())
        .map(str::to_ascii_lowercase)
        .collect();
    wanted
        .iter()
        .filter(|(names, _)| {
            !names
                .iter()
                .any(|name| held.contains(&name.to_ascii_lowercase()))
        })
        .map(|(names, flag)| (names[0].to_owned(), (*flag).to_owned()))
        .collect()
}

/// Refuses, before any report, domain or policy read, a sign-in whose granted scopes lack what the
/// command needs, naming every missing scope at once. An empty scope string
/// means the token did not report its scopes, so nothing is checked.
pub fn check_scopes(granted: &str) -> Result<Vec<(String, String)>> {
    if granted.trim().is_empty() {
        return Ok(Vec::new());
    }
    let absent = missing(granted, REQUIRED);
    if !absent.is_empty() {
        let mut flags: Vec<&str> = absent.iter().map(|(_, flag)| flag.as_str()).collect();
        flags.dedup();
        return Err(EntraError::MissingScopes {
            command: "entra mfa coverage",
            scopes: absent
                .iter()
                .map(|(scope, _)| scope.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            flags: flags.join(" "),
        });
    }
    Ok(missing(granted, OPTIONAL))
}

pub async fn run_coverage(
    output: &OutputOptions,
    graph: &GraphClient,
    args: &CoverageArgs,
    granted_scope: &str,
) -> Result<()> {
    let absent = check_scopes(granted_scope)?;
    let group_scope_held =
        !granted_scope.trim().is_empty() && !absent.iter().any(|(_, flag)| flag == "--groups");
    for (scope, flag) in absent {
        eprintln!(
            "notice: the sign-in lacks {scope}, so users whom a policy targets through that kind of membership may be reported as coverage-unknown; add it with 'entra auth refresh {flag}', adding --account if you passed one"
        );
    }
    let registrations: Vec<Registration> = graph
        .registration_details(None)
        .await?
        .into_iter()
        .map(Registration::from_graph)
        .collect();
    // Exclusions name users by object id, so a row without one could be
    // counted as covered by a policy that excludes it.
    if registrations.iter().any(|user| user.id.is_empty()) {
        return Err(EntraError::message(
            "Graph returned a registration report row without an object id, so policy exclusions cannot be matched; run the command again, and report it if it recurs",
        ));
    }
    let domains = list_domains(graph).await?;
    let federation = federated_domains(graph, &domains).await?;
    let security_defaults = security_defaults(graph).await?.is_enabled;
    let policies = conditional_access_policies(graph).await?;
    let (group_ids, role_ids) = targets(&policies);
    let users = registrations.iter().map(|user| user.id.clone()).collect();
    let (groups, roles) =
        read_memberships(graph, users, group_scope_held, &group_ids, &role_ids).await?;
    let inputs = CoverageInputs {
        registrations,
        domains,
        federation,
        security_defaults,
        policies,
        groups,
        roles,
    };
    let mut rows = classify(&inputs);
    let summary = Summary::new(&rows, &inputs);
    if args.gaps_only {
        rows.retain(|row| row.class.is_gap());
    }
    write_coverage(io::stdout(), &mut io::stderr(), output, &rows, &summary)
}

/// Counts per class and the facts that frame them.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub classes: BTreeMap<&'static str, usize>,
    pub security_defaults: Option<bool>,
    pub counted_policy_ids: Vec<String>,
    pub report_only_policy_ids: Vec<String>,
    pub notes: Vec<&'static str>,
}

const NOTES: &[&str] = &[
    "This is not a Conditional Access evaluation. A policy counts only when it is enabled, cannot be met without MFA, targets all or Office 365 applications and all client app types, legacy clients included, with no excluded or filtered application, and has no location, platform, risk, device or authentication flow condition. Use the Conditional Access What If tool for a definitive answer on one user.",
    "federatedIdpMfaBehavior decides how MFA is met once Entra ID requires it, so a federated user no counted requirement covers is managed-uncovered. Partial policies and the identity provider's own MFA policy, which cannot be read, may still require MFA.",
    "Disabled accounts are not in the registration report and are left out.",
    "Report-only policies are listed but never count as coverage.",
];

const MEMBER_NOTE: &str = "A counted policy selects external user types that member accounts can have, such as B2B collaboration members. Members without #EXT# in their sign-in name are treated as internal, so an internal account converted to B2B collaboration would be misread; the registration report cannot tell them apart.";

fn notes(inputs: &CoverageInputs) -> Vec<&'static str> {
    let mut notes = NOTES.to_vec();
    let selects_members = inputs
        .policies
        .iter()
        .filter(|policy| counting(policy) == Counting::Full)
        .any(|policy| {
            let users = &policy.raw["conditions"]["users"];
            ["include", "exclude"].iter().any(|side| {
                selects_external_members(&users[format!("{side}GuestsOrExternalUsers")])
                    || users[format!("{side}Users")]
                        .as_array()
                        .is_some_and(|ids| ids.iter().any(|id| id == "GuestsOrExternalUsers"))
            })
        });
    if selects_members {
        notes.push(MEMBER_NOTE);
    }
    notes
}

impl Summary {
    fn new(rows: &[CoverageRow], inputs: &CoverageInputs) -> Self {
        let mut classes = BTreeMap::new();
        for row in rows {
            *classes.entry(row.class.label()).or_insert(0) += 1;
        }
        let ids = |keep: &dyn Fn(&ConditionalAccessPolicy) -> bool| {
            inputs
                .policies
                .iter()
                .filter(|policy| keep(policy))
                .map(|policy| policy.id.clone())
                .collect()
        };
        Self {
            classes,
            security_defaults: inputs.security_defaults,
            counted_policy_ids: ids(&|policy| counting(policy) == Counting::Full),
            report_only_policy_ids: ids(&|policy| {
                policy.state == "enabledForReportingButNotEnforced" && policy.requires_mfa
            }),
            notes: notes(inputs),
        }
    }

    fn write_counts(&self, writer: &mut impl Write) -> Result<()> {
        writeln!(writer, "Summary:")?;
        for (class, count) in &self.classes {
            writeln!(writer, "  {class:<34} {count}")?;
        }
        let defaults = match self.security_defaults {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown",
        };
        writeln!(
            writer,
            "  Security Defaults {defaults}; {} policies counted, {} report-only MFA policies not counted",
            self.counted_policy_ids.len(),
            self.report_only_policy_ids.len()
        )?;
        for (label, ids) in [
            ("counted policies", &self.counted_policy_ids),
            ("report-only MFA policies", &self.report_only_policy_ids),
        ] {
            if !ids.is_empty() {
                let ids: Vec<String> = ids.iter().map(|id| sanitize(id)).collect();
                writeln!(writer, "  {label}: {}", ids.join(", "))?;
            }
        }
        for note in &self.notes {
            writeln!(writer, "note: {note}")?;
        }
        Ok(())
    }
}

fn write_coverage(
    mut writer: impl Write,
    stderr: &mut impl Write,
    output: &OutputOptions,
    rows: &[CoverageRow],
    summary: &Summary,
) -> Result<()> {
    if output.format == OutputFormat::Json {
        let (rows, notice) = if output.wrap_untrusted {
            let id = untrusted_id()?;
            (
                rows.iter().map(|row| row.wrap_untrusted(&id)).collect(),
                Some(untrusted_notice(&id)),
            )
        } else {
            (rows.to_vec(), None)
        };
        if output.results_only {
            return write_pretty_json(writer, &serde_json::to_value(rows)?);
        }
        let mut envelope = json!({
            "summary": summary,
            "results": rows,
            "count": rows.len(),
        });
        if let Some(notice) = notice {
            envelope["untrustedNotice"] = Value::String(notice);
        }
        return write_pretty_json(writer, &envelope);
    }
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                sanitize(&row.user_display_name),
                sanitize(&row.user_principal_name),
                sanitize(&row.user_type),
                row.class.label().to_owned(),
                sanitize(&row.domain),
                sanitize(&row.authentication_type),
                sanitize(
                    row.federated_idp_mfa_behavior
                        .as_deref()
                        .unwrap_or_default(),
                ),
                policy_counts(row),
                sanitize(&row.reason),
            ]
        })
        .collect();
    if table.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No users match.")?;
    } else {
        write_rows(&mut writer, output, columns::MFA_COVERAGE, &table)?;
    }
    summary.write_counts(stderr)
}

fn policy_counts(row: &CoverageRow) -> String {
    [
        (row.covering_policy_ids.len(), "covering"),
        (row.excluding_policy_ids.len(), "excluding"),
        (row.partial_policy_ids.len(), "partial"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, label)| format!("{count} {label}"))
    .collect::<Vec<_>>()
    .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "00000000-0000-4000-8000-000000000001";
    const GROUP: &str = "00000000-0000-4000-8000-0000000000a1";
    const ROLE: &str = "00000000-0000-4000-8000-0000000000b1";

    fn user(upn: &str, user_type: &str, registered: bool) -> Registration {
        Registration::from_graph(json!({
            "id": ALICE,
            "userDisplayName": "Alice",
            "userPrincipalName": upn,
            "userType": user_type,
            "methodsRegistered": if registered { vec!["microsoftAuthenticatorPush"] } else { vec![] },
        }))
    }

    fn without_methods(mut row: Registration) -> Registration {
        row.raw.as_object_mut().unwrap().remove("methodsRegistered");
        row
    }

    fn domain(id: &str, kind: &str) -> Domain {
        Domain::from_graph(json!({"id": id, "authenticationType": kind}))
    }

    fn policy(users: Value, grant: Value) -> ConditionalAccessPolicy {
        ConditionalAccessPolicy::from_graph(json!({
            "id": "00000000-0000-4000-8000-0000000000c1",
            "displayName": "Require MFA",
            "state": "enabled",
            "conditions": {
                "clientAppTypes": ["all"],
                "applications": {"includeApplications": ["All"]},
                "users": users,
            },
            "grantControls": grant,
        }))
    }

    fn mfa() -> Value {
        json!({"operator": "OR", "builtInControls": ["mfa"]})
    }

    fn inputs(users: Vec<Registration>, policies: Vec<ConditionalAccessPolicy>) -> CoverageInputs {
        CoverageInputs {
            registrations: users,
            domains: vec![
                domain("example.test", "Managed"),
                domain("fed.example.test", "Federated"),
            ],
            federation: vec![Federation::from_graph(
                "fed.example.test",
                Some(json!({"federatedIdpMfaBehavior": "rejectMfaByFederatedIdp"})),
            )],
            security_defaults: Some(false),
            policies,
            groups: Membership::new(),
            roles: Membership::new(),
        }
    }

    fn class_of(inputs: &CoverageInputs) -> CoverageClass {
        classify(inputs)[0].class
    }

    #[test]
    fn registered_users_need_nothing_else() {
        let data = inputs(vec![user("a@example.test", "member", true)], vec![]);
        assert_eq!(class_of(&data), CoverageClass::Registered);
    }

    #[test]
    fn federated_users_follow_the_domain_or_its_parent() {
        let mut data = inputs(
            vec![user("a@sub.fed.example.test", "member", false)],
            vec![policy(json!({"includeUsers": ["All"]}), mfa())],
        );
        data.domains
            .push(domain("sub.fed.example.test", "Federated"));
        data.federation
            .push(Federation::from_graph("sub.fed.example.test", None));
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::FederatedEntraMfaUnregistered);
        assert_eq!(row.domain, "sub.fed.example.test");
        data.federation[0] = Federation::from_graph(
            "fed.example.test",
            Some(json!({"federatedIdpMfaBehavior": "acceptIfMfaDoneByFederatedIdp"})),
        );
        assert_eq!(class_of(&data), CoverageClass::FederatedIdpMfa);
        data.federation[0] =
            Federation::from_graph("fed.example.test", Some(json!({"issuerUri": "x"})));
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::CoverageUnknown);
        assert!(row.reason.contains("SupportsMfa"), "{}", row.reason);
        data.federation[0] = Federation::from_graph("fed.example.test", None);
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::CoverageUnknown);
        assert!(
            row.reason.contains("no federation settings"),
            "{}",
            row.reason
        );
    }

    #[test]
    fn a_federated_user_no_requirement_covers_is_uncovered_whatever_the_behaviour() {
        let mut data = inputs(vec![user("a@fed.example.test", "member", false)], vec![]);
        data.federation[0] = Federation::from_graph(
            "fed.example.test",
            Some(json!({"federatedIdpMfaBehavior": "enforceMfaByFederatedIdp"})),
        );
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::ManagedUncovered);
        assert!(row.reason.contains("identity provider"), "{}", row.reason);
        assert_eq!(
            row.federated_idp_mfa_behavior.as_deref(),
            Some("enforceMfaByFederatedIdp"),
            "a known behaviour stays on an uncovered row"
        );
        let excluded = policy(
            json!({"includeUsers": ["All"], "excludeUsers": [ALICE]}),
            mfa(),
        );
        data.policies = vec![excluded];
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::ManagedUncovered);
        assert_eq!(row.excluding_policy_ids.len(), 1);
    }

    #[test]
    fn excluded_or_filtered_applications_and_a_missing_operator_do_not_count() {
        let user = || user("a@example.test", "member", false);
        let mut excluding = policy(json!({"includeUsers": ["All"]}), mfa());
        excluding.raw["conditions"]["applications"]["excludeApplications"] =
            json!(["00000000-0000-4000-8000-0000000000d1"]);
        assert_eq!(
            class_of(&inputs(vec![user()], vec![excluding])),
            CoverageClass::ManagedUncovered
        );
        let mut filtered = policy(json!({"includeUsers": ["All"]}), mfa());
        filtered.raw["conditions"]["applications"]["applicationFilter"] =
            json!({"mode": "exclude", "rule": "x"});
        assert_eq!(
            class_of(&inputs(vec![user()], vec![filtered])),
            CoverageClass::ManagedUncovered
        );
        let no_operator = policy(
            json!({"includeUsers": ["All"]}),
            json!({"builtInControls": ["mfa", "compliantDevice"]}),
        );
        assert_eq!(
            class_of(&inputs(vec![user()], vec![no_operator])),
            CoverageClass::ManagedUncovered
        );
    }

    #[test]
    fn a_user_of_unknown_type_counts_as_possibly_external() {
        let selection = policy(
            json!({"includeUsers": ["All"], "excludeGuestsOrExternalUsers": {"guestOrExternalUserTypes": "b2bCollaborationGuest"}}),
            mfa(),
        );
        let data = inputs(vec![user("a@example.test", "", false)], vec![selection]);
        assert_eq!(class_of(&data), CoverageClass::CoverageUnknown);
    }

    #[test]
    fn an_all_users_policy_covers_and_an_exclusion_wins() {
        let covering = policy(json!({"includeUsers": ["All"]}), mfa());
        let data = inputs(
            vec![user("a@example.test", "member", false)],
            vec![covering],
        );
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::ManagedPolicyCovered);
        assert_eq!(row.covering_policy_ids.len(), 1);

        let excluded = policy(
            json!({"includeUsers": ["All"], "excludeUsers": [ALICE]}),
            mfa(),
        );
        let data = inputs(
            vec![user("a@example.test", "member", false)],
            vec![excluded],
        );
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::ManagedUncovered);
        assert_eq!(row.excluding_policy_ids.len(), 1);
    }

    #[test]
    fn an_unreadable_group_makes_coverage_unknown_with_the_reason() {
        let grouped = policy(
            json!({"includeUsers": ["All"], "excludeGroups": [GROUP]}),
            mfa(),
        );
        let mut data = inputs(vec![user("a@example.test", "member", false)], vec![grouped]);
        data.groups.insert(
            GROUP.into(),
            Members::unreadable("group members could not be read".into()),
        );
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::CoverageUnknown);
        assert!(row.reason.contains("could not be read"));
        data.groups.insert(
            GROUP.into(),
            Members::complete(HashSet::from([ALICE.to_owned()])),
        );
        assert_eq!(class_of(&data), CoverageClass::ManagedUncovered);
        data.groups
            .insert(GROUP.into(), Members::complete(HashSet::new()));
        assert_eq!(class_of(&data), CoverageClass::ManagedPolicyCovered);
    }

    #[test]
    fn role_targets_use_the_role_members() {
        let admins = policy(json!({"includeRoles": [ROLE]}), mfa());
        let mut data = inputs(vec![user("a@example.test", "member", false)], vec![admins]);
        data.roles.insert(
            ROLE.into(),
            Members::complete(HashSet::from([ALICE.to_owned()])),
        );
        assert_eq!(class_of(&data), CoverageClass::ManagedPolicyCovered);
        data.roles
            .insert(ROLE.into(), Members::complete(HashSet::new()));
        assert_eq!(class_of(&data), CoverageClass::ManagedUncovered);
    }

    #[test]
    fn avoidable_or_narrowed_policies_are_partial_not_covering() {
        let either = policy(
            json!({"includeUsers": ["All"]}),
            json!({"operator": "OR", "builtInControls": ["mfa", "compliantDevice"]}),
        );
        let data = inputs(vec![user("a@example.test", "member", false)], vec![either]);
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::ManagedUncovered);
        assert_eq!(row.partial_policy_ids.len(), 1);

        let mut located = policy(json!({"includeUsers": ["All"]}), mfa());
        located.conditions = vec!["locations".into()];
        let data = inputs(vec![user("a@example.test", "member", false)], vec![located]);
        assert_eq!(class_of(&data), CoverageClass::ManagedUncovered);

        let mut report_only = policy(json!({"includeUsers": ["All"]}), mfa());
        report_only.state = "enabledForReportingButNotEnforced".into();
        let data = inputs(
            vec![user("a@example.test", "member", false)],
            vec![report_only],
        );
        assert_eq!(class_of(&data), CoverageClass::ManagedUncovered);
        let summary = Summary::new(&classify(&data), &data);
        assert_eq!(summary.report_only_policy_ids.len(), 1);
        assert!(summary.counted_policy_ids.is_empty());
    }

    #[test]
    fn guests_are_split_the_same_way_and_guest_selections_are_unknown() {
        let guest = user("a_x.test#EXT#@example.test", "guest", false);
        let data = inputs(
            vec![guest.clone()],
            vec![policy(json!({"includeUsers": ["All"]}), mfa())],
        );
        assert_eq!(class_of(&data), CoverageClass::GuestPolicyCovered);
        let selection = policy(json!({"includeUsers": ["GuestsOrExternalUsers"]}), mfa());
        let data = inputs(vec![guest.clone()], vec![selection]);
        assert_eq!(class_of(&data), CoverageClass::GuestCoverageUnknown);
        let data = inputs(vec![guest], vec![]);
        assert_eq!(class_of(&data), CoverageClass::GuestUncovered);
    }

    #[test]
    fn security_defaults_cover_managed_users_and_guests() {
        let mut data = inputs(vec![user("a@example.test", "member", false)], vec![]);
        data.security_defaults = Some(true);
        assert_eq!(class_of(&data), CoverageClass::ManagedSecurityDefaults);
    }

    #[test]
    fn missing_required_scopes_are_named_together() {
        let error = check_scopes("User.Read AuditLog.Read.All")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Domain.Read.All"), "{error}");
        assert!(error.contains("Policy.Read.All"), "{error}");
        assert!(error.contains("--domains --policies"), "{error}");
        let optional = check_scopes(
            "https://graph.microsoft.com/AuditLog.Read.All Directory.Read.All Domain-InternalFederation.Read.All policy.read.all",
        )
        .unwrap();
        assert_eq!(optional.len(), 0);
        let optional = check_scopes(
            "AuditLog.Read.All Domain.Read.All Domain-InternalFederation.Read.All Policy.Read.All",
        )
        .unwrap();
        assert_eq!(optional.len(), 2);
        assert!(check_scopes("").unwrap().is_empty());
    }

    #[test]
    fn the_table_counts_policies_and_the_summary_goes_to_stderr() {
        let data = inputs(
            vec![user("a@example.test", "member", false)],
            vec![policy(json!({"includeUsers": ["All"]}), mfa())],
        );
        let rows = classify(&data);
        let summary = Summary::new(&rows, &data);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let options = OutputOptions {
            format: OutputFormat::Plain,
            select: String::new(),
            results_only: false,
            wrap_untrusted: false,
            lookup: None,
            account: None,
            announced: Default::default(),
        };
        write_coverage(&mut stdout, &mut stderr, &options, &rows, &summary).unwrap();
        assert_eq!(
            String::from_utf8(stdout).unwrap(),
            "Alice\ta@example.test\tmember\tmanaged-policy-covered\texample.test\tManaged\t\t1 covering\t\n"
        );
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(stderr.contains("managed-policy-covered"), "{stderr}");
        assert!(stderr.contains("1 policies counted"), "{stderr}");
    }

    #[test]
    fn json_carries_the_summary_unless_results_only() {
        let data = inputs(vec![user("a@example.test", "member", false)], vec![]);
        let rows = classify(&data);
        let summary = Summary::new(&rows, &data);
        let mut options = OutputOptions {
            format: OutputFormat::Json,
            select: String::new(),
            results_only: false,
            wrap_untrusted: true,
            lookup: None,
            account: None,
            announced: Default::default(),
        };
        let mut stdout = Vec::new();
        write_coverage(&mut stdout, &mut Vec::new(), &options, &rows, &summary).unwrap();
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["summary"]["classes"]["managed-uncovered"], 1);
        assert_eq!(value["results"][0]["class"], "managed-uncovered");
        assert!(value["results"][0]["userDisplayName"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert!(value["untrustedNotice"].is_string());
        options.results_only = true;
        let mut only = Vec::new();
        write_coverage(&mut only, &mut Vec::new(), &options, &rows, &summary).unwrap();
        let value: Value = serde_json::from_slice(&only).unwrap();
        assert!(value.is_array());
    }

    fn with_clients(types: Value) -> ConditionalAccessPolicy {
        let mut covering = policy(json!({"includeUsers": ["All"]}), mfa());
        covering.raw["conditions"]["clientAppTypes"] = types.clone();
        covering.client_app_types = serde_json::from_value(types).unwrap();
        covering
    }

    #[test]
    fn only_all_or_every_listed_client_type_counts() {
        let user = || user("a@example.test", "member", false);
        let modern = with_clients(json!(["browser", "mobileAppsAndDesktopClients"]));
        assert_eq!(
            class_of(&inputs(vec![user()], vec![modern])),
            CoverageClass::ManagedUncovered
        );
        let empty = with_clients(json!([]));
        assert_eq!(
            class_of(&inputs(vec![user()], vec![empty])),
            CoverageClass::ManagedUncovered
        );
        let every = with_clients(json!([
            "browser",
            "mobileAppsAndDesktopClients",
            "exchangeActiveSync",
            "other"
        ]));
        assert_eq!(
            class_of(&inputs(vec![user()], vec![every])),
            CoverageClass::ManagedPolicyCovered
        );
    }

    #[test]
    fn an_incomplete_role_keeps_its_known_holders() {
        let admins = policy(json!({"includeRoles": [ROLE]}), mfa());
        let mut data = inputs(vec![user("a@example.test", "member", false)], vec![admins]);
        data.roles.insert(
            ROLE.into(),
            Members {
                known: HashSet::from([ALICE.to_owned()]),
                incomplete: Some("a group could not be read".into()),
            },
        );
        assert_eq!(class_of(&data), CoverageClass::ManagedPolicyCovered);
        data.roles.insert(
            ROLE.into(),
            Members {
                known: HashSet::new(),
                incomplete: Some("a group could not be read".into()),
            },
        );
        assert_eq!(class_of(&data), CoverageClass::CoverageUnknown);
    }

    #[test]
    fn missing_registration_or_security_defaults_state_is_unknown() {
        let row = without_methods(user("a@example.test", "member", false));
        assert_eq!(
            class_of(&inputs(vec![row], vec![])),
            CoverageClass::CoverageUnknown
        );
        let mut data = inputs(vec![user("a@example.test", "member", false)], vec![]);
        data.security_defaults = None;
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::CoverageUnknown);
        assert!(row.reason.contains("Security Defaults"), "{}", row.reason);
    }

    #[test]
    fn a_missing_scope_refusal_is_typed_so_callers_name_account() {
        let error = check_scopes("AuditLog.Read.All").unwrap_err();
        assert!(error.is_authorization_failure());
        assert_eq!(error.metadata().0, "MissingScopes");
    }

    #[tokio::test]
    async fn one_group_refusal_is_shared_and_known_role_holders_survive() {
        use std::time::Duration;
        use url::Url;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let unreported = "00000000-0000-4000-8000-000000000003";
        Mock::given(method("GET"))
            .and(path("/v1.0/roleManagement/directory/roleAssignments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"principalId": ALICE, "directoryScopeId": "/",
                 "principal": {"@odata.type": "#microsoft.graph.user", "id": ALICE}},
                {"principalId": GROUP, "directoryScopeId": "/",
                 "principal": {"@odata.type": "#microsoft.graph.group", "id": GROUP}},
                {"principalId": unreported, "directoryScopeId": "/"}
            ]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1\.0/groups/[^/]+/transitiveMembers$"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "no"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let graph = GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap());
        let other_group = "00000000-0000-4000-8000-0000000000a2".to_owned();
        let (groups, roles) = read_memberships(
            &graph,
            HashSet::from([unreported.to_owned()]),
            false,
            std::slice::from_ref(&other_group),
            &[ROLE.into()],
        )
        .await
        .unwrap();
        assert!(groups[&other_group].incomplete.is_some());
        let role = &roles[ROLE];
        assert!(role.known.contains(ALICE));
        assert!(
            role.known.contains(unreported),
            "an untyped holder in the report is a user"
        );
        assert!(role.incomplete.as_deref().unwrap().contains("--groups"));
    }

    #[tokio::test]
    async fn a_role_holder_of_unreported_kind_that_is_not_a_group_is_a_member() {
        use std::time::Duration;
        use url::Url;
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/roleManagement/directory/roleAssignments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"principalId": ALICE, "directoryScopeId": "/"}
            ]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1\.0/groups/[^/]+/transitiveMembers$"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not a group"}
            })))
            .mount(&server)
            .await;
        let graph = GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap());
        let (_, roles) = read_memberships(&graph, HashSet::new(), false, &[], &[ROLE.into()])
            .await
            .unwrap();
        assert_eq!(
            roles[ROLE],
            Members::complete(HashSet::from([ALICE.to_owned()]))
        );
    }

    #[tokio::test]
    async fn a_registration_row_without_an_object_id_stops_the_command() {
        use std::time::Duration;
        use url::Url;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/reports/authenticationMethods/userRegistrationDetails",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"userPrincipalName": "a@example.test", "isMfaRegistered": false}
            ]})))
            .mount(&server)
            .await;
        let graph = GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap());
        let output = OutputOptions {
            format: OutputFormat::Json,
            select: String::new(),
            results_only: false,
            wrap_untrusted: false,
            lookup: None,
            account: None,
            announced: Default::default(),
        };
        let error = run_coverage(&output, &graph, &CoverageArgs { gaps_only: false }, "")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("without an object id"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_hidden_membership_refusal_does_not_stop_later_group_reads() {
        use std::time::Duration;
        use url::Url;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let hidden = "00000000-0000-4000-8000-0000000000a1";
        let open = "00000000-0000-4000-8000-0000000000a2";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{hidden}/transitiveMembers")))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "hidden"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{open}/transitiveMembers")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"value": [{"id": ALICE}]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/roleManagement/directory/roleAssignments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"principalId": open, "directoryScopeId": "/",
                 "principal": {"@odata.type": "#microsoft.graph.directoryObject", "id": open}}
            ]})))
            .mount(&server)
            .await;
        let graph = GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap());
        let ids = [hidden.to_owned(), open.to_owned()];
        let (groups, roles) = read_memberships(&graph, HashSet::new(), true, &ids, &[ROLE.into()])
            .await
            .unwrap();
        assert!(groups[hidden]
            .incomplete
            .as_deref()
            .unwrap()
            .contains("Member.Read.Hidden"));
        assert_eq!(
            groups[open],
            Members::complete(HashSet::from([ALICE.to_owned()]))
        );
        assert_eq!(
            roles[ROLE],
            Members::complete(HashSet::from([ALICE.to_owned()])),
            "a directoryObject principal is read as a possible group"
        );
    }

    #[test]
    fn members_stay_decided_under_an_external_member_exclusion_and_the_summary_says_so() {
        let excluding = |types: &str| {
            policy(
                json!({
                    "includeUsers": ["All"],
                    "excludeGuestsOrExternalUsers": {"guestOrExternalUserTypes": types}
                }),
                mfa(),
            )
        };
        let member = || user("a@example.test", "member", false);
        let data = inputs(
            vec![member()],
            vec![excluding(
                "internalGuest,b2bCollaborationGuest,b2bCollaborationMember",
            )],
        );
        assert_eq!(class_of(&data), CoverageClass::ManagedPolicyCovered);
        assert!(Summary::new(&classify(&data), &data)
            .notes
            .contains(&MEMBER_NOTE));
        let data = inputs(
            vec![member()],
            vec![excluding("internalGuest,b2bCollaborationGuest")],
        );
        assert_eq!(class_of(&data), CoverageClass::ManagedPolicyCovered);
        assert!(!Summary::new(&classify(&data), &data)
            .notes
            .contains(&MEMBER_NOTE));
    }

    #[test]
    fn registered_and_unknown_rows_keep_their_domain_and_behaviour() {
        let mut data = inputs(vec![user("a@fed.example.test", "member", true)], vec![]);
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::Registered);
        assert_eq!(row.domain, "fed.example.test");
        assert_eq!(
            row.federated_idp_mfa_behavior.as_deref(),
            Some("rejectMfaByFederatedIdp")
        );
        data.registrations[0] = without_methods(data.registrations[0].clone());
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::CoverageUnknown);
        assert_eq!(
            row.federated_idp_mfa_behavior.as_deref(),
            Some("rejectMfaByFederatedIdp")
        );
    }

    #[test]
    fn registration_follows_methods_registered_not_is_mfa_registered() {
        let with = |methods: Value, flag: bool| {
            Registration::from_graph(json!({
                "id": ALICE,
                "userPrincipalName": "a@example.test",
                "userType": "member",
                "isMfaRegistered": flag,
                "methodsRegistered": methods,
            }))
        };
        let class = |row| class_of(&inputs(vec![row], vec![]));
        assert_eq!(
            class(with(json!(["softwareOneTimePasscode"]), false)),
            CoverageClass::Registered
        );
        assert_eq!(
            class(with(json!(["PASSKEYSYNCED"]), false)),
            CoverageClass::Registered
        );
        for methods in [
            json!([]),
            json!(["email", "securityQuestion", "temporaryAccessPass"]),
        ] {
            assert_eq!(class(with(methods, true)), CoverageClass::ManagedUncovered);
        }
        let data = inputs(
            vec![with(json!(["email", "x509CertificateMultiFactor"]), false)],
            vec![],
        );
        let row = &classify(&data)[0];
        assert_eq!(row.class, CoverageClass::CoverageUnknown);
        assert!(
            row.reason.contains("x509CertificateMultiFactor"),
            "{}",
            row.reason
        );
        assert!(!row.reason.contains("email"), "{}", row.reason);
    }
}
