use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EntraError {
    #[error("{0}")]
    Message(String),

    /// A message that quotes text from outside entra, such as a server's
    /// answer, kept apart from entra's own words so it can be marked.
    #[error("{before}{text}{after}")]
    Quoted {
        before: String,
        text: String,
        after: String,
    },

    /// One failure handed to several waiting callers, such as a token
    /// refresh that concurrent requests were all waiting on. It keeps the
    /// original error's type, code and status for every one of them.
    #[error("{0}")]
    Shared(std::sync::Arc<EntraError>),

    #[error("no directory user matches {key:?} by sign-in name, object id, primary mail, proxy address or name")]
    UserNotFound { key: String },

    #[error("no group matches {key:?} by object id, primary mail or proxy address")]
    GroupNotFound { key: String },

    #[error(
        "{key:?} matches more than one group: {}. Pass the group's object id instead",
        .candidates.join("; ")
    )]
    AmbiguousGroup {
        key: String,
        candidates: Vec<String>,
    },

    #[error(
        "{key:?} matches more than one directory user: {}. Find the person with 'entra user search' (raise -n for more results), then pass their full address or object id",
        .candidates.join("; ")
    )]
    AmbiguousUser {
        key: String,
        candidates: Vec<String>,
    },

    #[error(
        "{key:?} is not an exact display name or surname; the person the lookup would choose is {candidate}. JSON and plain output accept only an exact name, so a near match cannot be mistaken for the person you meant. Pass that person's full address or object id, or their exact display name"
    )]
    InexactName { key: String, candidate: String },

    #[error("not a valid person to look up: {reason}")]
    InvalidKey { reason: String },

    #[error("graph returned {status} {code}: {message}")]
    Graph {
        status: u16,
        code: String,
        message: String,
    },

    #[error("{operation}: {code}: {description}")]
    OAuth {
        status: u16,
        operation: String,
        code: String,
        description: String,
    },

    #[error(
        "'{command}' needs {scopes} in the sign-in. Have an administrator grant them, then run 'entra auth refresh {flags}', adding --account if you passed one. The account also needs a role such as Security Reader or Global Reader, and the registration report a Microsoft Entra ID P1 or P2 licence"
    )]
    MissingScopes {
        command: &'static str,
        scopes: String,
        flags: String,
    },

    /// Graph refused, and the sign-in already holds the permission the
    /// read or change needs: what is missing is the account's own right.
    #[error(
        "not permitted to {action}: the sign-in already holds delegated {held_scope}, so the permission is not what is missing. Graph most likely refused the signed-in account itself, which can do no more through this tool than it may do in the Entra admin centre. {role}Ask an administrator for that, or use another account with --account (underlying error: {source})"
    )]
    AccountNotAllowed {
        action: String,
        held_scope: String,
        /// What the account usually needs, as a sentence with a trailing
        /// space; empty when this tool does not know.
        role: &'static str,
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "not permitted to {action}: the token lacks delegated {required_scope}, which needs administrator consent. {remedy} (underlying error: {source})"
    )]
    Permission {
        action: String,
        required_scope: String,
        remedy: String,
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "not permitted to read sign-in activity: the signed-in account needs a supported Microsoft Entra role; Reports Reader is the least-privileged built-in choice. Ask an Entra administrator to assign that role, then refresh or sign in again (underlying error: {source})"
    )]
    SignInActivityRole {
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "not permitted to read the tenant's licences: the token lacks delegated LicenseAssignment.Read.All, or the signed-in account lacks a role that may read licences, such as Directory Readers or Global Reader; Graph refuses both the same way. Have an administrator grant the permission, then run 'entra auth refresh --licences', and check the account's roles. Passing a SKU id to 'licences holders --sku' skips this read (underlying error: {source})"
    )]
    LicenceAccess {
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "cannot {action}: Graph says this tenant has no Microsoft Entra ID P1 or P2 licence, which this read needs. No permission, role or other account changes that; the tenant needs the licence (underlying error: {source})"
    )]
    PremiumLicence {
        action: &'static str,
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "not permitted to read Microsoft 365 usage reports: the token lacks delegated Reports.Read.All (or ReportSettings.Read.All for the report settings), or the signed-in account lacks a role that may read usage reports, such as Reports Reader, AI Administrator or Global Reader. Have an administrator grant the permission, then run 'entra auth refresh --reports', and check the account's roles (underlying error: {source})"
    )]
    ReportsAccess {
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "not permitted to {action}: the token lacks delegated {scope}, or the signed-in account lacks a role that may read it, such as {roles}; Graph refuses both the same way. Have an administrator grant the permission, then run 'entra auth refresh {flag}', adding --account if you passed one, and check the account's roles (underlying error: {source})"
    )]
    ScopedAccess {
        action: &'static str,
        scope: &'static str,
        flag: &'static str,
        roles: &'static str,
        #[source]
        source: Box<EntraError>,
    },

    #[error(
        "another entra process kept the credential lock {path} busy for over {seconds} seconds; wait for it to finish and try again"
    )]
    CredentialLockBusy { path: String, seconds: u64 },

    #[error("could not {action} the credential lock file {path}: {source}")]
    CredentialLockFailed {
        action: &'static str,
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "{scope:?} is an audit scope, which only 'entra auth login --audit' requests, through its own app registration. Leave it out of --scope"
    )]
    AuditScopeRefused { scope: String },

    #[error("{detail}")]
    AuditClientConflict { detail: String },

    #[error(
        "the everyday credential for {email} carries the audit scope {scope:?}, so entra will not store or use it. Make sure the everyday app registration does not request the audit permission and that no consent grants it, then run 'entra auth logout' and 'entra auth login' (and 'entra auth login --audit' again, because logout removes the audit sign-in too): a credential issued while such consent existed keeps the scope after the consent is removed. docs/troubleshooting.md gives the steps"
    )]
    AuditScopeInEverydayToken { email: String, scope: String },

    #[error(
        "{email} has no everyday sign-in. Run 'entra auth login' for that account first, then 'entra auth login --audit'"
    )]
    AuditNeedsEverydaySignIn { email: String },

    #[error(
        "the audit sign-in was completed as {signed_in}, not {expected}; nothing was stored. Sign in as {expected}, or choose the other account with --account"
    )]
    AuditAccountMismatch { expected: String, signed_in: String },

    #[error("the audit sign-in is not available here: {reason}")]
    ProtectedStoreUnavailable { reason: String },

    #[error(
        "--no-write refuses 'entra {command}', which {effect}. Commands that only read still run"
    )]
    WriteRefused {
        command: &'static str,
        effect: &'static str,
    },

    #[error("{name} ({id}) cannot be changed with this command: {reason}. Nothing was sent")]
    NotWritable {
        name: String,
        id: String,
        reason: &'static str,
    },

    #[error(
        "whether the request to {action} took effect is unknown: {reason}. entra did not send it again. {advice}"
    )]
    WriteOutcomeUnknown {
        action: String,
        reason: String,
        advice: &'static str,
    },

    #[error(
        "whether the audit query was created is unknown: {reason}. entra did not send it again. {}Before creating another, look for a query named {name:?} with '{entra} audit query list'",
        search_outcome(.search_error.as_deref())
    )]
    AuditQueryOutcomeUnknown {
        name: String,
        reason: String,
        /// Why the search for the query failed; `None` when it was read and
        /// did not list the query.
        search_error: Option<Box<EntraError>>,
        /// The command prefix to repeat, `entra` or `entra --account <email>`.
        entra: String,
    },

    #[error("{}", audit_query_ended_message(.id, .status, .entra))]
    AuditQueryEnded {
        id: String,
        status: String,
        entra: String,
    },

    #[error(
        "audit query {id} is still {status:?} after {minutes} minutes of waiting. It keeps running; run '{entra} audit query get {id} --wait' to wait again"
    )]
    AuditQueryWaitTimeout {
        id: String,
        status: String,
        minutes: u64,
        entra: String,
    },

    #[error(
        "audit query {id} is still {status:?}, so its records are not ready. Run '{entra} audit query get {id} --wait' to wait for it, then read them again"
    )]
    AuditQueryNotFinished {
        id: String,
        status: String,
        entra: String,
    },

    #[error(
        "audit query {id} has more records than entra holds for a table, --plain or --json (more than {max_records} records, or for --json more than {max_mib} MiB of responses). Write them one per line with '{entra} audit records {id} --jsonl', or count them with --count-by"
    )]
    AuditRecordsTooLarge {
        id: String,
        max_records: usize,
        max_mib: usize,
        entra: String,
    },

    #[error("{}", protected_message(*.kind, *.status))]
    Protected { kind: ProtectedFailure, status: i32 },

    #[error("{context}: {source}")]
    Context {
        context: String,
        #[source]
        source: Box<EntraError>,
    },

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O operation failed: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON operation failed: {0}")]
    Json(#[from] serde_json::Error),

    #[error("URL operation failed: {0}")]
    Url(#[from] url::ParseError),

    #[error("keyring operation failed: {0}")]
    Keyring(#[from] keyring::Error),
}

/// Why the protected keychain refused an operation on the audit credential.
/// Only outcomes observed on a Mac get their own kind; every other status is
/// `Refused`, with its number kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedFailure {
    /// The person cancelled the Touch ID prompt (`-128`).
    Cancelled,
    /// No audit credential is stored for the account (`-25300`).
    NotFound,
    /// The keychain refused the access group (`-34018`): this copy is not the
    /// signed release build.
    MissingEntitlement,
    /// Touch ID cannot be used now: no sensor, none enrolled, or locked out.
    BiometryUnavailable,
    /// Any other keychain status, including no desktop session (SSH) and a
    /// changed set of enrolled fingers.
    Refused,
}

impl ProtectedFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::Cancelled => "ProtectedCredentialCancelled",
            Self::NotFound => "ProtectedCredentialNotFound",
            Self::MissingEntitlement => "ProtectedCredentialMissingEntitlement",
            Self::BiometryUnavailable => "ProtectedCredentialBiometryUnavailable",
            Self::Refused => "ProtectedCredentialRefused",
        }
    }

    /// The kind for a keychain status.
    pub fn from_status(status: i32) -> Self {
        match status {
            -128 => Self::Cancelled,
            -25300 => Self::NotFound,
            -34018 => Self::MissingEntitlement,
            _ => Self::Refused,
        }
    }
}

fn search_outcome(error: Option<&EntraError>) -> String {
    match error {
        None => "No query with its name was listed yet. ".to_owned(),
        Some(error) => {
            let error = crate::output::sanitize(&error.to_string());
            format!("Listing the queries to look for it also failed ({error}). ")
        }
    }
}

/// A server's error code or status, marked unless it is the plain word such
/// a code should be, which holds no text to follow.
fn mark_code(code: String, id: &str) -> String {
    let plain = code.len() <= 100
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte));
    if plain {
        code
    } else {
        crate::output::mark_untrusted(&code, id)
    }
}

/// A failed or cancelled query has nothing more to give, but a status this
/// build does not know says nothing about the query, which may still run.
fn audit_query_ended_message(id: &str, status: &str, entra: &str) -> String {
    match status {
        "failed" | "cancelled" => format!(
            "audit query {id} ended with status {status:?}, so it has no records to read. Create a new query to try again"
        ),
        _ => format!(
            "audit query {id} reported status {status:?}, which this version of entra does not know. The query may still be running; read it again with '{entra} audit query get {id}' before creating another"
        ),
    }
}

fn protected_message(kind: ProtectedFailure, status: i32) -> String {
    match kind {
        ProtectedFailure::Cancelled => {
            "the Touch ID prompt for the audit credential was cancelled; nothing was read".into()
        }
        ProtectedFailure::NotFound => {
            "no audit credential is stored for this account; run 'entra auth login --audit'".into()
        }
        ProtectedFailure::MissingEntitlement => format!(
            "the keychain refused this copy of entra access to the audit credential (OSStatus {status}). Only the signed release build can use it; a locally built or re-signed copy cannot"
        ),
        ProtectedFailure::BiometryUnavailable => {
            "Touch ID is not available: it needs a Mac with a Touch ID sensor in reach, at least one enrolled finger, and no lockout. Unlock Touch ID with the login password, or use a Mac with a sensor".into()
        }
        ProtectedFailure::Refused => format!(
            "the keychain refused the audit credential (OSStatus {status}). It needs Touch ID in a logged-in desktop session on this Mac, not SSH. If the enrolled fingers changed, the credential is no longer readable; run 'entra auth login --audit'"
        ),
    }
}

/// What an account usually needs before Graph lets it use a delegated
/// permission, as a sentence with a trailing space. These are the roles
/// Microsoft documents as the usual least-privileged ones; a tenant may
/// arrange it otherwise, so each is offered as an example.
fn role_hint(scope: &str) -> &'static str {
    match scope.to_ascii_lowercase().as_str() {
        "group.readwrite.all" => {
            "To change a group, the account must own it or hold a role such as Groups Administrator. "
        }
        "user.readwrite.all"
        | "user.enabledisableaccount.all"
        | "user.revokesessions.all"
        | "user-passwordprofile.readwrite.all" => {
            "To change a person, the account needs a role such as User Administrator; to change an administrator's account, Privileged Authentication Administrator or Global Administrator. "
        }
        "user.invite.all" => {
            "To invite a guest, the account needs a role such as Guest Inviter, unless the tenant lets every member invite. "
        }
        "licenseassignment.readwrite.all" => {
            "To assign licences, the account needs a role such as License Administrator or User Administrator. "
        }
        "application.readwrite.all" => {
            "To change an application, the account must own it or hold a role such as Application Administrator or Cloud Application Administrator. "
        }
        "delegatedpermissiongrant.readwrite.all" => {
            "To grant delegated permissions for the whole tenant, the account needs a role such as Cloud Application Administrator. "
        }
        "approleassignment.readwrite.all" => {
            "To assign people to an application, the account needs a role such as Cloud Application Administrator; to grant an application permission of Microsoft Graph, Privileged Role Administrator. "
        }
        "rolemanagement.readwrite.directory" => {
            "To change who holds a directory role, the account must be a Privileged Role Administrator or Global Administrator. "
        }
        "userauthenticationmethod.read.all" => {
            "To read another person's sign-in methods, the account needs a role such as Authentication Administrator or Global Reader. Graph also refuses this for a short while after the person's account is created. "
        }
        "userauthenticationmethod.readwrite.all" => {
            "To change another person's sign-in methods, the account needs a role such as Authentication Administrator; for an administrator's methods, Privileged Authentication Administrator. Graph also refuses this for a short while after the person's account is created. "
        }
        "auditlog.read.all" => {
            "To read the logs, the account needs a role such as Reports Reader or Security Reader. "
        }
        "reports.read.all" | "reportsettings.read.all" => {
            "To read usage reports, the account needs a role such as Reports Reader. "
        }
        "policy.read.all" => {
            "To read sign-in policies, the account needs a role such as Security Reader or Global Reader. "
        }
        "groupmember.read.all"
        | "user.read.all"
        | "rolemanagement.read.directory"
        | "application.read.all"
        | "delegatedpermissiongrant.read.all"
        | "device.read.all"
        | "domain.read.all"
        | "licenseassignment.read.all" => {
            "To read this, the account needs a role such as Directory Readers or Global Reader, where the tenant restricts what members may read. "
        }
        _ => "",
    }
}

impl EntraError {
    /// A suggestion for the person reading a human error, kept out of the
    /// error's own text so JSON messages stay as they were. An address that
    /// matched no person may be a distribution list or other group, which
    /// `/users` never returns.
    pub fn human_hint(&self) -> Option<&'static str> {
        match self {
            Self::UserNotFound { key } if key.contains('@') => {
                Some("If it is a group or distribution list, try 'entra group get'.")
            }
            Self::Shared(source) => source.human_hint(),
            Self::Context { source, .. } => source.human_hint(),
            _ => None,
        }
    }

    /// This error with the text that came from outside, such as the names of
    /// the people a key matched and what Graph wrote, between untrusted
    /// markers. entra's own words, and the caller's key, stay outside them.
    /// It is for printing: read `metadata` from the original.
    pub fn with_untrusted_marked(self, id: &str) -> Self {
        let mark = |text: String| crate::output::mark_untrusted(&text, id);
        let inner = |source: Box<Self>| Box::new(source.with_untrusted_marked(id));
        match self {
            Self::AmbiguousUser { key, candidates } => Self::AmbiguousUser {
                key,
                candidates: candidates.into_iter().map(mark).collect(),
            },
            Self::AmbiguousGroup { key, candidates } => Self::AmbiguousGroup {
                key,
                candidates: candidates.into_iter().map(mark).collect(),
            },
            Self::InexactName { key, candidate } => Self::InexactName {
                key,
                candidate: mark(candidate),
            },
            Self::NotWritable { name, id, reason } => Self::NotWritable {
                name: mark(name),
                id,
                reason,
            },
            Self::Graph {
                status,
                code,
                message,
            } => Self::Graph {
                status,
                code: mark_code(code, id),
                message: mark(message),
            },
            Self::OAuth {
                status,
                operation,
                code,
                description,
            } => Self::OAuth {
                status,
                operation,
                code: mark_code(code, id),
                description: mark(description),
            },
            Self::Quoted {
                before,
                text,
                after,
            } => Self::Quoted {
                before,
                text: mark(text),
                after,
            },
            // A decoding error can quote the value it could not read.
            Self::Json(error) => Self::Message(format!(
                "JSON operation failed: {}",
                mark(error.to_string())
            )),
            Self::AuditQueryEnded {
                id: query,
                status,
                entra,
            } => Self::AuditQueryEnded {
                id: query,
                status: mark_code(status, id),
                entra,
            },
            // The reason is entra's own; the search's error can quote Graph.
            Self::AuditQueryOutcomeUnknown {
                name,
                reason,
                search_error,
                entra,
            } => Self::AuditQueryOutcomeUnknown {
                name,
                reason,
                search_error: search_error.map(inner),
                entra,
            },
            Self::Permission {
                action,
                required_scope,
                remedy,
                source,
            } => Self::Permission {
                action,
                required_scope,
                remedy,
                source: inner(source),
            },
            Self::AccountNotAllowed {
                action,
                held_scope,
                role,
                source,
            } => Self::AccountNotAllowed {
                action,
                held_scope,
                role,
                source: inner(source),
            },
            Self::SignInActivityRole { source } => Self::SignInActivityRole {
                source: inner(source),
            },
            Self::LicenceAccess { source } => Self::LicenceAccess {
                source: inner(source),
            },
            Self::PremiumLicence { action, source } => Self::PremiumLicence {
                action,
                source: inner(source),
            },
            Self::ReportsAccess { source } => Self::ReportsAccess {
                source: inner(source),
            },
            Self::ScopedAccess {
                action,
                scope,
                flag,
                roles,
                source,
            } => Self::ScopedAccess {
                action,
                scope,
                flag,
                roles,
                source: inner(source),
            },
            Self::Context { context, source } => Self::Context {
                context,
                source: inner(source),
            },
            // Still held elsewhere, it cannot be taken apart, so all of it
            // is marked.
            Self::Shared(source) => match std::sync::Arc::try_unwrap(source) {
                Ok(source) => source.with_untrusted_marked(id),
                Err(source) => Self::Message(mark(source.to_string())),
            },
            other => other,
        }
    }

    pub fn protected(status: i32) -> Self {
        Self::Protected {
            kind: ProtectedFailure::from_status(status),
            status,
        }
    }

    /// A message around text from outside entra; see `Quoted`.
    pub fn quoted(
        before: impl Into<String>,
        text: impl std::fmt::Display,
        after: impl Into<String>,
    ) -> Self {
        Self::Quoted {
            before: before.into(),
            text: text.to_string(),
            after: after.into(),
        }
    }

    pub fn message(value: impl Into<String>) -> Self {
        Self::Message(value.into())
    }

    pub fn context(self, context: impl Into<String>) -> Self {
        Self::Context {
            context: context.into(),
            source: Box::new(self),
        }
    }

    pub fn permission(self, action: impl Into<String>) -> Self {
        self.permission_with_scope(
            action,
            "User.Read.All",
            "Have an administrator grant it, then run 'entra auth refresh --directory' (or sign in again with 'entra auth login --directory')",
        )
    }

    /// Rewords a refusal for the scopes the sign-in was granted. A
    /// `Permission` error says the token lacks a permission; when `granted`
    /// shows that the token holds it, the account's own right is what is
    /// missing, and the error says that instead. `granted` is the token's
    /// space-separated scope string; empty means it was not reported, and
    /// nothing changes.
    pub fn for_granted_scopes(self, granted: &str) -> Self {
        let holds = |scope: &str| {
            granted.split_whitespace().any(|held| {
                held.rsplit('/')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(scope))
            })
        };
        match self {
            Self::Permission {
                action,
                required_scope,
                source,
                ..
            } if holds(&required_scope) => Self::AccountNotAllowed {
                action,
                role: role_hint(&required_scope),
                held_scope: required_scope,
                source,
            },
            Self::Context { context, source } => Self::Context {
                context,
                source: Box::new(source.for_granted_scopes(granted)),
            },
            other => other,
        }
    }

    pub fn permission_with_scope(
        self,
        action: impl Into<String>,
        required_scope: impl Into<String>,
        remedy: impl Into<String>,
    ) -> Self {
        Self::Permission {
            action: action.into(),
            required_scope: required_scope.into(),
            remedy: remedy.into(),
            source: Box::new(self),
        }
    }

    /// Whether Graph refused a request whose needed permission is known.
    /// Beside the codes of `is_permission`, the sign-in method routes answer
    /// 403 `accessDenied` and the log routes name an unsupported role. The
    /// bare `accessDenied` says too little to be a permission refusal where
    /// the caller cannot say which permission is needed.
    pub fn is_access_refusal(&self) -> bool {
        let (code, status) = self.metadata();
        self.is_authorization_failure()
            || (status == 403 && code.eq_ignore_ascii_case("accessDenied"))
    }

    /// Names what a refused request needs. Graph sends the unsupported-role
    /// code only when the token holds the permission, so that one blames the
    /// account at once; the rest wait for `for_granted_scopes`.
    pub fn access_refused(self, action: &str, scope: &str, remedy: &str) -> Self {
        if self.is_sign_in_activity_role_refusal() {
            Self::AccountNotAllowed {
                action: action.to_owned(),
                held_scope: scope.to_owned(),
                role: role_hint(scope),
                source: Box::new(self),
            }
        } else {
            self.permission_with_scope(action, scope, remedy)
        }
    }

    pub fn licence_access(self) -> Self {
        Self::LicenceAccess {
            source: Box::new(self),
        }
    }

    /// A refusal that names the tenant's missing Entra ID P1 or P2 licence.
    pub fn premium_licence(self, action: &'static str) -> Self {
        Self::PremiumLicence {
            action,
            source: Box::new(self),
        }
    }

    pub fn reports_access(self) -> Self {
        Self::ReportsAccess {
            source: Box::new(self),
        }
    }

    /// A refusal from a route where Graph does not say whether the token's
    /// permission or the account's role was missing.
    pub fn scoped_access(
        self,
        action: &'static str,
        scope: &'static str,
        flag: &'static str,
        roles: &'static str,
    ) -> Self {
        Self::ScopedAccess {
            action,
            scope,
            flag,
            roles,
            source: Box::new(self),
        }
    }

    pub fn sign_in_activity_role(self) -> Self {
        Self::SignInActivityRole {
            source: Box::new(self),
        }
    }

    pub fn is_not_found(&self) -> bool {
        match self {
            Self::UserNotFound { .. } | Self::GroupNotFound { .. } => true,
            Self::Graph { status, code, .. } => {
                *status == 404
                    || code.eq_ignore_ascii_case("Request_ResourceNotFound")
                    || code.eq_ignore_ascii_case("ResourceNotFound")
            }
            Self::Shared(source) => source.is_not_found(),
            Self::Context { source, .. }
            | Self::Permission { source, .. }
            | Self::AccountNotAllowed { source, .. }
            | Self::SignInActivityRole { source }
            | Self::LicenceAccess { source }
            | Self::ReportsAccess { source }
            | Self::ScopedAccess { source, .. } => source.is_not_found(),
            _ => false,
        }
    }

    pub fn is_permission(&self) -> bool {
        match self {
            Self::Permission { .. }
            | Self::AccountNotAllowed { .. }
            | Self::ReportsAccess { .. }
            | Self::ScopedAccess { .. }
            | Self::MissingScopes { .. } => true,
            // Graph names a missing delegated permission either way, the second
            // seen on property reads such as signInActivity.
            // Graph sends the second with 401 as well as 403, so the code
            // decides and the status does not.
            Self::Graph { code, .. } => {
                code.eq_ignore_ascii_case("Authorization_RequestDenied")
                    || code.eq_ignore_ascii_case("Authentication_MSGraphPermissionMissing")
            }
            Self::Shared(source) => source.is_permission(),
            Self::Context { source, .. }
            | Self::SignInActivityRole { source }
            | Self::LicenceAccess { source } => source.is_permission(),
            _ => false,
        }
    }

    /// Whether Graph refused because the tenant has no Entra ID P1 or P2
    /// licence. It is not a permission refusal: no other account in the
    /// tenant would be answered differently.
    pub fn is_premium_licence_refusal(&self) -> bool {
        match self {
            Self::PremiumLicence { .. } => true,
            Self::Graph { code, .. } => {
                code.eq_ignore_ascii_case("Authentication_RequestFromNonPremiumTenantOrB2CTenant")
            }
            Self::Shared(source) => source.is_premium_licence_refusal(),
            Self::Context { source, .. } => source.is_premium_licence_refusal(),
            _ => false,
        }
    }

    pub fn is_sign_in_activity_role_refusal(&self) -> bool {
        match self {
            Self::Graph { code, .. } => {
                code.eq_ignore_ascii_case("Authentication_RequestFromUnsupportedUserRole")
            }
            Self::Shared(source) => source.is_sign_in_activity_role_refusal(),
            Self::Context { source, .. }
            | Self::Permission { source, .. }
            | Self::AccountNotAllowed { source, .. }
            | Self::SignInActivityRole { source }
            | Self::LicenceAccess { source }
            | Self::ReportsAccess { source }
            | Self::ScopedAccess { source, .. } => source.is_sign_in_activity_role_refusal(),
            _ => false,
        }
    }

    pub fn is_credential_lock_busy(&self) -> bool {
        match self {
            Self::CredentialLockBusy { .. } => true,
            Self::Shared(source) => source.is_credential_lock_busy(),
            Self::Context { source, .. } => source.is_credential_lock_busy(),
            _ => false,
        }
    }

    /// Whether the credential lock could not be taken, because it was busy
    /// or because its file could not be found, opened or locked. None of
    /// these says anything about which account a caller meant.
    pub fn is_credential_lock_error(&self) -> bool {
        match self {
            Self::CredentialLockBusy { .. } | Self::CredentialLockFailed { .. } => true,
            Self::Shared(source) => source.is_credential_lock_error(),
            Self::Context { source, .. } => source.is_credential_lock_error(),
            _ => false,
        }
    }

    pub fn is_authorization_failure(&self) -> bool {
        self.is_permission() || self.is_sign_in_activity_role_refusal()
    }

    pub fn is_consent_required(&self) -> bool {
        match self {
            Self::OAuth {
                code, description, ..
            } => {
                code.eq_ignore_ascii_case("consent_required") || description.contains("AADSTS65001")
            }
            Self::Shared(source) => source.is_consent_required(),
            Self::Context { source, .. } => source.is_consent_required(),
            _ => false,
        }
    }

    pub fn metadata(&self) -> (&str, u16) {
        match self {
            Self::UserNotFound { .. } | Self::GroupNotFound { .. } => ("ResourceNotFound", 404),
            Self::AmbiguousUser { .. } => ("AmbiguousUser", 0),
            Self::AmbiguousGroup { .. } => ("AmbiguousGroup", 0),
            Self::InexactName { .. } => ("InexactNameMatch", 0),
            Self::InvalidKey { .. } => ("InvalidKey", 0),
            Self::MissingScopes { .. } => ("MissingScopes", 0),
            Self::CredentialLockBusy { .. } => ("CredentialLockBusy", 0),
            Self::CredentialLockFailed { .. } => ("CredentialLockFailed", 0),
            Self::AuditScopeRefused { .. } => ("AuditScopeRefused", 0),
            Self::AuditClientConflict { .. } => ("AuditClientConflict", 0),
            Self::AuditScopeInEverydayToken { .. } => ("AuditScopeInEverydayToken", 0),
            Self::AuditNeedsEverydaySignIn { .. } => ("AuditNeedsEverydaySignIn", 0),
            Self::AuditAccountMismatch { .. } => ("AuditAccountMismatch", 0),
            Self::ProtectedStoreUnavailable { .. } => ("ProtectedStoreUnavailable", 0),
            Self::WriteRefused { .. } => ("WriteRefused", 0),
            Self::NotWritable { .. } => ("NotWritable", 0),
            Self::WriteOutcomeUnknown { .. } => ("WriteOutcomeUnknown", 0),
            Self::AuditQueryOutcomeUnknown { .. } => ("AuditQueryOutcomeUnknown", 0),
            Self::AuditQueryEnded { status, .. } => match status.as_str() {
                "failed" => ("AuditQueryFailed", 0),
                "cancelled" => ("AuditQueryCancelled", 0),
                _ => ("AuditQueryStatusUnknown", 0),
            },
            Self::AuditQueryWaitTimeout { .. } => ("AuditQueryWaitTimeout", 0),
            Self::AuditQueryNotFinished { .. } => ("AuditQueryNotFinished", 0),
            Self::AuditRecordsTooLarge { .. } => ("AuditRecordsTooLarge", 0),
            Self::Protected { kind, .. } => (kind.code(), 0),
            Self::Graph { status, code, .. } => {
                if code.eq_ignore_ascii_case("Request_ResourceNotFound") {
                    ("ResourceNotFound", *status)
                } else {
                    (code.as_str(), *status)
                }
            }
            Self::OAuth { status, code, .. } => (code.as_str(), *status),
            // Keep the code and status Graph sent; only a refusal entra found
            // itself, such as group names stripped from a response, has none.
            Self::Permission { source, .. } | Self::AccountNotAllowed { source, .. } => {
                match source.metadata() {
                    (_, 0) => ("Authorization_RequestDenied", 403),
                    graph => graph,
                }
            }
            Self::SignInActivityRole { source }
            | Self::LicenceAccess { source }
            | Self::PremiumLicence { source, .. }
            | Self::ReportsAccess { source } => source.metadata(),
            Self::ScopedAccess { source, .. } => match source.metadata() {
                (_, 0) => ("Authorization_RequestDenied", 403),
                graph => graph,
            },
            Self::Shared(source) => source.metadata(),
            Self::Context { source, .. } => source.metadata(),
            _ => ("CommandFailed", 0),
        }
    }

    pub fn from_graph(status: u16, body: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Envelope {
            error: GraphBody,
        }
        #[derive(Deserialize)]
        struct GraphBody {
            code: String,
            #[serde(default)]
            message: String,
        }

        if let Ok(parsed) = serde_json::from_slice::<Envelope>(body) {
            return Self::Graph {
                status,
                code: parsed.error.code,
                message: parsed.error.message,
            };
        }
        let text = String::from_utf8_lossy(body).trim().to_owned();
        Self::Graph {
            status,
            code: format!("HTTP_{status}"),
            message: text,
        }
    }
}

impl From<&str> for EntraError {
    fn from(value: &str) -> Self {
        Self::Message(value.to_owned())
    }
}

impl From<String> for EntraError {
    fn from(value: String) -> Self {
        Self::Message(value)
    }
}

pub type Result<T> = std::result::Result<T, EntraError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_not_found_has_stable_machine_metadata() {
        let error = EntraError::from_graph(
            404,
            br#"{"error":{"code":"Request_ResourceNotFound","message":"ambiguous prose"}}"#,
        );
        assert!(error.is_not_found());
        assert_eq!(error.metadata(), ("ResourceNotFound", 404));
    }

    #[test]
    fn ambiguous_user_has_its_own_code_and_is_not_a_miss() {
        let error = EntraError::AmbiguousUser {
            key: "Smith".into(),
            candidates: vec![
                "A Smith <a@example.test>".into(),
                "B Smith <b@example.test>".into(),
            ],
        };
        assert!(!error.is_not_found());
        assert!(!error.is_authorization_failure());
        assert_eq!(error.metadata(), ("AmbiguousUser", 0));
        let message = error.to_string();
        assert!(
            message.contains("A Smith <a@example.test>; B Smith"),
            "{message}"
        );
    }

    #[test]
    fn a_busy_credential_lock_is_recognised_through_context() {
        let error = EntraError::CredentialLockBusy {
            path: "credentials.lock".into(),
            seconds: 10,
        }
        .context("loading the stored token");
        assert!(error.is_credential_lock_busy());
        assert!(!error.is_authorization_failure());
        assert_eq!(error.metadata(), ("CredentialLockBusy", 0));
        assert!(!EntraError::message("credential lock").is_credential_lock_busy());
        assert!(error.is_credential_lock_error());
        let failed = EntraError::CredentialLockFailed {
            action: "open",
            path: "credentials.lock".into(),
            source: std::io::Error::other("denied"),
        }
        .context("loading the stored token");
        assert!(failed.is_credential_lock_error() && !failed.is_credential_lock_busy());
        assert_eq!(failed.metadata(), ("CredentialLockFailed", 0));
    }

    #[test]
    fn inexact_name_has_its_own_code_and_is_not_a_miss() {
        let error = EntraError::InexactName {
            key: "Sam".into(),
            candidate: "Samantha Jones <sj@example.test>".into(),
        };
        assert!(!error.is_not_found());
        assert!(!error.is_authorization_failure());
        assert_eq!(error.metadata(), ("InexactNameMatch", 0));
    }

    #[test]
    fn a_shared_failure_keeps_its_type_code_and_status() {
        let shared = |error: EntraError| EntraError::Shared(std::sync::Arc::new(error));
        let busy = shared(EntraError::CredentialLockBusy {
            path: "credentials.lock".into(),
            seconds: 5,
        })
        .context("refreshing");
        assert!(busy.is_credential_lock_error() && busy.is_credential_lock_busy());
        let refused = shared(EntraError::OAuth {
            status: 400,
            operation: "token refresh failed".into(),
            code: "invalid_grant".into(),
            description: "revoked".into(),
        });
        assert_eq!(refused.metadata(), ("invalid_grant", 400));
        assert!(refused.to_string().contains("revoked"));
        let denied = shared(EntraError::Graph {
            status: 403,
            code: "Authorization_RequestDenied".into(),
            message: String::new(),
        });
        assert!(denied.is_permission() && !denied.is_not_found());
    }

    #[test]
    fn permission_classification_does_not_parse_unrelated_messages() {
        let error = EntraError::Graph {
            status: 403,
            code: "Authorization_RequestDenied".into(),
            message: String::new(),
        };
        assert!(error.is_permission());
        assert!(!EntraError::message("connection refused").is_permission());
    }

    // Account fallback switches identity on a permission refusal, so only the
    // typed Graph code may trigger it, never Microsoft's wording.
    #[test]
    fn permission_classification_ignores_graph_prose() {
        let error = EntraError::Graph {
            status: 403,
            code: "Forbidden".into(),
            message: "Insufficient privileges to complete the operation.".into(),
        };
        assert!(!error.is_permission());
    }

    // Seen live on a tenant with Microsoft 365 Business Basic only: the MFA
    // registration report and signInActivity both answer 403 with this code.
    fn refused(scope: &str) -> EntraError {
        EntraError::Graph {
            status: 403,
            code: "Authorization_RequestDenied".into(),
            message: "Insufficient privileges to complete the operation.".into(),
        }
        .permission_with_scope(
            "change groups",
            scope,
            "Run 'entra auth refresh --groups-write'",
        )
    }

    #[test]
    fn a_refusal_with_the_permission_held_blames_the_account_and_not_consent() {
        // Graph answers the same 403 whether the sign-in lacks the
        // permission or the account lacks the right to use it. The granted
        // scopes tell the two apart.
        let granted = "openid profile https://graph.microsoft.com/group.readwrite.all User.Read";
        let error = refused("Group.ReadWrite.All").for_granted_scopes(granted);
        let message = error.to_string();
        assert!(
            message.contains("already holds delegated Group.ReadWrite.All"),
            "{message}"
        );
        assert!(message.contains("Groups Administrator"), "{message}");
        assert!(!message.contains("administrator consent"), "{message}");
        assert!(!message.contains("auth refresh"), "{message}");
        // It stays a permission refusal with Graph's code and status.
        assert!(error.is_permission() && error.is_authorization_failure());
        assert_eq!(error.metadata(), ("Authorization_RequestDenied", 403));

        // Inside a context, as the commands return it.
        let wrapped = refused("Group.ReadWrite.All")
            .context("refused for the selected account")
            .for_granted_scopes(granted);
        assert!(wrapped.to_string().contains("already holds"));

        // The permission is missing, or the token did not say what it
        // holds: the consent wording stays.
        for granted in ["openid User.Read GroupMember.Read.All", ""] {
            let message = refused("Group.ReadWrite.All")
                .for_granted_scopes(granted)
                .to_string();
            assert!(message.contains("administrator consent"), "{message}");
            assert!(message.contains("auth refresh --groups-write"), "{message}");
        }
        // A permission this tool has no role to suggest for still says
        // which half is missing.
        let unknown = refused("Other.Read.All").for_granted_scopes("Other.Read.All");
        assert!(unknown
            .to_string()
            .contains("Ask an administrator for that"));
    }

    #[test]
    fn a_bare_access_denied_is_a_refusal_only_where_the_permission_is_known() {
        let graph = |status, code: &str| EntraError::Graph {
            status,
            code: code.into(),
            message: "Request Authorization failed".into(),
        };
        let denied = graph(403, "accessDenied");
        assert!(denied.is_access_refusal() && !denied.is_permission());
        assert!(!graph(404, "accessDenied").is_access_refusal());
        assert!(!graph(403, "Forbidden").is_access_refusal());

        let scope = "UserAuthenticationMethod.Read.All";
        let refused =
            || graph(403, "accessDenied").access_refused("read methods", scope, "Run 'the remedy'");
        let missing = refused().for_granted_scopes("User.Read.All").to_string();
        assert!(
            missing.contains(scope) && missing.contains("the remedy"),
            "{missing}"
        );
        let held = refused().for_granted_scopes(scope);
        assert_eq!(held.metadata(), ("accessDenied", 403));
        let held = held.to_string();
        assert!(held.contains("already holds"), "{held}");
        assert!(held.contains("Authentication Administrator"), "{held}");
        assert!(
            held.contains("after the person's account is created"),
            "{held}"
        );
    }

    #[test]
    fn missing_premium_licence_is_not_a_permission_refusal() {
        let error = EntraError::Graph {
            status: 403,
            code: "Authentication_RequestFromNonPremiumTenantOrB2CTenant".into(),
            message: "localized or changing prose".into(),
        };
        assert!(error.is_premium_licence_refusal());
        assert!(!error.is_permission() && !error.is_authorization_failure());
        let wrapped = error.premium_licence("read the MFA registration report");
        assert!(wrapped.is_premium_licence_refusal());
        assert!(!wrapped.is_authorization_failure() && !wrapped.is_not_found());
        assert_eq!(
            wrapped.metadata(),
            ("Authentication_RequestFromNonPremiumTenantOrB2CTenant", 403)
        );
        let text = wrapped.to_string();
        assert!(text.contains("P1 or P2 licence") && !text.contains("--account"));
    }

    #[test]
    fn unsupported_sign_in_role_is_classified_by_graph_code() {
        let error = EntraError::Graph {
            status: 403,
            code: "Authentication_RequestFromUnsupportedUserRole".into(),
            message: "localized or changing prose".into(),
        };
        assert!(error.is_sign_in_activity_role_refusal());
        assert!(error.is_authorization_failure());
        let explained = error.sign_in_activity_role();
        assert!(explained.to_string().contains("Reports Reader"));
        assert_eq!(
            explained.metadata(),
            ("Authentication_RequestFromUnsupportedUserRole", 403)
        );
    }

    #[test]
    fn a_permission_error_keeps_the_code_and_status_graph_sent() {
        let missing = EntraError::from_graph(
            401,
            br#"{"error":{"code":"Authentication_MSGraphPermissionMissing","message":"missing"}}"#,
        )
        .permission("read the user");
        assert!(missing.is_permission());
        assert_eq!(
            missing.metadata(),
            ("Authentication_MSGraphPermissionMissing", 401)
        );

        let denied = EntraError::from_graph(
            403,
            br#"{"error":{"code":"Authorization_RequestDenied","message":"denied"}}"#,
        )
        .permission("read the user");
        assert_eq!(denied.metadata(), ("Authorization_RequestDenied", 403));

        let found_by_entra = EntraError::message("Graph returned groups without their names")
            .permission("read groups");
        assert_eq!(
            found_by_entra.metadata(),
            ("Authorization_RequestDenied", 403)
        );
    }

    #[test]
    fn an_address_that_matches_no_person_points_at_the_group_commands() {
        let address = EntraError::UserNotFound {
            key: "list@example.test".into(),
        };
        assert!(address.human_hint().unwrap().contains("entra group get"));
        assert!(!address.to_string().contains("entra group"));
        let wrapped = EntraError::UserNotFound {
            key: "list@example.test".into(),
        }
        .context("reading the manager");
        assert!(wrapped.human_hint().is_some());
        let name = EntraError::UserNotFound { key: "Sam".into() };
        assert!(name.human_hint().is_none());
    }
}
