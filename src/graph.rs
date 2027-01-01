use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::sleep;
use uuid::Uuid;

use crate::error::{EntraError, Result};
use crate::model::{
    AuditQuery, DirectoryObject, GraphGroup, Group, ManagedUser, Page, ReportSettings,
    SubscribedSku, User,
};
use crate::output::sanitize;

pub const GRAPH_V1: &str = "https://graph.microsoft.com/v1.0/";
const MAX_QUERY_LENGTH: usize = 256;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ATTEMPTS: usize = 3;
const MAX_PAGES: usize = 1_000;
const DECODE_FAILURE: &str = "decoding Graph response";
// Graph's page ceilings for a user collection, which is lower when the query
// selects signInActivity. An expanded relationship draws smaller pages still,
// which Graph imposes on its own.
const LIST_PAGE_SIZE: &str = "999";
const SIGN_IN_ACTIVITY_PAGE_SIZE: &str = "500";
const MANAGER_EXPANSION: &str = "manager($select=id,displayName,userPrincipalName,accountEnabled)";
const SKU_FIELDS: &str = "skuId,skuPartNumber,consumedUnits,prepaidUnits";
const BETA_FROM_V1: &str = "../beta/";
const REGISTRATION_DETAILS: &str = "userRegistrationDetails";
const COMPANY_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "userPrincipalName",
    "companyName",
    "department",
];
// How many of the people an ambiguous name matched its error lists.
const NAME_MATCH_LIMIT: usize = 5;
/// How many name matches are read before choosing among them. A choice needs
/// every match, so one more is fetched, and a result that fills it is never
/// chosen from.
const NAME_CHOICE_LIMIT: usize = 25;

/// Whether `key` can only be a person's name. Graph's `/users/{key}` route
/// accepts an object id or a sign-in name, and every sign-in name contains
/// `@`, so any other key would always miss there.
pub fn is_name_key(key: &str) -> bool {
    !key.contains('@') && Uuid::parse_str(key).is_err()
}

/// What kind of principal holds a directory role assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKind {
    /// A role-assignable group, which holds the role for its members.
    Group,
    /// A user, service principal or other object, holding it directly.
    Other,
    /// Graph reported no type, or only the base directoryObject type.
    Unreported,
}

/// How a name lookup matched its one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameMatch {
    /// The key equals the person's display name or surname, ignoring case.
    Exact,
    /// The person's display name or surname only starts with the key.
    Prefix,
}

/// The one person a name lookup found, and how the name matched them.
#[derive(Debug, Clone)]
pub struct NamedUser {
    pub user: User,
    pub matched: NameMatch,
    /// The other people the name matched, set aside by `choose_named`.
    pub set_aside: Vec<String>,
}

/// Picks one of several people a name matched, or none; `found` must hold
/// every match. First an administrator account named after another match,
/// such as "Alex Smith Admin" beside "Alex Smith", is set aside, unless its
/// surname is "Admin", which makes it a person. If one match is left, it is
/// chosen; otherwise a single exact display name among the rest. A surname
/// alone never chooses, because "Lee" can be one person's surname and
/// another's first name.
/// Anything else is left ambiguous.
fn choose_named(key: &str, found: &[User]) -> Option<usize> {
    let lowered: Vec<String> = found
        .iter()
        .map(|user| user.display_name.trim().to_lowercase())
        .collect();
    let is_admin_twin = |index: usize| {
        !found[index].surname.trim().eq_ignore_ascii_case("admin")
            && lowered[index]
                .strip_suffix(" admin")
                .is_some_and(|base| lowered.iter().any(|name| name == base))
    };
    let rest: Vec<usize> = (0..found.len())
        .filter(|&index| !is_admin_twin(index))
        .collect();
    if let [only] = rest[..] {
        return Some(only);
    }
    let exact: Vec<usize> = rest
        .into_iter()
        .filter(|&index| {
            found[index]
                .display_name
                .trim()
                .eq_ignore_ascii_case(key.trim())
        })
        .collect();
    match exact[..] {
        [only] => Some(only),
        _ => None,
    }
}

/// The clause a name-match warning or notice adds when other matches were
/// set aside, or an empty string. The labels are already sanitised.
pub fn set_aside_clause(set_aside: &[String]) -> String {
    if set_aside.is_empty() {
        String::new()
    } else {
        format!(", setting aside {}", set_aside.join(", "))
    }
}

/// A person as `Name <sign-in name>`, sanitised because it ends up in error
/// messages that reach both the terminal and JSON. A guest and a disabled
/// account are marked, because a name can match one beside a colleague who
/// was meant. Without `accountEnabled` in the answer nothing is claimed.
pub fn person_label(user: &User) -> String {
    let state = match (is_guest(user), user.account_enabled == Some(false)) {
        (true, true) => " (guest, disabled)",
        (true, false) => " (guest)",
        (false, true) => " (disabled)",
        (false, false) => "",
    };
    format!(
        "{} <{}>{state}",
        sanitize(&user.display_name),
        sanitize(&user.user_principal_name),
    )
}

/// Whether a person is a guest in this directory. `userType` decides; when
/// Graph does not give it, the `#EXT#` in a guest's sign-in name does.
fn is_guest(user: &User) -> bool {
    if user.user_type.is_empty() {
        user.user_principal_name
            .to_ascii_uppercase()
            .contains("#EXT#")
    } else {
        user.user_type.eq_ignore_ascii_case("guest")
    }
}

fn name_match(key: &str, user: &User) -> NameMatch {
    let key = key.trim().to_lowercase();
    let exact = [&user.display_name, &user.surname]
        .iter()
        .any(|name| name.trim().to_lowercase() == key);
    if exact {
        NameMatch::Exact
    } else {
        NameMatch::Prefix
    }
}

pub const PROFILE_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "givenName",
    "surname",
    "mail",
    "userPrincipalName",
    "jobTitle",
    "department",
    "companyName",
    "officeLocation",
    "employeeId",
    "employeeType",
    "accountEnabled",
    "createdDateTime",
    "proxyAddresses",
    "otherMails",
    "mailNickname",
    "onPremisesSamAccountName",
    "usageLocation",
];

/// What is read of a deleted group. `@odata.type` comes with it unasked,
/// and tells a group from another deleted object. Seen live: Graph returns
/// `securityEnabled` as false for a deleted security group, so a deleted
/// group's kind cannot be told from these and is not shown.
const DELETED_GROUP_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "description",
    "mail",
    "mailEnabled",
    "securityEnabled",
    "groupTypes",
    "onPremisesSyncEnabled",
    "createdDateTime",
    "deletedDateTime",
];

const GROUP_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "mail",
    "mailEnabled",
    "securityEnabled",
    "groupTypes",
    "onPremisesSyncEnabled",
];

/// The properties `group get` and `group search` read: the classifying
/// fields plus the group's description, addresses and on-premises name.
const GROUP_RECORD_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "description",
    "mail",
    "mailEnabled",
    "securityEnabled",
    "groupTypes",
    "onPremisesSyncEnabled",
    "onPremisesSamAccountName",
    "proxyAddresses",
    "createdDateTime",
];

/// The largest `$top` Graph accepts for a directory collection page.
const MAX_PAGE_SIZE: usize = 999;

/// How many of a group's owners or members `group list` reads to tell
/// enabled people from disabled ones. The count beside them is exact.
pub const RELATION_SAMPLE: usize = 100;

/// One page of a list read with `$count=true`.
#[derive(Deserialize)]
struct CountedPage<T> {
    #[serde(rename = "@odata.count", default)]
    count: Option<usize>,
    /// Absent in an answer that is not a list at all.
    #[serde(default = "Option::default")]
    value: Option<Vec<T>>,
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
}

/// The properties read for a group's members and owners. Graph fills those
/// each object type has and leaves the rest out.
const MEMBER_FIELDS: &[&str] = &[
    "id",
    "displayName",
    "mail",
    "userPrincipalName",
    "accountEnabled",
    "userType",
];

/// Names the permission a refused group read needs. `GroupMember.Read.All`
/// is the least-privileged delegated permission Graph documents for reading
/// a group, its members and its owners.
pub(crate) fn group_read_permission(error: EntraError, action: &str) -> EntraError {
    error.permission_with_scope(
        action,
        "GroupMember.Read.All",
        "Have an administrator grant it, then run 'entra auth refresh --groups' (or sign in again with 'entra auth login --directory --groups')",
    )
}

fn group_read_error(error: EntraError, key: &str, action: &str) -> EntraError {
    if error.is_permission() {
        group_read_permission(error, action)
    } else if error.is_not_found() {
        EntraError::GroupNotFound {
            key: key.to_owned(),
        }
    } else {
        error.context(format!("trying to {action} for {key:?}"))
    }
}

fn group_permission(error: EntraError) -> EntraError {
    error.permission_with_scope(
        "read group memberships",
        "GroupMember.Read.All",
        "Have an administrator grant it, then run 'entra auth refresh --groups' (or sign in again with 'entra auth login --directory --groups')",
    )
}

fn membership_error(error: EntraError, key: &str) -> EntraError {
    if error.is_permission() {
        group_permission(error)
    } else if error.is_not_found() {
        EntraError::UserNotFound {
            key: key.to_owned(),
        }
    } else {
        error.context(format!("reading group memberships for {key:?}"))
    }
}

#[derive(Clone)]
pub struct GraphClient {
    http: reqwest::Client,
    token: Arc<tokio::sync::Mutex<TokenState>>,
    refresher: Option<TokenRefresher>,
    base_url: Url,
    timeout: Duration,
    verbose: bool,
    progress: Option<ProgressSink>,
    /// The scopes the access token was granted, as the token response
    /// reported them; empty when it did not.
    granted: String,
    /// The application (client) id the sign-in was made through; empty
    /// when the caller did not say.
    client_id: String,
    /// The application the access token itself names, when it could be
    /// read; empty otherwise. It can differ from `client_id` when another
    /// configuration directory signed the same account in through another
    /// registration, because the credential store is shared.
    token_client_id: String,
}

/// What became of the one request that creates an audit query. It is sent
/// once and never repeated, because a repeat could create a second query.
#[derive(Debug)]
pub enum CreateOutcome {
    Created(Box<AuditQuery>),
    /// The connection could not be made, so nothing was sent.
    NotSent(EntraError),
    /// Graph answered with a 4xx status, 429 included, so nothing was created.
    Refused {
        error: EntraError,
        retry_after: Option<Duration>,
    },
    /// The request may have reached Graph, but no usable answer came back:
    /// no answer, a timeout, a 5xx status or an unreadable 2xx body.
    Unknown {
        reason: String,
    },
}

/// What became of the one request that changes the directory. It is sent
/// once and never repeated.
#[derive(Debug)]
pub enum WriteOutcome {
    /// Graph answered with a 2xx status. Holds the JSON it answered with,
    /// or null when the answer was empty or could not be read: the change
    /// was made either way.
    Done(Value),
    /// The connection could not be made, so nothing was sent.
    NotSent(EntraError),
    /// Graph answered with a 4xx status, 429 included, so nothing changed.
    Refused(EntraError),
    /// The request may have reached Graph, but no usable answer came back:
    /// no answer, a timeout or a 5xx status.
    Unknown { reason: String },
}

/// What a read needs, for the error when Graph refuses it.
#[derive(Debug, Clone, Copy)]
pub struct Access {
    /// What was attempted, to complete "not permitted to".
    pub action: &'static str,
    pub scope: &'static str,
    pub remedy: &'static str,
}

impl Access {
    fn explain(self, error: EntraError) -> EntraError {
        if error.is_premium_licence_refusal() {
            error.premium_licence(self.action)
        } else if error.is_access_refusal() {
            error.access_refused(self.action, self.scope, self.remedy)
        } else if error.is_not_found() {
            error
        } else {
            error.context(format!("could not {}", self.action))
        }
    }
}

/// An id that Graph gave an object and that is not a UUID, such as a role
/// assignment's. It may be one path segment of letters, digits and the
/// characters of base64url, and nothing else.
pub(crate) fn opaque_id(id: &str) -> Result<&str> {
    let fits = !id.is_empty()
        && id.len() <= 256
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_=".contains(c));
    if fits {
        Ok(id)
    } else {
        Err(EntraError::message(
            "the id is not one Microsoft Graph would have given; nothing was sent",
        ))
    }
}

/// The method a change to the directory is sent with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Delete,
    Post,
    Patch,
    Put,
}

impl Verb {
    fn name(self) -> &'static str {
        match self {
            Self::Delete => "DELETE",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Put => "PUT",
        }
    }
}

/// The two relationships of a group that the `group add-` and
/// `group remove-` commands put an object into or take one out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupReference {
    Members,
    Owners,
}

impl GroupReference {
    pub fn segment(self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Owners => "owners",
        }
    }
}

/// Returns a fresh access token to replace the one given, which Graph
/// refused with 401.
pub type TokenRefresher = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send>>
        + Send
        + Sync,
>;

/// The access token every clone of a client shares, and whether it has
/// already been replaced after a 401. One replacement is allowed for the
/// life of a client, so a token Graph keeps refusing cannot loop.
struct TokenState {
    access_token: String,
    replaced: bool,
    /// Why the one replacement failed, for requests that were waiting on it.
    refresh_failure: Option<Arc<EntraError>>,
}

/// How far a long read has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Records read so far from a list whose length Graph does not say.
    Records(usize),
    /// Items finished out of a known number, each with requests of its own.
    Items {
        done: usize,
        total: usize,
        /// What is counted, in the plural.
        noun: &'static str,
        /// Records read so far for the item in hand, when that read spans
        /// several pages.
        records: Option<usize>,
    },
}

/// Receives the progress of a read that spans several pages or several
/// items, and `None` once that read ends, whether it succeeded or failed.
/// A read of one page or one item reports nothing.
pub type ProgressSink = Arc<dyn Fn(Option<Progress>) + Send + Sync>;

/// Reports a paged read's progress and, when dropped, its end, so the sink
/// hears the end on every return path, including errors.
struct PageProgress<'a> {
    sink: Option<&'a ProgressSink>,
    reported: bool,
}

impl PageProgress<'_> {
    fn report(&mut self, count: usize) {
        if let Some(sink) = self.sink {
            sink(Some(Progress::Records(count)));
            self.reported = true;
        }
    }
}

impl PageProgress<'_> {
    fn end(&mut self) {
        if let (Some(sink), true) = (self.sink, self.reported) {
            sink(None);
            self.reported = false;
        }
    }
}

impl Drop for PageProgress<'_> {
    fn drop(&mut self) {
        self.end();
    }
}

/// Reports how many of a known number of items are finished and, when
/// dropped, the end. Get one from `GraphClient::count_items`.
pub struct ItemProgress {
    sink: Option<ProgressSink>,
    done: Arc<AtomicUsize>,
    total: usize,
    noun: &'static str,
}

impl ItemProgress {
    /// Counts one more item as finished.
    pub fn advance(&mut self) {
        self.done.fetch_add(1, Ordering::Relaxed);
        self.show();
    }

    /// Takes the progress line away until the next `advance`, so that
    /// something else can be written to standard error.
    pub fn hide(&self) {
        if let Some(sink) = &self.sink {
            sink(None);
        }
    }

    fn show(&self) {
        if let Some(sink) = &self.sink {
            sink(Some(Progress::Items {
                done: self.done.load(Ordering::Relaxed),
                total: self.total,
                noun: self.noun,
                records: None,
            }));
        }
    }

    /// The sink for the reads of the items being counted. It adds their
    /// records to this count's line, and nothing else: a count within a
    /// count does not show.
    fn records_sink(&self) -> Option<ProgressSink> {
        let sink = self.sink.clone()?;
        let (done, total, noun) = (Arc::clone(&self.done), self.total, self.noun);
        Some(Arc::new(move |progress| {
            let records = match progress {
                Some(Progress::Records(count)) => Some(count),
                Some(Progress::Items { records, .. }) => records,
                None => None,
            };
            sink(Some(Progress::Items {
                done: done.load(Ordering::Relaxed),
                total,
                noun,
                records,
            }));
        }))
    }
}

impl Drop for ItemProgress {
    fn drop(&mut self) {
        self.hide();
    }
}

/// Graph does not document the page size of audit records or any parameter
/// that sets it; a live read on 30 November 2026 got full pages of 1,000.
/// The ceiling covers its documented limit of 1,000,000 records per query
/// even at pages of 50 records.
const MAX_AUDIT_RECORD_PAGES: usize = 20_000;

/// Keeps a failed records read's HTTP status and Graph code but drops the
/// text that came with it: Graph's message, or the whole body when it had no
/// error envelope, and the URL in a transport error. A records response can
/// hold record content, and a next link carries Graph's paging state.
fn withhold_response_text(error: EntraError) -> EntraError {
    match error {
        EntraError::Graph { status, code, .. } => EntraError::Graph {
            status,
            code,
            message: "Graph's message withheld, because it can contain record content".into(),
        },
        EntraError::Http(error) => EntraError::Http(error.without_url()),
        other => other,
    }
}

/// One page of audit records, with the size of the response that held it.
pub struct AuditRecordPage {
    pub records: Vec<Value>,
    pub bytes: usize,
}

/// Reads an audit query's records one page at a time, so a caller can write
/// or count each page before the next is read. The paging rules are those
/// of every other paged read: next links only on the Graph host, no
/// repeated link, and a page ceiling. Records stay unmapped JSON.
pub struct AuditRecordPages<'a> {
    graph: &'a GraphClient,
    next: Option<Url>,
    visited: std::collections::HashSet<String>,
    pages: usize,
    records: usize,
    progress: PageProgress<'a>,
}

impl AuditRecordPages<'_> {
    /// The next page, or `None` once the last page has been read. Errors
    /// never quote the response, because records hold directory data.
    pub async fn next_page(&mut self) -> Result<Option<AuditRecordPage>> {
        let Some(url) = self.next.take() else {
            return Ok(None);
        };
        let number = self.pages + 1;
        if number > MAX_AUDIT_RECORD_PAGES {
            return Err(EntraError::message(format!(
                "Graph pagination exceeded the safety limit of {MAX_AUDIT_RECORD_PAGES} pages of audit records"
            )));
        }
        if !self.visited.insert(url.as_str().to_owned()) {
            return Err(EntraError::message(
                "Graph pagination repeated a URL; refusing an infinite loop",
            ));
        }
        // A next link's query string is Graph's own and opaque, so the log
        // shows the path alone.
        let mut shown = url.clone();
        shown.set_query(None);
        let shown = format!("{shown} (audit records page {number})");
        let body = self
            .graph
            .get_bytes_shown(url, &shown)
            .await
            .map_err(|error| {
                audit_refusal(
                    withhold_response_text(error),
                    &format!("reading page {number} of the audit records"),
                )
            })?;
        let page: Page<Value> = serde_json::from_slice(&body).map_err(|_| {
            EntraError::message(format!(
                "{DECODE_FAILURE}: page {number} of the audit records did not have the expected shape (detail withheld, because it can contain record content)"
            ))
        })?;
        self.pages = number;
        self.records += page.value.len();
        if self.graph.verbose {
            eprintln!(
                "[verbose] audit records page {number}: {} records, {} bytes",
                page.value.len(),
                body.len()
            );
        }
        if let Some(next) = page.next_link {
            self.next = Some(self.graph.validated_next_link(&next)?);
            self.progress.report(self.records);
        } else {
            // The caller writes its output while it still holds `self`.
            self.progress.end();
        }
        Ok(Some(AuditRecordPage {
            records: page.value,
            bytes: body.len(),
        }))
    }
}

/// Leaves the bearer token out, so a debug print can never leak it.
impl std::fmt::Debug for GraphClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GraphClient")
            .field("base_url", &self.base_url.as_str())
            .field("verbose", &self.verbose)
            .finish_non_exhaustive()
    }
}

impl GraphClient {
    pub fn new(access_token: impl Into<String>, timeout: Duration, verbose: bool) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            token: Arc::new(tokio::sync::Mutex::new(TokenState {
                access_token: access_token.into(),
                replaced: false,
                refresh_failure: None,
            })),
            refresher: None,
            base_url: Url::parse(GRAPH_V1)?,
            timeout,
            verbose,
            progress: None,
            granted: String::new(),
            client_id: String::new(),
            token_client_id: String::new(),
        })
    }

    /// Records the scopes the access token was granted, so that a refusal
    /// can say whether the permission or the account's own right is missing.
    pub fn with_granted_scopes(mut self, granted: &str) -> Self {
        self.granted = granted.to_owned();
        self
    }

    /// Records the application the sign-in was made through, so that a
    /// command can refuse to delete or disable it.
    pub fn with_client_id(mut self, client_id: &str) -> Self {
        self.client_id = client_id.to_owned();
        self
    }

    /// Records the application the access token names for itself, beside
    /// the configured one, so that either is refused.
    pub fn with_token_application(mut self, client_id: Option<String>) -> Self {
        self.token_client_id = client_id.unwrap_or_default();
        self
    }

    /// Whether `app_id` is the application this client is signed in
    /// through: the one the configuration names, or the one the token names.
    pub fn is_own_application(&self, app_id: &str) -> bool {
        [&self.client_id, &self.token_client_id]
            .into_iter()
            .any(|own| !own.is_empty() && own.eq_ignore_ascii_case(app_id.trim()))
    }

    /// Rewords a refusal for this sign-in: see
    /// `EntraError::for_granted_scopes`.
    pub fn explain_refusal(&self, error: EntraError) -> EntraError {
        error.for_granted_scopes(&self.granted)
    }

    /// Sends the progress of every read that spans several pages or several
    /// items to `sink`, unless the client is verbose.
    pub fn with_progress(mut self, sink: ProgressSink) -> Self {
        self.progress = Some(sink);
        self
    }

    /// A clone that reports no progress, for a command whose output already
    /// shows it.
    pub fn without_progress(&self) -> Self {
        Self {
            progress: None,
            ..self.clone()
        }
    }

    /// Starts counting `total` items, named by `noun`, that are read one by
    /// one. Returns the client to read them through, whose long reads add
    /// their records to the same line, and the count. One item or none is
    /// not counted, and its reads keep their own progress. Stop using the
    /// client once the count is dropped, which takes the line away.
    pub fn count_items(&self, total: usize, noun: &'static str) -> (Self, ItemProgress) {
        let sink = self.progress.clone().filter(|_| total > 1 && !self.verbose);
        let progress = ItemProgress {
            sink,
            done: Arc::new(AtomicUsize::new(0)),
            total,
            noun,
        };
        let mut reader = self.clone();
        if let Some(sink) = progress.records_sink() {
            reader.progress = Some(sink);
        }
        progress.show();
        (reader, progress)
    }

    /// Lets the client replace its access token once when Graph answers 401,
    /// and repeat the refused request with the new one.
    pub fn with_token_refresher(mut self, refresher: TokenRefresher) -> Self {
        self.refresher = Some(refresher);
        self
    }

    /// The token to use after Graph refused `refused` with 401: one another
    /// request of this client has already fetched, or a new one from the
    /// refresher. `None` when there is no refresher or the one replacement
    /// has been used.
    async fn replacement_token(&self, refused: &str) -> Result<Option<String>> {
        let Some(refresher) = &self.refresher else {
            return Ok(None);
        };
        // Held across the refresh, so concurrent requests refused together
        // wait for one refresh rather than each starting their own.
        let mut state = self.token.lock().await;
        if state.access_token != refused {
            return Ok(Some(state.access_token.clone()));
        }
        if let Some(failure) = &state.refresh_failure {
            return Err(EntraError::Shared(failure.clone()));
        }
        if state.replaced {
            return Ok(None);
        }
        state.replaced = true;
        // Recorded first, so a refresh that is cancelled part way also
        // reads as one that did not happen.
        state.refresh_failure = Some(Arc::new(EntraError::message(
            "the token refresh did not finish",
        )));
        match refresher(refused.to_owned()).await {
            Ok(fresh) => {
                state.refresh_failure = None;
                state.access_token.clone_from(&fresh);
                Ok(Some(fresh))
            }
            // Every request waiting on this refresh gets the same typed
            // failure, so none of them reports a busy credential store or
            // a revoked session as a bare message.
            Err(error) => {
                let failure = Arc::new(error);
                state.refresh_failure = Some(failure.clone());
                Err(EntraError::Shared(failure))
            }
        }
    }

    #[doc(hidden)]
    pub fn with_base_url(mut self, base_url: Url) -> Self {
        self.base_url = base_url;
        self
    }

    pub async fn get_user(&self, key: &str) -> Result<User> {
        match self.get_user_direct(key).await {
            Ok(user) => Ok(user),
            Err(error) if error.is_permission() => Err(error.permission("read user profiles")),
            Err(error) if !error.is_not_found() => {
                Err(error.context(format!("reading user profile for {key:?}")))
            }
            Err(_) => match self.find_by_address(key).await {
                Ok(user) => Ok(user),
                Err(error) if error.is_permission() => {
                    Err(error.permission("search user email addresses"))
                }
                // Only an empty search proves nobody holds the address; a
                // failed search keeps its own error.
                Err(EntraError::UserNotFound { .. }) => Err(EntraError::UserNotFound {
                    key: key.to_owned(),
                }),
                Err(error) => Err(error.context(format!(
                    "searching for {key:?} after the direct lookup missed"
                ))),
            },
        }
    }

    pub async fn get_user_attributes(
        &self,
        key: &str,
        properties: &[&str],
    ) -> Result<BTreeMap<String, Value>> {
        if properties.is_empty() {
            return Err(EntraError::message("no properties requested"));
        }
        odata_literal(key)?;
        if key.contains('@') {
            let resolved = match self.resolve_key(key).await {
                Ok(value) => value,
                Err(error) if error.is_not_found() => {
                    return Err(EntraError::UserNotFound {
                        key: key.to_owned(),
                    });
                }
                Err(error) if error.is_permission() => {
                    return Err(error.permission("resolve the user's email address"));
                }
                Err(error) => {
                    return Err(error.context(format!(
                        "resolving {key:?} to an object id before reading requested attributes"
                    )));
                }
            };
            return match self.get_attributes_direct(&resolved, properties).await {
                Ok(record) => Ok(record),
                Err(error)
                    if error.is_permission()
                        || error.is_sign_in_activity_role_refusal() =>
                {
                    Err(attribute_permission(error, properties))
                }
                Err(error) => Err(error.context(format!(
                    "found directory user {key:?} as object {resolved:?}, but reading the requested attributes failed"
                ))),
            };
        }
        match self.get_attributes_direct(key, properties).await {
            Ok(record) => Ok(record),
            Err(error) if error.is_permission() || error.is_sign_in_activity_role_refusal() => {
                Err(attribute_permission(error, properties))
            }
            Err(error) if !error.is_not_found() => {
                Err(error.context(format!("reading requested attributes for {key:?}")))
            }
            Err(_) => {
                let resolved = match self.resolve_key(key).await {
                    Ok(value) => value,
                    Err(error) if error.is_not_found() => {
                        return Err(EntraError::UserNotFound {
                            key: key.to_owned(),
                        });
                    }
                    Err(error) if error.is_permission() => {
                        return Err(error.permission("resolve the user's email address"));
                    }
                    Err(error) => {
                        return Err(error
                            .context(format!("resolving {key:?} after the direct lookup missed")));
                    }
                };
                match self.get_attributes_direct(&resolved, properties).await {
                    Ok(record) => Ok(record),
                    Err(error)
                        if error.is_permission()
                            || error.is_sign_in_activity_role_refusal() =>
                    {
                        Err(attribute_permission(error, properties))
                    }
                    Err(error) => Err(error.context(format!(
                        "found directory user {key:?} as object {resolved:?}, but reading the requested attributes failed"
                    ))),
                }
            }
        }
    }

    pub async fn get_manager(&self, key: &str) -> Result<Option<User>> {
        match self.manager_direct(key).await {
            Ok(manager) => Ok(Some(manager)),
            Err(error) if error.is_permission() => {
                Err(error.permission("read the manager relationship"))
            }
            Err(error) if !error.is_not_found() => {
                Err(error.context(format!("getting manager for {key:?}")))
            }
            Err(_) => {
                let id = match self.resolve_key(key).await {
                    Ok(value) => value,
                    Err(error) if error.is_permission() => {
                        return Err(error.permission("resolve the user's email address"));
                    }
                    Err(error) if error.is_not_found() => {
                        return Err(EntraError::UserNotFound {
                            key: key.to_owned(),
                        });
                    }
                    Err(error) => {
                        return Err(error.context(format!(
                            "resolving {key:?} after the manager lookup missed"
                        )));
                    }
                };
                match self.manager_direct(&id).await {
                    Ok(manager) => Ok(Some(manager)),
                    Err(error) if error.is_not_found() => Ok(None),
                    Err(error) if error.is_permission() => {
                        Err(error.permission("read the manager relationship"))
                    }
                    Err(error) => Err(error.context(format!("getting manager for {key:?}"))),
                }
            }
        }
    }

    /// Reads the manager of the user whose object id Graph itself returned,
    /// `None` when the directory records no manager. Because the id came from
    /// Graph, a typed not-found answer means no manager, and no address
    /// fallback is tried: one request per person.
    pub async fn manager_of_object(&self, id: &str) -> Result<Option<User>> {
        // `user_url` refuses these keys with a not-found error of its own,
        // which must not read as "no manager".
        if matches!(id.trim(), "" | "." | "..") {
            return Err(EntraError::message(format!(
                "{id:?} is not an object id, so its manager cannot be read"
            )));
        }
        match self.manager_direct(id).await {
            Ok(manager) => Ok(Some(manager)),
            Err(error) if error.is_not_found() => Ok(None),
            Err(error) if error.is_permission() => {
                Err(error.permission("read the manager relationship"))
            }
            Err(error) => Err(error.context(format!("getting manager for {id:?}"))),
        }
    }

    pub async fn get_direct_reports(&self, key: &str) -> Result<Vec<User>> {
        match self.direct_reports_direct(key).await {
            Ok(reports) => Ok(reports),
            Err(error) if error.is_permission() => Err(error.permission("read direct reports")),
            Err(error) if !error.is_not_found() => {
                Err(error.context(format!("getting direct reports for {key:?}")))
            }
            Err(_) => {
                let id = match self.resolve_key(key).await {
                    Ok(value) => value,
                    Err(error) if error.is_permission() => {
                        return Err(error.permission("resolve the user's email address"));
                    }
                    Err(error) if error.is_not_found() => {
                        return Err(EntraError::UserNotFound {
                            key: key.to_owned(),
                        });
                    }
                    Err(error) => {
                        return Err(error.context(format!(
                            "resolving {key:?} after the direct-reports lookup missed"
                        )));
                    }
                };
                self.direct_reports_direct(&id).await.map_err(|error| {
                    if error.is_permission() {
                        error.permission("read direct reports")
                    } else {
                        error.context(format!("getting direct reports for {key:?}"))
                    }
                })
            }
        }
    }

    /// Returns the groups a person belongs to, transitively and directly, as
    /// two lists. An address is resolved to an object id first so that both
    /// reads name the same person. Graph answers a token without a group-read
    /// permission with groups stripped to their ids rather than with an error,
    /// so a group without a display name is reported as a permission failure.
    pub async fn get_group_memberships(&self, key: &str) -> Result<(Vec<Group>, Vec<Group>)> {
        odata_literal(key)?;
        let id = if key.contains('@') {
            match self.resolve_key(key).await {
                Ok(value) => value,
                Err(error) if error.is_not_found() => {
                    return Err(EntraError::UserNotFound {
                        key: key.to_owned(),
                    });
                }
                Err(error) if error.is_permission() => {
                    return Err(error.permission("resolve the user's email address"));
                }
                Err(error) => {
                    return Err(error.context(format!(
                        "resolving {key:?} to an object id before reading group memberships"
                    )));
                }
            }
        } else {
            key.to_owned()
        };
        let transitive = self.groups_direct(&id, "transitiveMemberOf").await;
        let transitive = transitive.map_err(|error| membership_error(error, key))?;
        let direct = self.groups_direct(&id, "memberOf").await;
        let direct = direct.map_err(|error| membership_error(error, key))?;
        if transitive
            .iter()
            .chain(&direct)
            .any(|group| group.display_name.is_empty())
        {
            return Err(group_permission(EntraError::message(
                "Graph returned groups without their names",
            )));
        }
        Ok((transitive, direct))
    }

    /// Reads one group by object id or by any of its SMTP addresses. An
    /// address is matched against the primary mail and every proxy address;
    /// both filters are default Graph queries, so no `ConsistencyLevel`
    /// header is needed.
    pub async fn get_group(&self, key: &str) -> Result<GraphGroup> {
        let group = if key.contains('@') {
            self.find_group_by_address(key).await?
        } else {
            let mut url = self.group_url(key)?;
            url.query_pairs_mut()
                .append_pair("$select", &GROUP_RECORD_FIELDS.join(","));
            self.get_json(url)
                .await
                .map_err(|error| group_read_error(error, key, "read the group"))?
        };
        if group.group.id.is_empty() {
            return Err(EntraError::message(
                "Graph returned the group without its object id, so its members and owners cannot be read",
            ));
        }
        // Asked for by object id, the answer must be that object: every
        // later read and any change goes to the id it carries.
        if Uuid::parse_str(key.trim()).is_ok() && !group.group.id.eq_ignore_ascii_case(key.trim()) {
            return Err(EntraError::message(
                "Graph answered the read of this group with another object",
            ));
        }
        Ok(group)
    }

    async fn find_group_by_address(&self, address: &str) -> Result<GraphGroup> {
        let escaped = odata_literal(address)?;
        let filter = format!(
            "mail eq '{escaped}' or proxyAddresses/any(p:p eq 'smtp:{}')",
            escaped.to_ascii_lowercase()
        );
        let mut url = self.collection_url("groups")?;
        url.query_pairs_mut()
            .append_pair("$select", &GROUP_RECORD_FIELDS.join(","))
            .append_pair("$filter", &filter)
            .append_pair("$top", "2");
        let found: Vec<GraphGroup> = self
            .get_all_pages(url, Some(2))
            .await
            .map_err(|error| group_read_error(error, address, "read the group"))?;
        if found.len() > 1 {
            return Err(EntraError::AmbiguousGroup {
                key: address.to_owned(),
                candidates: found
                    .iter()
                    .map(|group| {
                        format!(
                            "{} ({})",
                            sanitize(&group.group.display_name),
                            sanitize(&group.group.id)
                        )
                    })
                    .collect(),
            });
        }
        found
            .into_iter()
            .next()
            .ok_or_else(|| EntraError::GroupNotFound {
                key: address.to_owned(),
            })
    }

    /// Reads a group's members, every one including those that belong
    /// through a nested group, and the direct ones, so each can be marked.
    pub async fn get_group_members(
        &self,
        group_id: &str,
        key: &str,
    ) -> Result<(Vec<DirectoryObject>, Vec<DirectoryObject>)> {
        let action = "read group members";
        let transitive = self.group_relation(group_id, "transitiveMembers").await;
        let transitive = transitive.map_err(|error| group_read_error(error, key, action))?;
        let direct = self.group_relation(group_id, "members").await;
        let direct = direct.map_err(|error| group_read_error(error, key, action))?;
        Ok((transitive, direct))
    }

    pub async fn get_group_owners(
        &self,
        group_id: &str,
        key: &str,
    ) -> Result<Vec<DirectoryObject>> {
        self.group_relation(group_id, "owners")
            .await
            .map_err(|error| group_read_error(error, key, "read group owners"))
    }

    /// Lists every group, reading `select` of each.
    pub async fn list_groups<T: DeserializeOwned>(&self, select: &[&str]) -> Result<Vec<T>> {
        let mut url = self.collection_url("groups")?;
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","))
            .append_pair("$top", LIST_PAGE_SIZE);
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                group_read_permission(error, "list groups")
            } else {
                error.context("listing groups")
            }
        })
    }

    /// Reads how many objects a group's `owners` or `members` relationship
    /// holds and the first `RELATION_SAMPLE` of them, in one request.
    /// `None` when the group no longer exists.
    ///
    /// The request asks for `$count`, which makes it an advanced query. Seen
    /// live: only an advanced query counts and returns the service principals
    /// among a group's members, which the default member list leaves out.
    pub async fn group_relation_counted<T: DeserializeOwned>(
        &self,
        group_id: &str,
        relation: &str,
        select: &[&str],
    ) -> Result<Option<(usize, Vec<T>)>> {
        let mut url = self.group_url(group_id)?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .push(relation);
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","))
            .append_pair("$count", "true")
            .append_pair("$top", &RELATION_SAMPLE.to_string());
        let page: CountedPage<T> = match self.get_json(url).await {
            Ok(page) => page,
            Err(error) if error.is_access_refusal() => {
                return Err(group_read_permission(
                    error,
                    "read group owners and members",
                ));
            }
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(error.context(format!("reading a group's {relation}"))),
        };
        // An answer with no list is not an empty list: reading it as one
        // would report a group with no owner or no member.
        let Some(listed) = page.value else {
            return Err(EntraError::message(format!(
                "Graph answered the read of a group's {relation} without a list"
            )));
        };
        let count = match (page.count, page.next_link) {
            // A next link says more follow, whatever the count says, so
            // the count is never left equal to what this page listed.
            (Some(count), Some(_)) => count.max(listed.len() + 1),
            (Some(count), None) => count,
            // Without a count, a single page is still the whole list.
            (None, None) => listed.len(),
            (None, Some(_)) => {
                return Err(EntraError::message(format!(
                    "Graph returned no count for a group's {relation}"
                )));
            }
        };
        Ok(Some((count, listed)))
    }

    /// Finds groups whose display name, primary mail or any SMTP address
    /// starts with the text, case ignored.
    pub async fn search_groups(&self, query: &str, top: usize) -> Result<Vec<GraphGroup>> {
        let escaped = odata_literal(query)?;
        let filter = format!(
            "startswith(displayName,'{escaped}') or startswith(mail,'{escaped}') or proxyAddresses/any(p:startswith(p,'smtp:{}'))",
            escaped.to_ascii_lowercase()
        );
        let mut url = self.collection_url("groups")?;
        url.query_pairs_mut()
            .append_pair("$select", &GROUP_RECORD_FIELDS.join(","))
            .append_pair("$filter", &filter)
            .append_pair("$top", &top.clamp(1, MAX_PAGE_SIZE).to_string());
        self.get_all_pages(url, Some(top.max(1)))
            .await
            .map_err(|error| {
                if error.is_permission() {
                    group_read_permission(error, "search groups")
                } else {
                    error.context(format!("searching groups for {query:?}"))
                }
            })
    }

    async fn group_relation(&self, group_id: &str, relation: &str) -> Result<Vec<DirectoryObject>> {
        let mut url = self.group_url(group_id)?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .push(relation);
        // An advanced query, which `$count` asks for: Graph's default list
        // of members, owners or transitive members leaves out service
        // principals. Seen live: a group of 25 service principals came back
        // empty without it. Each next link carries `$count` too.
        url.query_pairs_mut()
            .append_pair("$select", &MEMBER_FIELDS.join(","))
            .append_pair("$count", "true");
        self.get_all_pages(url, None).await
    }

    pub async fn get_chain(&self, key: &str, max_depth: usize) -> Result<Vec<User>> {
        let maximum = if max_depth == 0 { 10 } else { max_depth };
        let start = self.get_user(key).await?;
        let mut seen = std::collections::HashSet::from([start.id.clone()]);
        let mut chain = vec![start];
        while chain.len() < maximum {
            let current_id = chain
                .last()
                .map(|user| user.id.as_str())
                .unwrap_or_default();
            let Some(manager) = self.get_manager(current_id).await? else {
                break;
            };
            if manager.id.is_empty() {
                return Err(EntraError::message(
                    "Graph returned a manager without an object id, so the chain cannot continue",
                ));
            }
            if !seen.insert(manager.id.clone()) {
                break;
            }
            chain.push(manager);
        }
        Ok(chain)
    }

    /// Finds the one person a name refers to, by a prefix match on display
    /// name and surname only: a mail or sign-in prefix such as `ann` for
    /// `announcements@` could otherwise single out someone the caller never
    /// named. Several matches resolve only as `choose_named` decides, and
    /// only when every match was read; otherwise they are an error that lists
    /// up to five candidates, because every caller acts on exactly one person
    /// and must not guess.
    pub async fn resolve_by_name(&self, key: &str) -> Result<NamedUser> {
        let key = key.trim();
        let escaped = odata_literal(key)?;
        let filter =
            format!("startswith(displayName,'{escaped}') or startswith(surname,'{escaped}')");
        let select = format!("{},userType", PROFILE_FIELDS.join(","));
        let mut found = self
            .find_users(&select, &filter, NAME_CHOICE_LIMIT + 1, key)
            .await?;
        if found.iter().any(|user| user.id.is_empty()) {
            return Err(EntraError::message(format!(
                "Graph returned a match for {key:?} without an object id, so the name cannot be resolved safely; pass a full address instead"
            )));
        }
        if found.is_empty() {
            return Err(EntraError::UserNotFound {
                key: key.to_owned(),
            });
        }
        let complete = found.len() <= NAME_CHOICE_LIMIT;
        let Some(chosen) = complete.then(|| choose_named(key, &found)).flatten() else {
            return Err(EntraError::AmbiguousUser {
                key: key.to_owned(),
                candidates: found
                    .iter()
                    .take(NAME_MATCH_LIMIT)
                    .map(person_label)
                    .collect(),
            });
        };
        let user = found.remove(chosen);
        let matched = name_match(key, &user);
        let set_aside = found.iter().map(person_label).collect();
        Ok(NamedUser {
            user,
            matched,
            set_aside,
        })
    }

    pub async fn search_users(&self, query: &str, top: usize) -> Result<Vec<User>> {
        let escaped = odata_literal(query)?;
        let filter = format!(
            "startswith(displayName,'{escaped}') or startswith(mail,'{escaped}') or startswith(userPrincipalName,'{escaped}') or startswith(surname,'{escaped}')"
        );
        self.find_users(&PROFILE_FIELDS.join(","), &filter, top, query)
            .await
    }

    async fn find_users(
        &self,
        select: &str,
        filter: &str,
        top: usize,
        query: &str,
    ) -> Result<Vec<User>> {
        let mut url = self.collection_url("users")?;
        url.query_pairs_mut()
            .append_pair("$select", select)
            .append_pair("$filter", filter)
            .append_pair("$top", &top.clamp(1, MAX_PAGE_SIZE).to_string());
        self.get_all_pages(url, Some(top.max(1)))
            .await
            .map_err(|error| {
                if error.is_permission() {
                    error.permission("search the directory")
                } else {
                    error.context(format!("searching for {query:?}"))
                }
            })
    }

    /// Lists every user in the directory with the summary profile fields.
    pub async fn list_users(&self) -> Result<Vec<User>> {
        let url = self.list_url(PROFILE_FIELDS, None)?;
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.permission("list directory users")
            } else {
                error.context("listing directory users")
            }
        })
    }

    /// Lists every user's summary profile with their manager expanded, in
    /// one paged read. With `enabled_only`, Graph returns only accounts whose
    /// `accountEnabled` is `true`. Graph pages expanded reads in far smaller
    /// pages than plain ones, so leaving out disabled accounts on the server
    /// saves many sequential requests.
    pub async fn list_users_with_managers(&self, enabled_only: bool) -> Result<Vec<ManagedUser>> {
        let mut url = self.list_url(PROFILE_FIELDS, Some(MANAGER_EXPANSION))?;
        if enabled_only {
            url.query_pairs_mut()
                .append_pair("$filter", "accountEnabled eq true");
        }
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.permission("list directory users and their managers")
            } else {
                error.context("listing directory users and their managers")
            }
        })
    }

    /// Lists every user as an unmapped record holding `properties`.
    ///
    /// Every record carries every requested property, as `null` where Graph
    /// left it out (it omits `signInActivity` for anyone with no recorded
    /// sign-in), so all records share one set of keys. With `manager`, each
    /// record also carries a `manager` key: `null` when the directory holds no
    /// manager, otherwise the manager's id, display name, sign-in name and
    /// enabled state.
    pub async fn list_user_records(
        &self,
        properties: &[&str],
        manager: bool,
    ) -> Result<Vec<BTreeMap<String, Value>>> {
        if properties.is_empty() {
            return Err(EntraError::message("no properties requested"));
        }
        let expand = manager.then_some(MANAGER_EXPANSION);
        let url = self.list_url(properties, expand)?;
        let mut records: Vec<BTreeMap<String, Value>> =
            self.get_all_pages(url, None).await.map_err(|error| {
                if error.is_premium_licence_refusal() {
                    premium_attribute_refusal(error)
                } else if error.is_authorization_failure() {
                    attribute_permission(error, properties)
                } else {
                    error.context("listing directory users")
                }
            })?;
        for record in &mut records {
            record.remove("@odata.context");
            for property in properties {
                record.entry((*property).to_owned()).or_insert(Value::Null);
            }
            if manager {
                normalise_manager(record);
            }
        }
        Ok(records)
    }

    /// Lists the licences the tenant subscribes to. The route accepts only
    /// `$select`, so matching by name happens locally.
    pub async fn list_subscribed_skus(&self) -> Result<Vec<SubscribedSku>> {
        let mut url = self.collection_url("subscribedSkus")?;
        url.query_pairs_mut().append_pair("$select", SKU_FIELDS);
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.licence_access()
            } else {
                error.context("listing the tenant's licences")
            }
        })
    }

    /// Lists every user holding the licence `sku_id`, disabled accounts and
    /// guests included. The filter is built from a parsed id, so no caller
    /// text reaches OData, and Graph serves it without advanced-query headers.
    pub async fn list_licence_holders(&self, sku_id: Uuid) -> Result<Vec<User>> {
        let mut url = self.list_url(PROFILE_FIELDS, None)?;
        url.query_pairs_mut().append_pair(
            "$filter",
            &format!("assignedLicenses/any(x:x/skuId eq {})", sku_id.hyphenated()),
        );
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.permission("list licence holders")
            } else {
                error.context("listing licence holders")
            }
        })
    }

    /// Reads one Microsoft 365 Copilot usage report function, such as
    /// `getMicrosoft365CopilotUsageUserDetail`, for a period such as `D28`.
    /// Both values come from fixed lists in the caller. The beta endpoint is
    /// used because v1.0 serves these reports only as CSV and answers a JSON
    /// request with 400 "JSON format is not supported"; beta returns paged
    /// JSON from the same host, so pagination checks still apply.
    pub async fn copilot_report(&self, function: &str, period: &str) -> Result<Vec<Value>> {
        let mut url = self.base_url.join(BETA_FROM_V1)?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .pop_if_empty()
            .push("copilot")
            .push("reports")
            .push(&format!("{function}(period='{period}')"));
        self.get_all_pages(url, None)
            .await
            .map_err(|error| report_refusal(error, "reading the Copilot usage report"))
    }

    /// Reads Microsoft's activity report for Microsoft 365 groups over 180
    /// days, the longest period it has. From the beta endpoint for the same
    /// reason as `copilot_report`: v1.0 documents only CSV.
    pub async fn group_activity_report<T: DeserializeOwned>(&self) -> Result<Vec<T>> {
        let mut url = self.base_url.join(BETA_FROM_V1)?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .pop_if_empty()
            .push("reports")
            .push("getOffice365GroupsActivityDetail(period='D180')");
        url.query_pairs_mut()
            .append_pair("$format", "application/json");
        self.get_all_pages(url, None)
            .await
            .map_err(|error| report_refusal(error, "reading the group activity report"))
    }

    /// Reads the tenant's report settings. `displayConcealedNames` is true
    /// when usage reports replace names and addresses with opaque codes.
    pub async fn report_settings(&self) -> Result<ReportSettings> {
        let mut url = self.collection_url("admin")?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .push("reportSettings");
        let mut body: Value = self
            .get_json(url)
            .await
            .map_err(|error| report_refusal(error, "reading the report settings"))?;
        if body["value"].is_object() {
            body = body["value"].take();
        }
        Ok(serde_json::from_value(body)?)
    }

    /// Reads the MFA registration report for every enabled user, or for
    /// those matching `filter`, which the caller builds from fixed text. The
    /// report leaves out disabled accounts.
    pub async fn registration_details(&self, filter: Option<&str>) -> Result<Vec<Value>> {
        let mut url =
            self.route_url(&["reports", "authenticationMethods", REGISTRATION_DETAILS])?;
        if let Some(filter) = filter {
            url.query_pairs_mut().append_pair("$filter", filter);
        }
        self.get_all_pages(url, None)
            .await
            .map_err(|error| registration_refusal(error, "reading the MFA registration report"))
    }

    /// Reads one user's row of the MFA registration report by object id.
    /// Graph returns the row inside a `value` object.
    pub async fn registration_detail(&self, id: &str) -> Result<Value> {
        let url =
            self.route_url(&["reports", "authenticationMethods", REGISTRATION_DETAILS, id])?;
        let mut body: Value = self.get_json(url).await.map_err(|error| {
            registration_refusal(error, "reading the user's MFA registration details")
        })?;
        if body["value"].is_object() {
            body = body["value"].take();
        }
        if let Value::Object(fields) = &mut body {
            fields.remove("@odata.context");
        }
        if body["id"].as_str().is_none_or(str::is_empty) {
            return Err(EntraError::message(
                "Graph returned an MFA registration row without the user's object id",
            ));
        }
        Ok(body)
    }

    /// Lists the tenant's domains.
    pub async fn list_domains(&self) -> Result<Vec<Value>> {
        let url = self.route_url(&["domains"])?;
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() || error.metadata().1 == 403 {
                error.scoped_access(
                    "list the tenant's domains",
                    "Domain.Read.All",
                    "--domains",
                    "Directory Readers, Security Reader or Global Reader",
                )
            } else {
                error.context("listing the tenant's domains")
            }
        })
    }

    /// Reads a domain's federation settings: `None` for an empty list.
    /// Graph documents a 404 when the domain has none; that error is
    /// returned unchanged, so a caller can treat it as "none" or report it
    /// with Graph's code and status.
    pub async fn domain_federation(&self, domain: &str) -> Result<Option<Value>> {
        let url = self.route_url(&["domains", domain, "federationConfiguration"])?;
        match self.get_all_pages::<Value>(url, None).await {
            Ok(values) => Ok(values.into_iter().next()),
            Err(error) if error.is_not_found() => Err(error),
            Err(error) if error.is_permission() || error.metadata().1 == 403 => Err(error
                .scoped_access(
                    "read domain federation settings",
                    "Domain-InternalFederation.Read.All",
                    "--domains",
                    "Security Reader, Global Reader or Hybrid Identity Administrator",
                )),
            Err(error) => {
                Err(error.context(format!("reading the federation settings of {domain:?}")))
            }
        }
    }

    /// Lists the tenant's Conditional Access policies, in every state.
    pub async fn conditional_access_policies(&self) -> Result<Vec<Value>> {
        let url = self.route_url(&["identity", "conditionalAccess", "policies"])?;
        self.get_all_pages(url, None)
            .await
            .map_err(|error| policy_refusal(error, "read Conditional Access policies"))
    }

    /// Reads the Security Defaults switch.
    pub async fn security_defaults(&self) -> Result<Value> {
        let url = self.route_url(&["policies", "identitySecurityDefaultsEnforcementPolicy"])?;
        let mut body: Value = self
            .get_json(url)
            .await
            .map_err(|error| policy_refusal(error, "read the Security Defaults setting"))?;
        if let Value::Object(fields) = &mut body {
            fields.remove("@odata.context");
        }
        Ok(body)
    }

    /// The object ids of a group's members, direct or through nested groups.
    pub async fn group_transitive_member_ids(&self, group_id: Uuid) -> Result<Vec<String>> {
        let id = group_id.hyphenated().to_string();
        let mut url = self.route_url(&["groups", &id, "transitiveMembers"])?;
        url.query_pairs_mut()
            .append_pair("$select", "id")
            .append_pair("$top", "999");
        let members: Vec<Value> = self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() || error.metadata().1 == 403 {
                group_read_permission(
                    error,
                    "read the members of groups that Conditional Access policies target",
                )
            } else {
                error.context(format!("reading the members of group {id}"))
            }
        })?;
        members
            .iter()
            .map(|member| {
                member["id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        EntraError::message(format!(
                            "Graph returned a member of group {id} without an object id"
                        ))
                    })
            })
            .collect()
    }

    /// The principals holding a directory role through an active assignment
    /// scoped to the whole tenant. Conditional Access ignores assignments
    /// scoped to an administrative unit or to one object, so they are left
    /// out. Each principal comes with its kind, because a role-assignable
    /// group can hold a role for its members.
    pub async fn role_assignment_principals(
        &self,
        role_id: Uuid,
    ) -> Result<Vec<(String, PrincipalKind)>> {
        let mut url = self.route_url(&["roleManagement", "directory", "roleAssignments"])?;
        url.query_pairs_mut()
            .append_pair(
                "$filter",
                &format!(
                    "roleDefinitionId eq '{}'",
                    odata_literal(&role_id.hyphenated().to_string())?
                ),
            )
            .append_pair("$select", "principalId,directoryScopeId")
            .append_pair("$expand", "principal($select=id)");
        let assignments: Vec<Value> = self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() || error.metadata().1 == 403 {
                error.scoped_access(
                    "read directory role assignments",
                    "RoleManagement.Read.Directory",
                    "--roles",
                    "Directory Readers, Global Reader or Privileged Role Administrator",
                )
            } else {
                error.context(format!(
                    "reading the assignments of directory role {role_id}"
                ))
            }
        })?;
        assignments
            .iter()
            .filter(|assignment| assignment["directoryScopeId"].as_str() == Some("/"))
            .map(|assignment| {
                let id = assignment["principalId"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or_else(|| {
                        EntraError::message(format!(
                            "Graph returned an assignment of directory role {role_id} without a principal id"
                        ))
                    })?;
                let kind = match assignment["principal"]["@odata.type"].as_str() {
                    Some("#microsoft.graph.group") => PrincipalKind::Group,
                    Some("#microsoft.graph.user" | "#microsoft.graph.servicePrincipal") => {
                        PrincipalKind::Other
                    }
                    // The base directoryObject type, or none, can hide a group.
                    _ => PrincipalKind::Unreported,
                };
                Ok((id.to_owned(), kind))
            })
            .collect()
    }

    /// Lists every user's sign-in name, company and department, for joining
    /// usage report rows to the directory.
    pub async fn list_user_companies(&self) -> Result<Vec<User>> {
        let url = self.list_url(COMPANY_FIELDS, None)?;
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.permission("list users' companies")
            } else {
                error.context("listing users' companies")
            }
        })
    }

    /// The id of the directory (tenant) the token belongs to. Delegated
    /// `User.Read` is enough to read it, for members and guests alike.
    pub async fn directory_id(&self) -> Result<String> {
        let mut url = self.collection_url("organization")?;
        url.query_pairs_mut().append_pair("$select", "id");
        let page: Page<Value> = self
            .get_json(url)
            .await
            .map_err(|error| error.context("reading the directory id"))?;
        page.value
            .first()
            .and_then(|organization| organization["id"].as_str())
            .filter(|id| !id.trim().is_empty())
            .map(str::to_owned)
            .ok_or_else(|| EntraError::message("Graph returned no directory id"))
    }

    pub async fn me(&self) -> Result<User> {
        let mut url = self.collection_url("me")?;
        url.query_pairs_mut()
            .append_pair("$select", &PROFILE_FIELDS.join(","));
        self.get_json(url)
            .await
            .map_err(|error| error.context("getting own profile"))
    }

    /// The object id of the signed-in account, for the commands that must
    /// not change it. An answer without a usable id is an error, because
    /// treating it as "someone else" would let the change through.
    pub async fn signed_in_id(&self) -> Result<Uuid> {
        Uuid::parse_str(self.me().await?.id.trim()).map_err(|_| {
            EntraError::message(
                "Graph returned the signed-in account without an object id, so entra cannot tell whether this change is to that account. Nothing was sent",
            )
        })
    }

    /// Reads `select` of one group by object id.
    pub async fn get_group_properties<T: DeserializeOwned>(
        &self,
        group_id: Uuid,
        select: &[&str],
    ) -> Result<T> {
        let id = group_id.to_string();
        let mut url = self.group_url(&id)?;
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","));
        self.get_json(url)
            .await
            .map_err(|error| group_read_error(error, &id, "read the group"))
    }

    /// Whether a group with this object id exists. Reading by object id is
    /// not an advanced query, so the answer does not lag a change.
    pub async fn group_exists(&self, group_id: Uuid) -> Result<bool> {
        let mut url = self.group_url(&group_id.to_string())?;
        url.query_pairs_mut().append_pair("$select", "id");
        match self.get_json::<Value>(url).await {
            // Only an answer that names this group says it exists.
            Ok(found)
                if found["id"]
                    .as_str()
                    .is_some_and(|id| id.eq_ignore_ascii_case(&group_id.to_string())) =>
            {
                Ok(true)
            }
            Ok(_) => Err(EntraError::message(
                "Graph answered the read of the group without its object id",
            )),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error.context("reading the group again")),
        }
    }

    /// Reads one directory object by object id, whatever its type. Graph
    /// fills the name of a person or a group, and returns other types with
    /// only their type and id unless the sign-in may read them.
    pub async fn get_directory_object(&self, object_id: Uuid) -> Result<DirectoryObject> {
        let id = object_id.to_string();
        let mut url = self.route_url(&["directoryObjects", &id])?;
        url.query_pairs_mut()
            .append_pair("$select", &MEMBER_FIELDS.join(","));
        let found: DirectoryObject = self.get_json(url).await.map_err(|error| {
            if error.is_permission() {
                group_read_permission(error, "read the directory object")
            } else if error.is_not_found() {
                EntraError::message(format!("no directory object has the id {id}"))
            } else {
                error.context(format!("reading directory object {id}"))
            }
        })?;
        // The name read here is what a confirmation shows for this id, so
        // the answer must be this object.
        if !found.id.eq_ignore_ascii_case(&id) {
            return Err(EntraError::message(
                "Graph answered the read of this directory object with another object, or with one that has no object id",
            ));
        }
        Ok(found)
    }

    /// Takes one object out of a group's members or owners:
    /// `DELETE /groups/{id}/{members|owners}/{object-id}/$ref`. Both ids are
    /// object ids, so the route holds nothing a caller typed freely. The
    /// object itself is not deleted.
    pub async fn remove_group_reference(
        &self,
        group_id: Uuid,
        reference: GroupReference,
        object_id: Uuid,
    ) -> WriteOutcome {
        let (group, object) = (group_id.to_string(), object_id.to_string());
        let route = ["groups", &group, reference.segment(), &object, "$ref"];
        self.change(Verb::Delete, &route, None).await
    }

    /// Puts one object into a group's members or owners:
    /// `POST /groups/{id}/{members|owners}/$ref`, with a body that names
    /// the object by its Graph address. Both ids are object ids.
    pub async fn add_group_reference(
        &self,
        group_id: Uuid,
        reference: GroupReference,
        object_id: Uuid,
    ) -> WriteOutcome {
        let group = group_id.to_string();
        let route = ["groups", &group, reference.segment(), "$ref"];
        let named = self.named("directoryObjects", object_id);
        self.change(Verb::Post, &route, Some(named)).await
    }

    /// Deletes a group: `DELETE /groups/{id}`.
    pub async fn delete_group(&self, group_id: Uuid) -> WriteOutcome {
        let route = ["groups", &group_id.to_string()];
        self.change(Verb::Delete, &route, None).await
    }

    /// Restores a deleted group or person:
    /// `POST /directory/deletedItems/{id}/restore`, with no body.
    pub async fn restore_deleted(&self, object_id: Uuid) -> WriteOutcome {
        let route = [
            "directory",
            "deletedItems",
            &object_id.to_string(),
            "restore",
        ];
        self.change(Verb::Post, &route, None).await
    }

    /// Lets a person sign in, or stops them: `PATCH /users/{id}` with
    /// `accountEnabled` alone.
    pub async fn set_account_enabled(&self, user_id: Uuid, enabled: bool) -> WriteOutcome {
        let route = ["users", &user_id.to_string()];
        let body = serde_json::json!({ "accountEnabled": enabled });
        self.change(Verb::Patch, &route, Some(Ok(body))).await
    }

    /// Ends a person's sessions by making their refresh tokens invalid:
    /// `POST /users/{id}/revokeSignInSessions`, with no body.
    pub async fn revoke_sign_in_sessions(&self, user_id: Uuid) -> WriteOutcome {
        let route = ["users", &user_id.to_string(), "revokeSignInSessions"];
        self.change(Verb::Post, &route, None).await
    }

    /// Sets a password the person must change when they next sign in:
    /// `PATCH /users/{id}` with `passwordProfile` alone. `--verbose` logs
    /// the route, never the body.
    pub async fn set_temporary_password(&self, user_id: Uuid, password: &str) -> WriteOutcome {
        let route = ["users", &user_id.to_string()];
        let body = serde_json::json!({ "passwordProfile": {
            "password": password,
            "forceChangePasswordNextSignIn": true
        }});
        self.change(Verb::Patch, &route, Some(Ok(body))).await
    }

    /// Changes the given properties of a person: `PATCH /users/{id}`.
    pub async fn update_user(
        &self,
        user_id: Uuid,
        properties: &serde_json::Map<String, Value>,
    ) -> WriteOutcome {
        let route = ["users", &user_id.to_string()];
        let body = Value::Object(properties.clone());
        self.change(Verb::Patch, &route, Some(Ok(body))).await
    }

    /// Sets a person's manager: `PUT /users/{id}/manager/$ref`, with a body
    /// that names the manager by their Graph address.
    pub async fn set_manager(&self, user_id: Uuid, manager_id: Uuid) -> WriteOutcome {
        let route = ["users", &user_id.to_string(), "manager", "$ref"];
        let named = self.named("users", manager_id);
        self.change(Verb::Put, &route, Some(named)).await
    }

    /// Removes a person's manager: `DELETE /users/{id}/manager/$ref`.
    pub async fn remove_manager(&self, user_id: Uuid) -> WriteOutcome {
        let route = ["users", &user_id.to_string(), "manager", "$ref"];
        self.change(Verb::Delete, &route, None).await
    }

    /// Deletes a person: `DELETE /users/{id}`.
    pub async fn delete_user(&self, user_id: Uuid) -> WriteOutcome {
        let route = ["users", &user_id.to_string()];
        self.change(Verb::Delete, &route, None).await
    }

    /// Creates a person: `POST /users`. The answer holds the new object.
    pub async fn create_user(&self, body: &Value) -> WriteOutcome {
        self.change(Verb::Post, &["users"], Some(Ok(body.clone())))
            .await
    }

    /// Gives a person licences and takes others away, in one request:
    /// `POST /users/{id}/assignLicense`. Every plan of an added licence is
    /// left on.
    pub async fn assign_licences(
        &self,
        user_id: Uuid,
        add: &[Uuid],
        remove: &[Uuid],
    ) -> WriteOutcome {
        let route = ["users", &user_id.to_string(), "assignLicense"];
        let add: Vec<Value> = add
            .iter()
            .map(|sku| serde_json::json!({ "skuId": sku.to_string(), "disabledPlans": [] }))
            .collect();
        let remove: Vec<String> = remove.iter().map(Uuid::to_string).collect();
        let body = serde_json::json!({ "addLicenses": add, "removeLicenses": remove });
        self.change(Verb::Post, &route, Some(Ok(body))).await
    }

    /// Invites a guest: `POST /invitations`. The answer holds the invited
    /// person and the link that redeems the invitation.
    pub async fn invite_guest(&self, body: &Value) -> WriteOutcome {
        self.change(Verb::Post, &["invitations"], Some(Ok(body.clone())))
            .await
    }

    /// Gives a principal a directory role over the whole tenant:
    /// `POST /roleManagement/directory/roleAssignments`.
    pub async fn assign_role(&self, role_definition_id: Uuid, principal_id: Uuid) -> WriteOutcome {
        let body = serde_json::json!({
            "@odata.type": "#microsoft.graph.unifiedRoleAssignment",
            "roleDefinitionId": role_definition_id.to_string(),
            "principalId": principal_id.to_string(),
            "directoryScopeId": "/"
        });
        let route = ["roleManagement", "directory", "roleAssignments"];
        self.change(Verb::Post, &route, Some(Ok(body))).await
    }

    /// Takes a directory role away:
    /// `DELETE /roleManagement/directory/roleAssignments/{id}`. The id is
    /// the one Graph gave the assignment, which is not a UUID.
    pub async fn remove_role_assignment(&self, assignment_id: &str) -> WriteOutcome {
        let id = match opaque_id(assignment_id) {
            Ok(id) => id,
            Err(error) => return WriteOutcome::NotSent(error),
        };
        let route = ["roleManagement", "directory", "roleAssignments", id];
        self.change(Verb::Delete, &route, None).await
    }

    /// Removes one sign-in method from a person:
    /// `DELETE /users/{id}/authentication/{kind}/{method-id}`. `kind` is
    /// one of Graph's method collections, and the method id is the one
    /// Graph gave, which is not always a UUID.
    pub async fn remove_sign_in_method(
        &self,
        user_id: Uuid,
        kind: &'static str,
        method_id: &str,
    ) -> WriteOutcome {
        let id = match opaque_id(method_id) {
            Ok(id) => id,
            Err(error) => return WriteOutcome::NotSent(error),
        };
        let user = user_id.to_string();
        let route = ["users", &user, "authentication", kind, id];
        self.change(Verb::Delete, &route, None).await
    }

    /// Creates a group from a checked body: `POST /groups`. `owner`, when
    /// given, becomes the group's first owner in the same request.
    pub async fn create_group(&self, body: &Value, owner: Option<Uuid>) -> WriteOutcome {
        let body = match owner {
            None => Ok(body.clone()),
            Some(owner) => self.named("users", owner).map(|named| {
                let mut body = body.clone();
                body["owners@odata.bind"] = serde_json::json!([named["@odata.id"]]);
                body
            }),
        };
        self.change(Verb::Post, &["groups"], Some(body)).await
    }

    /// Changes the given properties of a group: `PATCH /groups/{id}`.
    pub async fn update_group(
        &self,
        group_id: Uuid,
        properties: &serde_json::Map<String, Value>,
    ) -> WriteOutcome {
        let route = ["groups", &group_id.to_string()];
        let body = Value::Object(properties.clone());
        self.change(Verb::Patch, &route, Some(Ok(body))).await
    }

    /// Creates an app registration from a checked body: `POST /applications`.
    pub async fn create_application(&self, body: &Value) -> WriteOutcome {
        self.change(Verb::Post, &["applications"], Some(Ok(body.clone())))
            .await
    }

    /// Changes the given properties of an app registration:
    /// `PATCH /applications/{id}`, by the registration's object id.
    pub async fn update_application(
        &self,
        application_id: Uuid,
        properties: &serde_json::Map<String, Value>,
    ) -> WriteOutcome {
        let route = ["applications", &application_id.to_string()];
        let body = Value::Object(properties.clone());
        self.change(Verb::Patch, &route, Some(Ok(body))).await
    }

    /// Adds a client secret to an app registration and returns it:
    /// `POST /applications/{id}/addPassword`.
    pub async fn add_application_secret(&self, application_id: Uuid, body: &Value) -> WriteOutcome {
        let route = ["applications", &application_id.to_string(), "addPassword"];
        self.change(Verb::Post, &route, Some(Ok(body.clone())))
            .await
    }

    /// Removes one client secret: `POST /applications/{id}/removePassword`.
    pub async fn remove_application_secret(
        &self,
        application_id: Uuid,
        key_id: Uuid,
    ) -> WriteOutcome {
        let route = [
            "applications",
            &application_id.to_string(),
            "removePassword",
        ];
        let body = serde_json::json!({ "keyId": key_id.to_string() });
        self.change(Verb::Post, &route, Some(Ok(body))).await
    }

    /// Adds an owner to an app registration:
    /// `POST /applications/{id}/owners/$ref`.
    pub async fn add_application_owner(
        &self,
        application_id: Uuid,
        owner_id: Uuid,
    ) -> WriteOutcome {
        let route = [
            "applications",
            &application_id.to_string(),
            "owners",
            "$ref",
        ];
        let body = self.named("directoryObjects", owner_id);
        self.change(Verb::Post, &route, Some(body)).await
    }

    /// Removes an owner from an app registration:
    /// `DELETE /applications/{id}/owners/{owner}/$ref`.
    pub async fn remove_application_owner(
        &self,
        application_id: Uuid,
        owner_id: Uuid,
    ) -> WriteOutcome {
        let (application, owner) = (application_id.to_string(), owner_id.to_string());
        let route = ["applications", &application, "owners", &owner, "$ref"];
        self.change(Verb::Delete, &route, None).await
    }

    /// Deletes an app registration: `DELETE /applications/{id}`. Microsoft
    /// Entra keeps it for 30 days.
    pub async fn delete_application(&self, application_id: Uuid) -> WriteOutcome {
        let route = ["applications", &application_id.to_string()];
        self.change(Verb::Delete, &route, None).await
    }

    /// Creates the enterprise application of an app registration from a
    /// checked body: `POST /servicePrincipals`.
    pub async fn create_service_principal(&self, body: &Value) -> WriteOutcome {
        self.change(Verb::Post, &["servicePrincipals"], Some(Ok(body.clone())))
            .await
    }

    /// Changes the given properties of an enterprise application:
    /// `PATCH /servicePrincipals/{id}`.
    pub async fn update_service_principal(
        &self,
        principal_id: Uuid,
        properties: &serde_json::Map<String, Value>,
    ) -> WriteOutcome {
        let route = ["servicePrincipals", &principal_id.to_string()];
        let body = Value::Object(properties.clone());
        self.change(Verb::Patch, &route, Some(Ok(body))).await
    }

    /// Assigns a principal to an application, or grants an application
    /// permission, from a checked body:
    /// `POST /servicePrincipals/{resource}/appRoleAssignedTo`.
    pub async fn add_app_role_assignment(&self, resource_id: Uuid, body: &Value) -> WriteOutcome {
        let route = [
            "servicePrincipals",
            &resource_id.to_string(),
            "appRoleAssignedTo",
        ];
        self.change(Verb::Post, &route, Some(Ok(body.clone())))
            .await
    }

    /// Removes one assignment by the id Graph gave it:
    /// `DELETE /servicePrincipals/{resource}/appRoleAssignedTo/{id}`.
    pub async fn remove_app_role_assignment(
        &self,
        resource_id: Uuid,
        assignment_id: &str,
    ) -> WriteOutcome {
        let id = match opaque_id(assignment_id) {
            Ok(id) => id,
            Err(error) => return WriteOutcome::NotSent(error),
        };
        let resource = resource_id.to_string();
        let route = ["servicePrincipals", &resource, "appRoleAssignedTo", id];
        self.change(Verb::Delete, &route, None).await
    }

    /// Grants delegated permissions from a checked body:
    /// `POST /oauth2PermissionGrants`.
    pub async fn create_permission_grant(&self, body: &Value) -> WriteOutcome {
        self.change(
            Verb::Post,
            &["oauth2PermissionGrants"],
            Some(Ok(body.clone())),
        )
        .await
    }

    /// Replaces the scopes of a delegated permission grant:
    /// `PATCH /oauth2PermissionGrants/{id}`.
    pub async fn update_permission_grant(&self, grant_id: &str, body: &Value) -> WriteOutcome {
        let id = match opaque_id(grant_id) {
            Ok(id) => id,
            Err(error) => return WriteOutcome::NotSent(error),
        };
        let route = ["oauth2PermissionGrants", id];
        self.change(Verb::Patch, &route, Some(Ok(body.clone())))
            .await
    }

    /// Deletes a delegated permission grant:
    /// `DELETE /oauth2PermissionGrants/{id}`.
    pub async fn delete_permission_grant(&self, grant_id: &str) -> WriteOutcome {
        let id = match opaque_id(grant_id) {
            Ok(id) => id,
            Err(error) => return WriteOutcome::NotSent(error),
        };
        self.change(Verb::Delete, &["oauth2PermissionGrants", id], None)
            .await
    }

    /// Reads every object of a collection, following its pages. `route` is
    /// made of fixed words and ids, each encoded as one path segment, and
    /// `query` goes through the URL encoder. A refusal names `access`.
    pub async fn read_list<T: DeserializeOwned>(
        &self,
        route: &[&str],
        query: &[(&str, &str)],
        maximum: Option<usize>,
        access: Access,
    ) -> Result<Vec<T>> {
        let mut url = self.route_url(route)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        self.get_all_pages(url, maximum)
            .await
            .map_err(|error| access.explain(error))
    }

    /// Reads one object. A typed not-found error is passed on as it is, for
    /// the caller to word.
    pub async fn read_one<T: DeserializeOwned>(
        &self,
        route: &[&str],
        query: &[(&str, &str)],
        access: Access,
    ) -> Result<T> {
        let mut url = self.route_url(route)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        self.get_json(url)
            .await
            .map_err(|error| access.explain(error))
    }

    /// The body that names a directory object by its Graph address, as the
    /// `$ref` routes take it.
    fn named(&self, collection: &str, object_id: Uuid) -> Result<Value> {
        let object = self.route_url(&[collection, &object_id.to_string()])?;
        Ok(serde_json::json!({ "@odata.id": object.as_str() }))
    }

    /// Builds one change to the directory from a route of fixed words and
    /// object ids and an optional JSON body, and sends it once.
    async fn change(
        &self,
        verb: Verb,
        route: &[&str],
        body: Option<Result<Value>>,
    ) -> WriteOutcome {
        let request = self.route_url(route).and_then(|url| {
            let bytes = match body {
                Some(body) => Some(serde_json::to_vec(&body?)?),
                None => None,
            };
            Ok((url, bytes))
        });
        self.send_once(verb, request).await
    }

    /// Reads `select` of one person by object id.
    pub async fn get_user_properties<T: DeserializeOwned>(
        &self,
        user_id: Uuid,
        select: &[&str],
    ) -> Result<T> {
        let id = user_id.to_string();
        let mut url = self.route_url(&["users", &id])?;
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","));
        self.get_json(url).await.map_err(|error| {
            if error.is_permission() {
                error.permission("read user profiles")
            } else if error.is_not_found() {
                EntraError::UserNotFound { key: id.clone() }
            } else {
                error.context(format!("reading user {id}"))
            }
        })
    }

    /// Reads one deleted person by object id, from the 30 days Microsoft
    /// Entra keeps them.
    pub async fn get_deleted_user<T: DeserializeOwned>(
        &self,
        user_id: Uuid,
        select: &[&str],
    ) -> Result<T> {
        let id = user_id.to_string();
        let mut url =
            self.route_url(&["directory", "deletedItems", "microsoft.graph.user", &id])?;
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","));
        self.get_json(url).await.map_err(|error| {
            if error.is_permission() {
                error.permission("read deleted users")
            } else if error.is_not_found() {
                EntraError::message(format!(
                    "no deleted person has the id {id}. Microsoft Entra keeps a deleted person for 30 days; list them with 'entra user deleted'"
                ))
            } else {
                error.context(format!("reading deleted user {id}"))
            }
        })
    }

    /// Lists the deleted people Microsoft Entra still keeps.
    pub async fn list_deleted_users<T: DeserializeOwned>(&self, select: &[&str]) -> Result<Vec<T>> {
        let mut url = self.route_url(&["directory", "deletedItems", "microsoft.graph.user"])?;
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","))
            .append_pair("$top", LIST_PAGE_SIZE);
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.permission("list deleted users")
            } else {
                error.context("listing deleted users")
            }
        })
    }

    /// Lists every guest, reading `select` of each.
    pub async fn list_guests<T: DeserializeOwned>(&self, select: &[&str]) -> Result<Vec<T>> {
        let mut url = self.collection_url("users")?;
        url.query_pairs_mut()
            .append_pair("$filter", "userType eq 'Guest'")
            .append_pair("$select", &select.join(","))
            .append_pair("$top", LIST_PAGE_SIZE);
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                error.permission("list guests")
            } else {
                error.context("listing guests")
            }
        })
    }

    /// Reads one deleted group by object id, from the 30 days Microsoft
    /// Entra keeps it.
    /// Reads `select` of one deleted group by object id.
    pub async fn get_deleted_group_properties<T: DeserializeOwned>(
        &self,
        group_id: Uuid,
        select: &[&str],
    ) -> Result<T> {
        let id = group_id.to_string();
        let mut url = self.route_url(&["directory", "deletedItems", &id])?;
        url.query_pairs_mut()
            .append_pair("$select", &select.join(","));
        self.get_json(url).await.map_err(|error| {
            if error.is_permission() {
                group_read_permission(error, "read the deleted group")
            } else {
                error.context(format!("reading deleted object {id}"))
            }
        })
    }

    pub async fn get_deleted_group(&self, group_id: Uuid) -> Result<GraphGroup> {
        let id = group_id.to_string();
        let mut url = self.route_url(&["directory", "deletedItems", &id])?;
        url.query_pairs_mut()
            .append_pair("$select", &DELETED_GROUP_FIELDS.join(","));
        let found: GraphGroup = self.get_json(url).await.map_err(|error| {
            if error.is_permission() {
                group_read_permission(error, "read the deleted group")
            } else if error.is_not_found() {
                EntraError::message(format!(
                    "no deleted object has the id {id}. Microsoft Entra keeps a deleted group for 30 days; list them with 'entra group deleted'"
                ))
            } else {
                error.context(format!("reading deleted object {id}"))
            }
        })?;
        if !found.group.odata_type.ends_with(".group") {
            return Err(EntraError::message(format!(
                "the deleted object {id} is not a group"
            )));
        }
        if !found.group.id.eq_ignore_ascii_case(&id) {
            return Err(EntraError::message(
                "Graph answered the read of this deleted group with another object",
            ));
        }
        Ok(found)
    }

    /// Lists the deleted groups Microsoft Entra still keeps.
    pub async fn list_deleted_groups(&self) -> Result<Vec<GraphGroup>> {
        let mut url = self.route_url(&["directory", "deletedItems", "microsoft.graph.group"])?;
        url.query_pairs_mut()
            .append_pair("$select", &DELETED_GROUP_FIELDS.join(","))
            .append_pair("$top", LIST_PAGE_SIZE);
        self.get_all_pages(url, None).await.map_err(|error| {
            if error.is_permission() {
                group_read_permission(error, "list deleted groups")
            } else {
                error.context("listing deleted groups")
            }
        })
    }

    /// Sends every change to the directory. The request is sent
    /// once, through a client of its own that keeps no idle connections, so
    /// neither this code nor the HTTP library can send it a second time. It
    /// never goes through the retrying GET loop, and a 401 is reported, not
    /// answered with a new token and a second request.
    async fn send_once(&self, verb: Verb, request: Result<(Url, Option<Vec<u8>>)>) -> WriteOutcome {
        let prepared = request.and_then(|(url, body)| {
            let http = reqwest::Client::builder()
                .timeout(self.timeout)
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(0)
                .build()?;
            Ok((url, body, http))
        });
        let (url, body, http) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return WriteOutcome::NotSent(error),
        };
        let name = verb.name();
        if self.verbose {
            eprintln!("[verbose] {name} {url}");
        }
        let token = self.token.lock().await.access_token.clone();
        let request = match verb {
            Verb::Delete => http.delete(url),
            Verb::Post => http.post(url),
            Verb::Patch => http.patch(url),
            Verb::Put => http.put(url),
        };
        let request = match body {
            Some(bytes) => request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes),
            // Seen live: Graph answers a POST that has neither a body nor a
            // length with 411, before the request reaches the directory.
            None if verb == Verb::Post => request.header(reqwest::header::CONTENT_LENGTH, 0),
            None => request,
        };
        let sent = request
            .bearer_auth(&token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(error) if error.is_connect() => return WriteOutcome::NotSent(error.into()),
            Err(error) => {
                return WriteOutcome::Unknown {
                    reason: if error.is_timeout() {
                        "no answer came within the timeout".into()
                    } else {
                        format!("the connection failed after the request was sent ({error})")
                    },
                }
            }
        };
        let status = response.status();
        if self.verbose {
            eprintln!("[verbose] {name} answered {status}");
        }
        if status.is_success() {
            let bytes = read_bounded_body(response).await.unwrap_or_default();
            return WriteOutcome::Done(serde_json::from_slice(&bytes).unwrap_or(Value::Null));
        }
        if status.is_client_error() {
            let bytes = read_bounded_body(response).await.unwrap_or_default();
            return WriteOutcome::Refused(EntraError::from_graph(status.as_u16(), &bytes));
        }
        WriteOutcome::Unknown {
            reason: format!("Graph answered {status}"),
        }
    }

    /// Creates a unified audit log query: the only Graph request this tool
    /// sends with a body. `body` is
    /// serialised once and sent once, through a client of its own that keeps
    /// no idle connections, so neither this code nor the HTTP library can
    /// send it a second time. `filters` describes the filters for
    /// `--verbose` without their values, which are directory data.
    pub async fn create_audit_query(&self, body: &impl Serialize, filters: &str) -> CreateOutcome {
        let prepared = self.audit_queries_url().and_then(|url| {
            let bytes = serde_json::to_vec(body)?;
            let http = reqwest::Client::builder()
                .timeout(self.timeout)
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(0)
                .build()?;
            Ok((url, bytes, http))
        });
        let (url, bytes, http) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return CreateOutcome::NotSent(error),
        };
        if self.verbose {
            eprintln!("[verbose] POST {url} ({filters})");
        }
        // The token as it is now. A 401 here is reported, never retried.
        let token = self.token.lock().await.access_token.clone();
        let sent = http
            .post(url)
            .bearer_auth(&token)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes)
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(error) if error.is_connect() => return CreateOutcome::NotSent(error.into()),
            Err(error) => {
                return CreateOutcome::Unknown {
                    reason: if error.is_timeout() {
                        "no answer came within the timeout".into()
                    } else {
                        format!("the connection failed after the request was sent ({error})")
                    },
                }
            }
        };
        let status = response.status();
        if self.verbose {
            eprintln!("[verbose] POST answered {status}");
        }
        let retry_after = retry_after_header(&response);
        let body = read_bounded_body(response).await;
        if status.is_success() {
            return match body.map(|bytes| serde_json::from_slice::<AuditQuery>(&bytes)) {
                Ok(Ok(query)) if !query.id.is_empty() => CreateOutcome::Created(Box::new(query)),
                _ => CreateOutcome::Unknown {
                    reason: format!("Graph answered {status}, but its answer could not be read"),
                },
            };
        }
        if status.is_client_error() {
            let bytes = body.unwrap_or_default();
            return CreateOutcome::Refused {
                error: EntraError::from_graph(status.as_u16(), &bytes),
                retry_after,
            };
        }
        CreateOutcome::Unknown {
            reason: format!("Graph answered {status}"),
        }
    }

    /// Lists the tenant's audit log queries, every page.
    pub async fn list_audit_queries(&self) -> Result<Vec<AuditQuery>> {
        let url = self.audit_queries_url()?;
        self.get_all_pages(url, None)
            .await
            .map_err(|error| audit_refusal(error, "listing audit queries"))
    }

    /// Reads one audit log query. The id is sent as one URL path segment.
    pub async fn get_audit_query(&self, id: &str) -> Result<AuditQuery> {
        let url = self.audit_query_url(id, None)?;
        self.get_json(url)
            .await
            .map_err(|error| audit_refusal(error, &format!("reading audit query {id:?}")))
    }

    /// Starts reading a finished audit log query's records, one page at a
    /// time. `progress` sends the running count to the progress sink, which
    /// a caller writing records to the terminal as they arrive turns off.
    pub fn audit_records(&self, id: &str, progress: bool) -> Result<AuditRecordPages<'_>> {
        let next = self.audit_query_url(id, Some("records"))?;
        Ok(AuditRecordPages {
            graph: self,
            next: Some(next),
            visited: std::collections::HashSet::new(),
            pages: 0,
            records: 0,
            progress: PageProgress {
                sink: self.progress.as_ref().filter(|_| progress && !self.verbose),
                reported: false,
            },
        })
    }

    /// The URL of one audit log query, or of one of its relationships. The
    /// id is sent as one URL path segment.
    fn audit_query_url(&self, id: &str, relation: Option<&str>) -> Result<Url> {
        if matches!(id.trim(), "" | "." | "..") {
            return Err(EntraError::message(format!(
                "{id:?} is not an audit query id"
            )));
        }
        let mut url = self.audit_queries_url()?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?;
            segments.push(id);
            if let Some(relation) = relation {
                segments.push(relation);
            }
        }
        Ok(url)
    }

    fn audit_queries_url(&self) -> Result<Url> {
        let mut url = self.collection_url("security")?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .push("auditLog")
            .push("queries");
        Ok(url)
    }

    async fn get_user_direct(&self, key: &str) -> Result<User> {
        let mut url = self.user_url(key)?;
        url.query_pairs_mut()
            .append_pair("$select", &PROFILE_FIELDS.join(","));
        self.get_json(url).await
    }

    async fn find_by_address(&self, address: &str) -> Result<User> {
        if !address.contains('@') {
            return Err(EntraError::UserNotFound {
                key: address.to_owned(),
            });
        }
        let escaped = odata_literal(address)?;
        let filter = format!(
            "mail eq '{escaped}' or userPrincipalName eq '{escaped}' or proxyAddresses/any(p:p eq 'smtp:{}')",
            escaped.to_ascii_lowercase()
        );
        let mut url = self.collection_url("users")?;
        url.query_pairs_mut()
            .append_pair("$select", &PROFILE_FIELDS.join(","))
            .append_pair("$filter", &filter)
            .append_pair("$top", "2");
        // Graph may split even two results across pages, so read until two
        // are found or the pages run out.
        let found: Vec<User> = self.get_all_pages(url, Some(2)).await?;
        // Two objects can hold one address, such as a guest whose mail
        // matches a member's alias; pick neither.
        if found.len() > 1 {
            return Err(EntraError::AmbiguousUser {
                key: address.to_owned(),
                candidates: found.iter().map(person_label).collect(),
            });
        }
        found
            .into_iter()
            .next()
            .ok_or_else(|| EntraError::UserNotFound {
                key: address.to_owned(),
            })
    }

    async fn resolve_key(&self, key: &str) -> Result<String> {
        let user = if key.contains('@') {
            self.find_by_address(key).await?
        } else {
            self.get_user_direct(key).await?
        };
        if user.id.is_empty() {
            return Err(EntraError::UserNotFound {
                key: key.to_owned(),
            });
        }
        Ok(user.id)
    }

    async fn get_attributes_direct(
        &self,
        key: &str,
        properties: &[&str],
    ) -> Result<BTreeMap<String, Value>> {
        let mut url = self.user_url(key)?;
        url.query_pairs_mut()
            .append_pair("$select", &properties.join(","));
        let mut record: BTreeMap<String, Value> = self
            .get_json(url)
            .await
            .map_err(premium_attribute_refusal)?;
        record.remove("@odata.context");
        Ok(record)
    }

    async fn manager_direct(&self, key: &str) -> Result<User> {
        let mut url = self.user_relation_url(key, "manager")?;
        url.query_pairs_mut()
            .append_pair("$select", &PROFILE_FIELDS.join(","));
        self.get_json(url).await
    }

    async fn direct_reports_direct(&self, key: &str) -> Result<Vec<User>> {
        let mut url = self.user_relation_url(key, "directReports")?;
        url.query_pairs_mut()
            .append_pair("$select", &PROFILE_FIELDS.join(","));
        self.get_all_pages(url, None).await
    }

    /// Reads one membership relationship and keeps only the groups. The
    /// relationship also returns directory roles and administrative units;
    /// they are filtered here rather than with an OData cast, because Graph
    /// documents a cast on these routes as an advanced query that needs
    /// `$count` and a `ConsistencyLevel` header on every page.
    async fn groups_direct(&self, key: &str, relation: &str) -> Result<Vec<Group>> {
        let mut url = self.user_relation_url(key, relation)?;
        url.query_pairs_mut()
            .append_pair("$select", &GROUP_FIELDS.join(","));
        let objects: Vec<Group> = self.get_all_pages(url, None).await?;
        Ok(objects.into_iter().filter(Group::is_group).collect())
    }

    async fn get_all_pages<T: DeserializeOwned>(
        &self,
        mut url: Url,
        maximum_items: Option<usize>,
    ) -> Result<Vec<T>> {
        let mut values = Vec::new();
        let mut visited = std::collections::HashSet::new();
        // Verbose request lines would land in the middle of the progress
        // line, so a verbose client shows only the request lines.
        let mut progress = PageProgress {
            sink: self.progress.as_ref().filter(|_| !self.verbose),
            reported: false,
        };
        for _ in 0..MAX_PAGES {
            if !visited.insert(url.as_str().to_owned()) {
                return Err(EntraError::message(
                    "Graph pagination repeated a URL; refusing an infinite loop",
                ));
            }
            let page: Page<T> = self.get_json(url).await?;
            values.extend(page.value);
            if let Some(maximum) = maximum_items {
                if values.len() >= maximum {
                    values.truncate(maximum);
                    return Ok(values);
                }
            }
            let Some(next) = page.next_link else {
                return Ok(values);
            };
            progress.report(values.len());
            url = self.validated_next_link(&next)?;
        }
        Err(EntraError::message(format!(
            "Graph pagination exceeded the safety limit of {MAX_PAGES} pages"
        )))
    }

    fn validated_next_link(&self, next: &str) -> Result<Url> {
        let url = Url::parse(next)?;
        let same_origin = url.scheme() == self.base_url.scheme()
            && url.host_str() == self.base_url.host_str()
            && url.port_or_known_default() == self.base_url.port_or_known_default();
        if !same_origin {
            return Err(EntraError::quoted(
                "Graph returned an unsafe cross-origin pagination URL for ",
                format!("{:?}", url.origin().ascii_serialization()),
                "",
            ));
        }
        Ok(url)
    }

    fn list_url(&self, properties: &[&str], expand: Option<&str>) -> Result<Url> {
        let page_size = if properties.contains(&"signInActivity") {
            SIGN_IN_ACTIVITY_PAGE_SIZE
        } else {
            LIST_PAGE_SIZE
        };
        let mut url = self.collection_url("users")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("$select", &properties.join(","));
            if let Some(expand) = expand {
                query.append_pair("$expand", expand);
            }
            query.append_pair("$top", page_size);
        }
        Ok(url)
    }

    fn collection_url(&self, segment: &str) -> Result<Url> {
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .pop_if_empty()
            .push(segment);
        Ok(url)
    }

    /// A URL made of fixed segments and caller values, each sent as one
    /// path segment. An empty, `.` or `..` segment would address another
    /// route, so it is refused.
    fn route_url(&self, segments: &[&str]) -> Result<Url> {
        if let Some(bad) = segments
            .iter()
            .find(|segment| matches!(segment.trim(), "" | "." | ".."))
        {
            return Err(EntraError::message(format!(
                "{bad:?} cannot be part of a Graph route"
            )));
        }
        let mut url = self.base_url.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    fn group_url(&self, key: &str) -> Result<Url> {
        if matches!(key.trim(), "" | "." | "..") {
            return Err(EntraError::GroupNotFound {
                key: key.to_owned(),
            });
        }
        let mut url = self.collection_url("groups")?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .push(key);
        Ok(url)
    }

    fn user_url(&self, key: &str) -> Result<Url> {
        // A URL path treats these as navigation, not as a segment, so they
        // would address the collection or its parent instead of a person.
        if matches!(key.trim(), "" | "." | "..") {
            return Err(EntraError::UserNotFound {
                key: key.to_owned(),
            });
        }
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .pop_if_empty()
            .push("users")
            .push(key);
        Ok(url)
    }

    fn user_relation_url(&self, key: &str, relation: &str) -> Result<Url> {
        let mut url = self.user_url(key)?;
        url.path_segments_mut()
            .map_err(|_| EntraError::message("Graph base URL cannot hold path segments"))?
            .push(relation);
        Ok(url)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: Url) -> Result<T> {
        let body = self.get_bytes(url).await?;
        serde_json::from_slice(&body)
            .map_err(|error| EntraError::quoted(format!("{DECODE_FAILURE}: "), error, ""))
    }

    /// Sends a GET, retrying connection failures, timeouts, cut-off bodies,
    /// 429 and 5xx. Only reads may be retried, so this sends nothing else.
    async fn get_bytes(&self, url: Url) -> Result<Vec<u8>> {
        let shown = url.to_string();
        self.get_bytes_shown(url, &shown).await
    }

    /// `get_bytes`, logging `shown` in place of the URL under `--verbose`.
    /// When Graph refuses the access token with 401, the token is replaced
    /// once and the read is sent again. Only reads come through here: the
    /// request that creates an audit query is sent once and never repeated.
    async fn get_bytes_shown(&self, url: Url, shown: &str) -> Result<Vec<u8>> {
        const AGAIN: &str = "Graph refused the access token (401) again after a refresh; sign in again with 'entra auth login'";
        let token = self.token.lock().await.access_token.clone();
        let refusal = match self.get_with_token(&url, shown, &token).await {
            // Graph also sends 401 for a missing permission. That is a
            // refusal a new token would meet again, not a stale token.
            Err(error) if error.metadata().1 == 401 && !error.is_authorization_failure() => error,
            outcome => return outcome,
        };
        let fresh = match self.replacement_token(&token).await {
            Ok(Some(fresh)) => fresh,
            // The one replacement is spent: this is the new token refused.
            Ok(None) if self.refresher.is_some() => return Err(refusal.context(AGAIN)),
            Ok(None) => return Err(refusal),
            Err(error) => {
                return Err(error.context(
                    "Graph refused the access token (401) and it could not be refreshed; sign in again with 'entra auth login'",
                ))
            }
        };
        if self.verbose {
            eprintln!("[verbose] GET answered 401; sending it again with a new access token");
        }
        self.get_with_token(&url, shown, &fresh)
            .await
            .map_err(|error| {
                // A missing permission met with the new token is that
                // refusal, not a second stale token.
                if error.metadata().1 == 401 && !error.is_authorization_failure() {
                    error.context(AGAIN)
                } else {
                    error
                }
            })
    }

    async fn get_with_token(&self, url: &Url, shown: &str, token: &str) -> Result<Vec<u8>> {
        for attempt in 1..=MAX_ATTEMPTS {
            if self.verbose {
                eprintln!("[verbose] GET {shown}");
            }
            let request = self
                .http
                .get(url.clone())
                .bearer_auth(token)
                .header(reqwest::header::ACCEPT, "application/json");
            // Graph answers `$count` on directory objects only as an
            // advanced query, which this header asks for.
            let request = if url
                .query_pairs()
                .any(|(name, value)| name == "$count" && value == "true")
            {
                request.header("ConsistencyLevel", "eventual")
            } else {
                request
            };
            let response = match request.send().await {
                Ok(response) => response,
                Err(error)
                    if attempt < MAX_ATTEMPTS && (error.is_connect() || error.is_timeout()) =>
                {
                    let failure = if error.is_timeout() {
                        "got no answer in time"
                    } else {
                        "could not connect"
                    };
                    self.wait_to_retry(failure, None, attempt).await;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let status = response.status();
            let retry_after = retry_after_header(&response);
            if let Some(length) = response.content_length() {
                if length > MAX_RESPONSE_BYTES as u64 {
                    return Err(EntraError::message(format!(
                        "Graph response is too large ({length} bytes, maximum {MAX_RESPONSE_BYTES})"
                    )));
                }
            }
            let body = match read_bounded_body(response).await {
                Ok(body) => body,
                // A connection that drops part way through a body is as
                // transient as one that fails before the headers.
                Err(EntraError::Http(error))
                    if attempt < MAX_ATTEMPTS
                        && (error.is_timeout() || error.is_body() || error.is_decode()) =>
                {
                    self.wait_to_retry("lost the connection part way", retry_after, attempt)
                        .await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if status.is_success() {
                return Ok(body);
            }
            let retryable = status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
            if retryable && attempt < MAX_ATTEMPTS {
                let answered = format!("answered {}", status.as_u16());
                self.wait_to_retry(&answered, retry_after, attempt).await;
                continue;
            }
            return Err(EntraError::from_graph(status.as_u16(), &body));
        }
        Err(EntraError::message("Graph request exhausted its retries"))
    }

    /// Waits before a read is sent again, and says so under `--verbose`.
    async fn wait_to_retry(&self, failure: &str, retry_after: Option<Duration>, attempt: usize) {
        let delay = retry_delay(retry_after, attempt);
        if self.verbose {
            eprintln!("{}", retry_line(failure, delay, attempt));
        }
        sleep(delay).await;
    }
}

/// The `--verbose` line for a read about to be sent again. It never holds
/// the URL or the transport's error, which quotes the URL: the pages of
/// audit records are logged without their paging state.
fn retry_line(failure: &str, delay: Duration, attempt: usize) -> String {
    format!(
        "[verbose] GET {failure}; waiting {:.2} s before attempt {} of {MAX_ATTEMPTS}",
        delay.as_secs_f64(),
        attempt + 1
    )
}

/// Graph's numeric `Retry-After` header, if it sent one.
fn retry_after_header(response: &reqwest::Response) -> Option<Duration> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
}

/// How long to wait before another attempt: Graph's numeric `Retry-After`
/// when it sent one, otherwise an exponential backoff, never above 30 seconds.
fn retry_delay(retry_after: Option<Duration>, attempt: usize) -> Duration {
    retry_after
        .unwrap_or_else(|| Duration::from_millis(250 << (attempt - 1)))
        .min(Duration::from_secs(30))
}

/// Reads a response body, refusing one larger than `MAX_RESPONSE_BYTES`.
async fn read_bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(EntraError::message(format!(
                "Graph response is too large (more than {MAX_RESPONSE_BYTES} bytes)"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Gives every listed record an explicit `manager` value. Graph omits the key
/// or sends null when nobody is recorded, and tags an expanded manager with
/// an `@odata.type` that says nothing a caller needs.
fn normalise_manager(record: &mut BTreeMap<String, Value>) {
    let mut manager = record.remove("manager").unwrap_or(Value::Null);
    if let Value::Object(fields) = &mut manager {
        fields.remove("@odata.type");
    }
    record.insert("manager".into(), manager);
}

/// Graph refuses `signInActivity`, the one attribute here that needs a
/// premium licence, with its own code on a tenant that has none.
fn premium_attribute_refusal(error: EntraError) -> EntraError {
    if error.is_premium_licence_refusal() {
        error.premium_licence("read sign-in activity")
    } else {
        error
    }
}

fn attribute_permission(error: EntraError, properties: &[&str]) -> EntraError {
    if properties.contains(&"signInActivity") && error.is_sign_in_activity_role_refusal() {
        return error.sign_in_activity_role();
    }
    if properties.contains(&"signInActivity") {
        error.permission_with_scope(
            "read sign-in activity",
            "AuditLog.Read.All",
            "add AuditLog.Read.All to the app registration, grant administrator consent, then run 'entra auth refresh --directory' (or sign in again with 'entra auth login --directory')",
        )
    } else {
        error.permission("read the requested user attributes")
    }
}

pub fn odata_literal(value: &str) -> Result<String> {
    if value.len() > MAX_QUERY_LENGTH {
        return Err(EntraError::message(format!(
            "query is too long ({} bytes of UTF-8, maximum {MAX_QUERY_LENGTH})",
            value.len()
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(EntraError::message("query contains a control character"));
    }
    Ok(value.replace('\'', "''"))
}

/// The audit routes refuse a missing permission or role with 403. The
/// status decides, as for usage reports, and Graph's code and status stay
/// in the error.
fn audit_refusal(error: EntraError, operation: &str) -> EntraError {
    // The decoder's message can quote part of the response, which for an
    // audit query may be a filter value: directory data.
    if let EntraError::Quoted { before, .. } = &error {
        if before.starts_with(DECODE_FAILURE) {
            return EntraError::message(format!(
                "{DECODE_FAILURE}: the audit query response did not have the expected shape (detail withheld, because it can contain filter values)"
            ))
            .context(operation);
        }
    }
    if error.is_permission() || error.metadata().1 == 403 {
        error.context(format!(
            "{operation} was refused: the audit sign-in needs AuditLogsQuery.Read.All, and the account may need the Audit Logs or View-Only Audit Logs role in Microsoft Purview"
        ))
    } else {
        error.context(operation)
    }
}

/// The registration report refuses a missing scope, role or licence with
/// 403, so the status decides, as for usage reports.
fn registration_refusal(error: EntraError, operation: &str) -> EntraError {
    if error.is_premium_licence_refusal() {
        error.premium_licence("read the MFA registration report")
    } else if error.is_permission() || error.metadata().1 == 403 {
        error.scoped_access(
            "read the MFA registration report",
            "AuditLog.Read.All",
            "--directory",
            "Reports Reader, Security Reader or Global Reader (the report also needs a Microsoft Entra ID P1 or P2 licence)",
        )
    } else {
        error.context(operation)
    }
}

fn policy_refusal(error: EntraError, action: &'static str) -> EntraError {
    if error.is_permission() || error.metadata().1 == 403 {
        error.scoped_access(
            action,
            "Policy.Read.All",
            "--policies",
            "Security Reader, Global Reader or Conditional Access Administrator",
        )
    } else {
        error.context(format!("trying to {action}"))
    }
}

/// Usage-report routes refuse a missing scope or role with 403 and codes
/// such as `S2SUnauthorized` or `UnknownError` rather than
/// `Authorization_RequestDenied`, so the status decides.
fn report_refusal(error: EntraError, operation: &str) -> EntraError {
    if error.is_permission() || error.metadata().1 == 403 {
        error.reports_access()
    } else {
        error.context(operation)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use wiremock::matchers::{header, method, path, path_regex, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    async fn client(server: &MockServer) -> GraphClient {
        GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap())
    }

    fn counting_refresher(
        fresh: &'static str,
    ) -> (TokenRefresher, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let refresher: TokenRefresher = Arc::new(move |refused| {
            let counted = counted.clone();
            Box::pin(async move {
                assert_eq!(refused, "test-token");
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(fresh.to_owned())
            })
        });
        (refresher, calls)
    }

    async fn mount_me(server: &MockServer, token: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path("/v1.0/me"))
            .and(header("authorization", format!("Bearer {token}")))
            .respond_with(response)
            .mount(server)
            .await;
    }

    fn unauthorised() -> ResponseTemplate {
        ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "InvalidAuthenticationToken", "message": "expired"}
        }))
    }

    #[tokio::test]
    async fn a_refused_token_is_replaced_once_and_the_request_repeated() {
        let server = MockServer::start().await;
        mount_me(&server, "test-token", unauthorised()).await;
        mount_me(
            &server,
            "fresh-token",
            ResponseTemplate::new(200).set_body_json(json!({"id": "1", "displayName": "Al"})),
        )
        .await;
        let (refresher, calls) = counting_refresher("fresh-token");
        let graph = client(&server).await.with_token_refresher(refresher);

        assert_eq!(graph.me().await.unwrap().display_name, "Al");
        // Later requests, and clones, use the new token without refreshing.
        assert_eq!(graph.clone().me().await.unwrap().display_name, "Al");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_token_refused_again_after_a_refresh_is_an_error_not_a_loop() {
        let server = MockServer::start().await;
        mount_me(&server, "test-token", unauthorised()).await;
        mount_me(&server, "fresh-token", unauthorised()).await;
        let (refresher, calls) = counting_refresher("fresh-token");
        let graph = client(&server).await.with_token_refresher(refresher);

        for _ in 0..2 {
            let error = graph.me().await.unwrap_err();
            assert_eq!(error.metadata(), ("InvalidAuthenticationToken", 401));
            assert!(error.to_string().contains("entra auth login"), "{error}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_refresh_is_reported_as_one_to_every_request_and_not_repeated() {
        let server = MockServer::start().await;
        mount_me(&server, "test-token", unauthorised()).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let refresher: TokenRefresher = Arc::new(move |_| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Err(EntraError::OAuth {
                    status: 400,
                    operation: "token refresh failed".into(),
                    code: "invalid_grant".into(),
                    description: "refresh token revoked".into(),
                })
            })
        });
        let graph = client(&server).await.with_token_refresher(refresher);

        for _ in 0..2 {
            let error = graph.clone().me().await.unwrap_err();
            assert_eq!(error.metadata(), ("invalid_grant", 400));
            let error = error.to_string();
            assert!(error.contains("could not be refreshed"), "{error}");
            assert!(error.contains("refresh token revoked"), "{error}");
            assert!(!error.contains("again after a refresh"), "{error}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_401_that_names_a_missing_permission_is_a_refusal_and_is_not_refreshed() {
        let server = MockServer::start().await;
        mount_me(
            &server,
            "test-token",
            ResponseTemplate::new(401).set_body_json(json!({
                "error": {"code": "Authentication_MSGraphPermissionMissing", "message": "missing"}
            })),
        )
        .await;
        let (refresher, calls) = counting_refresher("fresh-token");
        let graph = client(&server).await.with_token_refresher(refresher);

        let error = graph.me().await.unwrap_err();
        assert!(error.is_authorization_failure(), "{error}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_refused_token_without_a_refresher_is_reported_as_it_is() {
        let server = MockServer::start().await;
        mount_me(&server, "test-token", unauthorised()).await;
        let error = client(&server).await.me().await.unwrap_err();
        assert_eq!(error.metadata(), ("InvalidAuthenticationToken", 401));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_directory_id_is_read_from_the_organisation() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/organization"))
            .and(query_param("$select", "id"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "00000000-0000-4000-8000-0000000000d1"}]
            })))
            .mount(&server)
            .await;
        assert_eq!(
            client(&server).await.directory_id().await.unwrap(),
            "00000000-0000-4000-8000-0000000000d1"
        );
    }

    #[tokio::test]
    async fn dot_and_empty_keys_never_reach_a_url() {
        let server = MockServer::start().await;
        let graph = client(&server).await;
        for key in ["", " ", ".", ".."] {
            let error = graph.get_direct_reports(key).await.unwrap_err();
            assert!(error.is_not_found(), "{key:?}: {error}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_chain_stops_at_a_manager_without_an_object_id() {
        let server = MockServer::start().await;
        let start = "00000000-0000-4000-8000-000000000061";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{start}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(person(start, "Al")))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{start}/manager")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"displayName": "No Id"})))
            .mount(&server)
            .await;
        let error = client(&server).await.get_chain(start, 5).await.unwrap_err();
        assert!(
            error.to_string().contains("without an object id"),
            "{error}"
        );
    }

    /// Serves two responses on a raw socket: the first cut off half way
    /// through its body with the given status line and extra headers, the
    /// second complete. Returns the client's base address.
    async fn cut_off_then_complete(
        first_status: &'static str,
        first_headers: &'static str,
        body: String,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for complete in [false, true] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0_u8; 4096];
                let _ = stream.read(&mut request).await.unwrap();
                let (status, headers, sent) = if complete {
                    ("200 OK", "", body.len())
                } else {
                    (first_status, first_headers, body.len() / 2)
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{headers}\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    &body[..sent]
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (address, server)
    }

    fn raw_client(address: std::net::SocketAddr) -> GraphClient {
        GraphClient::new("test-token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("http://{address}/v1.0/")).unwrap())
    }

    #[tokio::test]
    async fn a_body_cut_off_part_way_is_retried() {
        let body =
            json!({"id": "00000000-0000-4000-8000-000000000051", "displayName": "Al"}).to_string();
        let (address, server) = cut_off_then_complete("200 OK", "", body).await;
        let user = raw_client(address)
            .get_user("00000000-0000-4000-8000-000000000051")
            .await
            .unwrap();
        assert_eq!(user.display_name, "Al");
        server.await.unwrap();
    }

    #[test]
    fn a_retry_is_logged_with_its_cause_and_wait() {
        assert_eq!(
            retry_line(
                "answered 429",
                retry_delay(Some(Duration::from_secs(7)), 1),
                1
            ),
            format!(
                "[verbose] GET answered 429; waiting 7.00 s before attempt 2 of {MAX_ATTEMPTS}"
            )
        );
        assert_eq!(
            retry_line("could not connect", retry_delay(None, 1), 1),
            format!("[verbose] GET could not connect; waiting 0.25 s before attempt 2 of {MAX_ATTEMPTS}")
        );
    }

    #[tokio::test]
    async fn a_cut_off_throttling_response_still_waits_for_retry_after() {
        let body =
            json!({"id": "00000000-0000-4000-8000-000000000052", "displayName": "Bo"}).to_string();
        let (address, server) =
            cut_off_then_complete("429 Too Many Requests", "Retry-After: 1\r\n", body).await;
        let started = std::time::Instant::now();
        let user = raw_client(address)
            .get_user("00000000-0000-4000-8000-000000000052")
            .await
            .unwrap();
        assert_eq!(user.display_name, "Bo");
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        server.await.unwrap();
    }

    fn person(id: &str, name: &str) -> Value {
        json!({
            "id": id,
            "displayName": name,
            "userPrincipalName": format!("{}@example.test", name.to_ascii_lowercase().replace(' ', ".")),
        })
    }

    async fn mount_name_search(server: &MockServer, people: Vec<Value>) {
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", (NAME_CHOICE_LIMIT + 1).to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": people })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[test]
    fn only_keys_without_an_at_sign_or_object_id_shape_are_names() {
        assert!(is_name_key("Smith"));
        assert!(is_name_key("Alex Smith"));
        assert!(!is_name_key("alex@example.test"));
        assert!(!is_name_key("00000000-0000-4000-8000-000000000041"));
    }

    #[tokio::test]
    async fn a_name_with_one_match_resolves_to_that_person() {
        let server = MockServer::start().await;
        let id = "00000000-0000-4000-8000-000000000042";
        mount_name_search(&server, vec![person(id, "Alex Smith")]).await;

        let user = client(&server)
            .await
            .resolve_by_name("Smith")
            .await
            .unwrap();
        assert_eq!(user.user.id, id);
        assert_eq!(user.matched, NameMatch::Prefix);
    }

    #[tokio::test]
    async fn a_name_with_several_matches_lists_them_and_picks_none() {
        let server = MockServer::start().await;
        mount_name_search(
            &server,
            vec![
                person("00000000-0000-4000-8000-000000000043", "Alex Smith"),
                person("00000000-0000-4000-8000-000000000044", "Sam Smith"),
            ],
        )
        .await;

        let error = client(&server)
            .await
            .resolve_by_name("Smith")
            .await
            .unwrap_err();
        let EntraError::AmbiguousUser { candidates, .. } = &error else {
            panic!("expected an ambiguous user, got {error:?}");
        };
        assert_eq!(
            candidates,
            &[
                "Alex Smith <alex.smith@example.test>",
                "Sam Smith <sam.smith@example.test>"
            ]
        );
        assert!(!error.is_not_found());
    }

    #[tokio::test]
    async fn an_admin_twin_or_a_single_exact_name_is_chosen_from_several_matches() {
        let cases: [(&str, &[&str], Option<&str>); 8] = [
            (
                "Alex Smith",
                &["Alex Smith", "Alex Smith Admin"],
                Some("Alex Smith"),
            ),
            (
                "Alex S",
                &["Alex Smith Admin", "alex smith"],
                Some("alex smith"),
            ),
            ("Ann Lee", &["Ann Lee", "Ann Leeds"], Some("Ann Lee")),
            ("Ann Lee", &["Ann Lee", "Ann Lee", "Ann Lee Admin"], None),
            (
                "Alex",
                &["Alex Smith", "Alex Smith Admin", "Alex Jones"],
                None,
            ),
            ("Kim", &["Kim Admin", "Kim Park"], None),
            ("Lee", &["Ann Lee|Lee", "Lee Chan"], None),
            ("Alex S", &["Alex Smith", "Alex Smith Admin|Admin"], None),
        ];
        for (key, names, expected) in cases {
            let found: Vec<User> = names
                .iter()
                .map(|entry| {
                    let (name, surname) = entry.split_once('|').unwrap_or((entry, ""));
                    let mut record = person("00000000-0000-4000-8000-000000000045", name);
                    record["surname"] = json!(surname);
                    serde_json::from_value(record).unwrap()
                })
                .collect();
            let chosen = choose_named(key, &found).map(|index| found[index].display_name.as_str());
            assert_eq!(chosen, expected, "{key:?} among {names:?}");
        }
    }

    #[tokio::test]
    async fn a_second_exact_match_on_a_later_page_stops_the_choice() {
        use wiremock::matchers::query_param_is_missing;
        let server = MockServer::start().await;
        let second_page = format!("{}/v1.0/users?page=2", server.uri());
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param_is_missing("page"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    person("00000000-0000-4000-8000-000000000048", "Lee"),
                    person("00000000-0000-4000-8000-000000000049", "Leeds"),
                ],
                "@odata.nextLink": second_page,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [person("00000000-0000-4000-8000-000000000050", "Lee")],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .resolve_by_name("Lee")
            .await
            .unwrap_err();
        assert!(
            matches!(error, EntraError::AmbiguousUser { .. }),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_name_search_that_fills_the_limit_is_never_chosen_from() {
        let server = MockServer::start().await;
        let mut people = vec![person("00000000-0000-4000-8000-000000000051", "Lee")];
        people.extend((0..NAME_CHOICE_LIMIT).map(|index| {
            person(
                "00000000-0000-4000-8000-000000000052",
                &format!("Leeds {index}"),
            )
        }));
        mount_name_search(&server, people).await;
        let error = client(&server)
            .await
            .resolve_by_name("Lee")
            .await
            .unwrap_err();
        let EntraError::AmbiguousUser { candidates, .. } = &error else {
            panic!("expected an ambiguous user, got {error:?}");
        };
        assert_eq!(candidates.len(), NAME_MATCH_LIMIT);
    }

    #[tokio::test]
    async fn a_large_search_is_read_in_pages_graph_accepts() {
        let server = MockServer::start().await;
        let next = format!("{}/v1.0/users?page=2", server.uri());
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "999"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": vec![person("00000000-0000-4000-8000-000000000046", "Alex Smith"); 999],
                "@odata.nextLink": next,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [person("00000000-0000-4000-8000-000000000047", "Alex Jones")],
            })))
            .mount(&server)
            .await;
        let found = client(&server)
            .await
            .search_users("Alex", 5_000)
            .await
            .unwrap();
        assert_eq!(found.len(), 1_000);
    }

    #[tokio::test]
    async fn a_disabled_account_found_by_name_is_named_as_one() {
        let mut left = person("00000000-0000-4000-8000-000000000048", "Alex Smith");
        left["accountEnabled"] = json!(false);
        let mut colleague = person("00000000-0000-4000-8000-000000000049", "Alex Smithson");
        colleague["accountEnabled"] = json!(true);
        let server = MockServer::start().await;
        mount_name_search(&server, vec![left.clone(), colleague]).await;
        let named = client(&server)
            .await
            .resolve_by_name("Alex Smith")
            .await
            .unwrap();
        assert!(person_label(&named.user).ends_with("> (disabled)"));
        assert_eq!(named.set_aside.len(), 1);
        assert!(named.set_aside[0].ends_with('>'), "{:?}", named.set_aside);

        left["userType"] = json!("Guest");
        let guest: User = serde_json::from_value(left).unwrap();
        assert!(person_label(&guest).ends_with("> (guest, disabled)"));
    }

    #[tokio::test]
    async fn a_guest_found_by_name_is_named_as_one() {
        let labelled = |user_type: Value, sign_in_name: &str| {
            let user: User = serde_json::from_value(json!({
                "displayName": "Alex Smith",
                "userPrincipalName": sign_in_name,
                "userType": user_type,
            }))
            .unwrap();
            person_label(&user)
        };
        let external = "alex_example.com#EXT#@example.test";
        assert!(labelled(json!("Guest"), "alex@example.test").ends_with("> (guest)"));
        assert!(labelled(json!(null), external).ends_with("> (guest)"));
        // A member whose account comes from another directory.
        assert!(labelled(json!("Member"), external).ends_with('>'));
        assert!(labelled(json!(null), "alex@example.test").ends_with('>'));

        // The name lookup asks for the type, and the record does not show it.
        let server = MockServer::start().await;
        let mut guest = person("00000000-0000-4000-8000-000000000046", "Alex Smith");
        guest["userType"] = json!("Guest");
        mount_name_search(&server, vec![guest]).await;
        let named = client(&server)
            .await
            .resolve_by_name("Alex Smith")
            .await
            .unwrap();
        assert!(person_label(&named.user).ends_with("> (guest)"));
        let record = serde_json::to_value(&named.user).unwrap();
        assert!(record.get("userType").is_none(), "{record}");
        let requests = server.received_requests().await.unwrap();
        let select = requests[0]
            .url
            .query_pairs()
            .find(|(name, _)| name == "$select")
            .unwrap()
            .1
            .into_owned();
        assert!(select.split(',').any(|field| field == "userType"));
    }

    #[tokio::test]
    async fn a_chosen_name_reports_the_matches_it_set_aside() {
        let server = MockServer::start().await;
        let id = "00000000-0000-4000-8000-000000000046";
        mount_name_search(
            &server,
            vec![
                person("00000000-0000-4000-8000-000000000047", "Alex Smith Admin"),
                person(id, "Alex Smith"),
            ],
        )
        .await;
        let named = client(&server)
            .await
            .resolve_by_name("Alex Smith")
            .await
            .unwrap();
        assert_eq!(named.user.id, id);
        assert_eq!(named.matched, NameMatch::Exact);
        assert_eq!(
            named.set_aside,
            ["Alex Smith Admin <alex.smith.admin@example.test>"]
        );
    }

    #[tokio::test]
    async fn a_name_matches_display_name_and_surname_only() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param(
                "$filter",
                "startswith(displayName,'ann') or startswith(surname,'ann')",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [] })))
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .resolve_by_name("ann")
            .await
            .unwrap_err();
        assert!(matches!(error, EntraError::UserNotFound { .. }));
    }

    #[tokio::test]
    async fn a_match_without_an_object_id_is_refused_not_skipped() {
        let server = MockServer::start().await;
        mount_name_search(
            &server,
            vec![
                person("00000000-0000-4000-8000-000000000045", "Alex Smith"),
                json!({"displayName": "No Id Smith"}),
            ],
        )
        .await;

        let error = client(&server)
            .await
            .resolve_by_name("Smith")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("without an object id"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_apostrophe_in_a_name_is_doubled_in_the_filter() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param(
                "$filter",
                "startswith(displayName,'O''Brien') or startswith(surname,'O''Brien')",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "00000000-0000-4000-8000-000000000046", "displayName": "Pat O'Brien", "surname": "O'Brien"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let named = client(&server)
            .await
            .resolve_by_name("O'Brien")
            .await
            .unwrap();
        assert_eq!(named.matched, NameMatch::Exact);
    }

    #[tokio::test]
    async fn ambiguous_candidates_are_sanitised() {
        let server = MockServer::start().await;
        mount_name_search(
            &server,
            vec![
                json!({"id": "00000000-0000-4000-8000-000000000047", "displayName": "Alex\nError: forged\u{202e}", "userPrincipalName": "a\tb@example.test"}),
                person("00000000-0000-4000-8000-000000000048", "Sam Smith"),
            ],
        )
        .await;

        let error = client(&server)
            .await
            .resolve_by_name("Smith")
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("Alex Error: forged <a b@example.test>"),
            "{message:?}"
        );
        assert!(!message.contains(['\n', '\t', '\u{202e}']), "{message:?}");
    }

    #[tokio::test]
    async fn surrounding_spaces_are_trimmed_before_the_search() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param(
                "$filter",
                "startswith(displayName,'Smith') or startswith(surname,'Smith')",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "00000000-0000-4000-8000-000000000049", "displayName": "Alex Smith", "surname": "Smith"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let named = client(&server)
            .await
            .resolve_by_name("  Smith ")
            .await
            .unwrap();
        assert_eq!(named.matched, NameMatch::Exact);
    }

    #[tokio::test]
    async fn a_name_with_no_match_is_a_missing_user() {
        let server = MockServer::start().await;
        mount_name_search(&server, vec![]).await;

        let error = client(&server)
            .await
            .resolve_by_name("Nobody")
            .await
            .unwrap_err();
        assert!(matches!(error, EntraError::UserNotFound { .. }));
    }

    #[tokio::test]
    async fn a_refused_name_search_stays_a_permission_failure() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .resolve_by_name("Smith")
            .await
            .unwrap_err();
        assert!(error.is_authorization_failure());
    }

    #[test]
    fn odata_literals_double_quotes_and_reject_controls() {
        assert_eq!(odata_literal("o'brien").unwrap(), "o''brien");
        assert!(odata_literal("bad\0value").is_err());
        assert!(odata_literal(&"a".repeat(MAX_QUERY_LENGTH + 1)).is_err());
        // The bound is in bytes: 129 two-byte letters are 258 bytes.
        let error = odata_literal(&"é".repeat(129)).unwrap_err().to_string();
        assert!(error.contains("258 bytes of UTF-8, maximum 256"), "{error}");
    }

    use proptest::strategy::Strategy as _;

    proptest::proptest! {
        /// Inside the quotes of an OData string literal, the only way out is
        /// a quote that is not doubled, and Graph reads `''` as one quote.
        #[test]
        fn an_odata_literal_never_ends_its_own_string(
            text in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::prelude::any::<char>(),
                    proptest::sample::select(vec!['\'', '\0', '\n', '\u{7f}', ' ', '(', ')', '%']),
                ],
                0..96,
            )
            .prop_map(|characters| characters.into_iter().collect::<String>())
        ) {
            let acceptable = text.len() <= MAX_QUERY_LENGTH && !text.chars().any(char::is_control);
            match odata_literal(&text) {
                Ok(literal) => {
                    proptest::prop_assert!(acceptable);
                    proptest::prop_assert!(!literal.replace("''", "").contains('\''));
                    proptest::prop_assert_eq!(literal.replace("''", "'"), text);
                }
                Err(_) => proptest::prop_assert!(!acceptable),
            }
        }
    }

    #[test]
    fn sign_in_activity_permission_names_its_distinct_scope() {
        let error = attribute_permission(
            EntraError::Graph {
                status: 403,
                code: "Authorization_RequestDenied".into(),
                message: "Insufficient privileges".into(),
            },
            &["id", "signInActivity"],
        );
        assert!(error.to_string().contains("AuditLog.Read.All"));
        assert!(!error.to_string().contains("lacks delegated User.Read.All"));
    }

    #[tokio::test]
    async fn an_address_match_on_a_later_page_still_makes_it_ambiguous() {
        let server = MockServer::start().await;
        let address = "shared@example.test";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{address}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not found"}
            })))
            .mount(&server)
            .await;
        let next = format!("{}/v1.0/users?page=2", server.uri());
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [person("00000000-0000-4000-8000-000000000033", "First")],
                "@odata.nextLink": next,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [person("00000000-0000-4000-8000-000000000034", "Second")],
            })))
            .mount(&server)
            .await;
        let error = client(&server).await.get_user(address).await.unwrap_err();
        assert_eq!(error.metadata().0, "AmbiguousUser", "{error}");
    }

    #[tokio::test]
    async fn an_address_held_by_two_objects_is_ambiguous() {
        let server = MockServer::start().await;
        let address = "shared@example.test";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{address}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not found"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"id": "00000000-0000-4000-8000-000000000031", "displayName": "Member",
                 "userPrincipalName": "member@example.test"},
                {"id": "00000000-0000-4000-8000-000000000032", "displayName": "Guest",
                 "userPrincipalName": "guest#EXT#@example.test"},
            ]})))
            .mount(&server)
            .await;
        let error = client(&server).await.get_user(address).await.unwrap_err();
        assert_eq!(error.metadata().0, "AmbiguousUser", "{error}");
        let message = error.to_string();
        assert!(message.contains("member@example.test"), "{message}");
        assert!(message.contains("guest#EXT#@example.test"), "{message}");
    }

    #[tokio::test]
    async fn deep_lookup_resolves_address_before_reading_attributes() {
        let server = MockServer::start().await;
        let address = "alex.smyth19@example.test";
        let object_id = "00000000-0000-4000-8000-000000000019";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{address}")))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {
                    "code": "BadRequest",
                    "message": "Get By Key only supports UserId and the key has to be a valid Guid"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(header("authorization", "Bearer test-token"))
            .and(query_param("$top", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": object_id, "mail": address, "userPrincipalName": "alex.smith19@example.test"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": object_id,
                "mail": address,
                "department": "Engineering",
                "signInActivity": {"lastSuccessfulSignInDateTime": "2026-08-30T00:00:00Z"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let record = client(&server)
            .await
            .get_user_attributes(address, &["id", "mail", "department", "signInActivity"])
            .await
            .unwrap();
        assert_eq!(record["id"], object_id);
    }

    #[tokio::test]
    async fn sign_in_activity_role_refusal_keeps_code_and_names_required_role() {
        let server = MockServer::start().await;
        let address = "alex@example.test";
        let object_id = "00000000-0000-4000-8000-000000000043";
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": object_id, "userPrincipalName": address}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}")))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {
                    "code": "Authentication_RequestFromUnsupportedUserRole",
                    "message": "User is not in the allowed roles"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_user_attributes(address, &["id", "signInActivity"])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Reports Reader"));
        assert!(error.to_string().contains("signed-in account"));
        assert_eq!(
            error.metadata(),
            ("Authentication_RequestFromUnsupportedUserRole", 403)
        );
    }

    /// The body a tenant with no Entra ID P1 or P2 licence sent for the MFA
    /// registration report and for `signInActivity`, ids replaced.
    fn no_premium_licence() -> ResponseTemplate {
        ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                "message": "Tenant is not a B2C tenant and doesn't have premium license",
                "innerError": {
                    "date": "2026-12-30T10:53:07",
                    "request-id": "00000000-0000-4000-8000-0000000000a1",
                    "client-request-id": "00000000-0000-4000-8000-0000000000a1"
                }
            }
        }))
    }

    #[tokio::test]
    async fn sign_in_activity_without_a_premium_licence_names_the_licence() {
        let server = MockServer::start().await;
        let object_id = "00000000-0000-4000-8000-000000000043";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}")))
            .respond_with(no_premium_licence())
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(no_premium_licence())
            .expect(1)
            .mount(&server)
            .await;

        let graph = client(&server).await;
        let one = graph
            .get_user_attributes(object_id, &["id", "signInActivity"])
            .await
            .unwrap_err();
        let all = graph
            .list_user_records(&["id", "signInActivity"], false)
            .await
            .unwrap_err();
        for error in [one, all] {
            let text = error.to_string();
            assert!(text.contains("read sign-in activity"), "{text}");
            assert!(text.contains("P1 or P2 licence"), "{text}");
            assert!(!text.contains("AuditLog.Read.All"), "{text}");
            assert!(error.is_premium_licence_refusal() && !error.is_authorization_failure());
            assert_eq!(
                error.metadata(),
                ("Authentication_RequestFromNonPremiumTenantOrB2CTenant", 403)
            );
        }
    }

    #[tokio::test]
    async fn registration_report_without_a_premium_licence_names_the_licence() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/reports/authenticationMethods/userRegistrationDetails",
            ))
            .respond_with(no_premium_licence())
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .registration_details(None)
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("read the MFA registration report"), "{text}");
        assert!(text.contains("P1 or P2 licence"), "{text}");
        assert!(!text.contains("Reports Reader"), "{text}");
        // Not an authorization failure, so no caller offers another account.
        assert!(!error.is_authorization_failure());
    }

    #[tokio::test]
    async fn real_miss_replaces_graphs_ambiguous_message() {
        let server = MockServer::start().await;
        let address = "missing@example.test";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{address}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "or one of its queried reference-property objects are not present"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_user_attributes(address, &["id"])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no directory user matches"));
        assert!(!error.to_string().contains("reference-property"));
        assert_eq!(error.metadata(), ("ResourceNotFound", 404));
    }

    #[tokio::test]
    async fn unrelated_direct_failure_is_not_misreported_as_a_miss() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/someone@example.test"))
            .respond_with(ResponseTemplate::new(502).set_body_json(json!({
                "error": {"code": "ServiceUnavailable", "message": "try later"}
            })))
            .expect(3)
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_user("someone@example.test")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("reading user profile"));
        assert!(error.to_string().contains("ServiceUnavailable"));
    }

    #[tokio::test]
    async fn guest_upn_is_encoded_as_one_path_segment() {
        let server = MockServer::start().await;
        let guest = "person_example.com#EXT#@tenant.onmicrosoft.com";
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/v1\.0/users/person_example\.com%23EXT%23@tenant\.onmicrosoft\.com$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "object-id", "userPrincipalName": guest
            })))
            .expect(1)
            .mount(&server)
            .await;
        let result = client(&server).await.get_user(guest).await;
        let requests = server.received_requests().await.unwrap_or_default();
        let user = result.unwrap_or_else(|error| panic!("{error}; requests: {requests:#?}"));
        assert_eq!(user.user_principal_name, guest);
    }

    #[tokio::test]
    async fn refuses_cross_host_pagination_links() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/person/directReports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [], "@odata.nextLink": "https://attacker.example/steal"
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .get_direct_reports("person")
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("unsafe cross-origin pagination URL"));
    }

    #[tokio::test]
    async fn refuses_same_host_pagination_links_on_another_port() {
        let server = MockServer::start().await;
        let other_port = server.address().port().saturating_add(1);
        Mock::given(method("GET"))
            .and(path("/v1.0/users/person/directReports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [],
                "@odata.nextLink": format!("http://127.0.0.1:{other_port}/steal")
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .get_direct_reports("person")
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("unsafe cross-origin pagination URL"));
    }

    #[tokio::test]
    async fn existing_object_id_with_no_manager_is_not_reported_missing() {
        let server = MockServer::start().await;
        let object_id = "00000000-0000-4000-8000-000000000042";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}/manager")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not found"}
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": object_id
            })))
            .expect(1)
            .mount(&server)
            .await;

        assert!(client(&server)
            .await
            .get_manager(object_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn list_follows_next_links_and_requests_full_pages() {
        let server = MockServer::start().await;
        let second_page = format!("{}/v1.0/users?page=2", server.uri());
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "999"))
            .and(query_param("$select", "id,mail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "one", "mail": "one@example.test"}],
                "@odata.nextLink": second_page
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "two", "mail": "two@example.test"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let records = client(&server)
            .await
            .list_user_records(&["id", "mail"], false)
            .await
            .unwrap();
        let ids: Vec<_> = records.iter().map(|record| record["id"].clone()).collect();
        assert_eq!(ids, [json!("one"), json!("two")]);
        assert!(records.iter().all(|record| !record.contains_key("manager")));
        let requests = server.received_requests().await.unwrap();
        assert!(requests.iter().all(|request| !request
            .url
            .query()
            .unwrap_or("")
            .contains("expand")));
    }

    #[tokio::test]
    async fn listed_managers_are_expanded_and_normalised() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$expand", MANAGER_EXPANSION))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    {"id": "absent"},
                    {"id": "null", "manager": null},
                    {"id": "set", "manager": {
                        "@odata.type": "#microsoft.graph.user",
                        "id": "boss",
                        "accountEnabled": false
                    }}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let records = client(&server)
            .await
            .list_user_records(&["id"], true)
            .await
            .unwrap();
        assert_eq!(records[0]["manager"], Value::Null);
        assert_eq!(records[1]["manager"], Value::Null);
        assert_eq!(
            records[2]["manager"],
            json!({"id": "boss", "accountEnabled": false})
        );
    }

    #[tokio::test]
    async fn list_refusal_on_a_later_page_is_an_authorization_failure() {
        let server = MockServer::start().await;
        let second_page = format!("{}/v1.0/users?page=2", server.uri());
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "999"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "one"}],
                "@odata.nextLink": second_page
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}
            })))
            .mount(&server)
            .await;

        let error = client(&server).await.list_users().await.unwrap_err();
        assert!(error.is_authorization_failure());
        assert_eq!(error.metadata(), ("Authorization_RequestDenied", 403));
    }

    #[tokio::test]
    async fn managed_listing_asks_graph_for_enabled_accounts_only_when_told() {
        use wiremock::matchers::query_param_is_missing;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$expand", MANAGER_EXPANSION))
            .and(query_param("$filter", "accountEnabled eq true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "enabled-only"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$expand", MANAGER_EXPANSION))
            .and(query_param_is_missing("$filter"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "everyone"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let graph = client(&server).await;
        let enabled = graph.list_users_with_managers(true).await.unwrap();
        let everyone = graph.list_users_with_managers(false).await.unwrap();
        assert_eq!(enabled[0].user.id, "enabled-only");
        assert_eq!(everyone[0].user.id, "everyone");
    }

    /// Serves `/v1.0/users` as two pages of one record each, the second
    /// answered with `second_status`.
    async fn two_page_server(second_status: u16) -> MockServer {
        let server = MockServer::start().await;
        let second_page = format!("{}/v1.0/users?page=2", server.uri());
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "999"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "one"}],
                "@odata.nextLink": second_page
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(second_status).set_body_json(json!({
                "value": [{"id": "two"}],
                "error": {"code": "Authorization_RequestDenied", "message": "denied"}
            })))
            .mount(&server)
            .await;
        server
    }

    fn recording_sink() -> (ProgressSink, Arc<std::sync::Mutex<Vec<Option<Progress>>>>) {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&events);
        let sink: ProgressSink = Arc::new(move |count| recorded.lock().unwrap().push(count));
        (sink, events)
    }

    #[tokio::test]
    async fn a_paged_read_reports_its_count_and_then_its_end() {
        let server = two_page_server(200).await;
        let (sink, events) = recording_sink();
        let graph = client(&server).await.with_progress(sink);
        assert_eq!(graph.list_users().await.unwrap().len(), 2);
        assert_eq!(
            *events.lock().unwrap(),
            vec![Some(Progress::Records(1)), None]
        );
    }

    #[tokio::test]
    async fn a_paged_read_that_fails_still_reports_its_end() {
        let server = two_page_server(403).await;
        let (sink, events) = recording_sink();
        let graph = client(&server).await.with_progress(sink);
        assert!(graph.list_users().await.is_err());
        assert_eq!(
            *events.lock().unwrap(),
            vec![Some(Progress::Records(1)), None]
        );
    }

    #[tokio::test]
    async fn a_verbose_client_reports_no_progress() {
        let server = two_page_server(200).await;
        let (sink, events) = recording_sink();
        let graph = GraphClient::new("test-token", Duration::from_secs(2), true)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap())
            .with_progress(sink);
        assert_eq!(graph.list_users().await.unwrap().len(), 2);
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn items_are_counted_from_none_to_the_end() {
        let (sink, events) = recording_sink();
        let graph = GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_progress(sink);
        let at = |done| {
            Some(Progress::Items {
                done,
                total: 2,
                noun: "groups",
                records: None,
            })
        };
        let (_, mut progress) = graph.count_items(2, "groups");
        progress.advance();
        progress.hide();
        progress.advance();
        drop(progress);
        assert_eq!(
            *events.lock().unwrap(),
            vec![at(0), at(1), None, at(2), None]
        );
    }

    #[test]
    fn one_item_a_quiet_clone_and_a_verbose_client_count_nothing() {
        let (sink, events) = recording_sink();
        let client = |verbose| {
            GraphClient::new("test-token", Duration::from_secs(2), verbose)
                .unwrap()
                .with_progress(sink.clone())
        };
        client(false).count_items(1, "groups").1.advance();
        client(false)
            .without_progress()
            .count_items(5, "groups")
            .1
            .advance();
        client(true).count_items(5, "groups").1.advance();
        assert!(events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_long_read_shows_on_the_line_of_the_count_it_is_part_of() {
        let server = two_page_server(200).await;
        let (sink, events) = recording_sink();
        let graph = client(&server).await.with_progress(sink);
        let item = |records| {
            Some(Progress::Items {
                done: 0,
                total: 2,
                noun: "roles",
                records,
            })
        };
        let (reader, progress) = graph.count_items(2, "roles");
        let (nested, inner) = reader.count_items(3, "role holders");
        nested.list_users().await.unwrap();
        drop(inner);
        drop(progress);
        {
            let mut events = events.lock().unwrap();
            assert!(events.contains(&item(Some(1))), "{events:?}");
            assert_eq!(events.last(), Some(&None));
            assert!(
                events[..events.len() - 1]
                    .iter()
                    .all(|event| *event == item(None) || *event == item(Some(1))),
                "only the outer count's line: {events:?}"
            );
            events.clear();
        }
        let (reader, _progress) = graph.count_items(1, "groups");
        reader.list_users().await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec![Some(Progress::Records(1)), None]
        );
    }

    #[tokio::test]
    async fn manager_of_object_refuses_keys_that_are_not_object_ids() {
        let server = MockServer::start().await;
        let graph = client(&server).await;
        for key in ["", "  ", ".", "..", " .. "] {
            let error = graph.manager_of_object(key).await.unwrap_err();
            assert!(!error.is_not_found(), "{key:?} must not read as no manager");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_one_page_read_reports_nothing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "only"}]
            })))
            .mount(&server)
            .await;
        let (sink, events) = recording_sink();
        let graph = client(&server).await.with_progress(sink);
        assert_eq!(graph.list_users().await.unwrap().len(), 1);
        assert!(events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn listing_sign_in_activity_without_a_role_names_the_role() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "500"))
            .and(query_param("$expand", MANAGER_EXPANSION))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {
                    "code": "Authentication_RequestFromUnsupportedUserRole",
                    "message": "User is not in the allowed roles"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .list_user_records(&["id", "signInActivity"], true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Reports Reader"));
        assert_eq!(
            error.metadata(),
            ("Authentication_RequestFromUnsupportedUserRole", 403)
        );
    }

    #[tokio::test]
    async fn list_query_and_decoding_failures_do_not_become_permission_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$select", "id"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {"code": "Request_UnsupportedQuery", "message": "Unsupported query."}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$select", "mail"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;

        let graph = client(&server).await;
        let unsupported = graph.list_user_records(&["id"], false).await.unwrap_err();
        assert!(!unsupported.is_authorization_failure());
        assert_eq!(unsupported.metadata(), ("Request_UnsupportedQuery", 400));
        let malformed = graph.list_user_records(&["mail"], false).await.unwrap_err();
        assert!(!malformed.is_authorization_failure());
        assert!(malformed.to_string().contains("listing directory users"));
    }

    #[tokio::test]
    async fn every_listed_record_carries_every_requested_property() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    {"id": "active", "signInActivity": {"lastSignInDateTime": "2026-01-01T00:00:00Z"}},
                    {"id": "never"}
                ]
            })))
            .mount(&server)
            .await;

        let records = client(&server)
            .await
            .list_user_records(&["id", "mail", "signInActivity"], false)
            .await
            .unwrap();
        for record in &records {
            let keys: Vec<_> = record.keys().map(String::as_str).collect();
            assert_eq!(keys, ["id", "mail", "signInActivity"]);
        }
        assert_eq!(records[1]["signInActivity"], Value::Null);
        assert!(records[0]["signInActivity"].is_object());
    }

    #[tokio::test]
    async fn empty_directory_lists_no_users() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;

        assert!(client(&server).await.list_users().await.unwrap().is_empty());
    }

    fn group_json(id: &str, name: &str, mail_enabled: bool, security_enabled: bool) -> Value {
        json!({
            "@odata.type": "#microsoft.graph.group",
            "id": id,
            "displayName": name,
            "mail": null,
            "mailEnabled": mail_enabled,
            "securityEnabled": security_enabled,
            "groupTypes": [],
            "onPremisesSyncEnabled": null
        })
    }

    #[tokio::test]
    async fn group_memberships_resolve_an_address_and_read_both_relationships() {
        let server = MockServer::start().await;
        let address = "sam.jones@example.test";
        let object_id = "00000000-0000-4000-8000-000000000031";
        let list = "00000000-0000-4000-8000-0000000000a1";
        let nested = "00000000-0000-4000-8000-0000000000a2";
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(query_param("$top", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": object_id, "mail": address}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}/transitiveMemberOf")))
            .and(query_param("$select", GROUP_FIELDS.join(",")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    group_json(list, "Example List", true, false),
                    group_json(nested, "Example Nested", false, true),
                    {
                        "@odata.type": "#microsoft.graph.directoryRole",
                        "id": "00000000-0000-4000-8000-0000000000a3",
                        "displayName": "Example Role"
                    }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}/memberOf")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [group_json(list, "Example List", true, false)]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let (transitive, direct) = client(&server)
            .await
            .get_group_memberships(address)
            .await
            .unwrap();
        let ids: Vec<_> = transitive.iter().map(|group| group.id.as_str()).collect();
        assert_eq!(ids, [list, nested]);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].id, list);
    }

    #[tokio::test]
    async fn groups_stripped_of_names_are_reported_as_a_missing_group_scope() {
        let server = MockServer::start().await;
        let object_id = "00000000-0000-4000-8000-000000000032";
        Mock::given(method("GET"))
            .and(path_regex(format!(
                r"^/v1\.0/users/{object_id}/(transitiveMemberOf|memberOf)$"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{
                    "@odata.type": "#microsoft.graph.group",
                    "id": "00000000-0000-4000-8000-0000000000b1",
                    "displayName": null
                }]
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_group_memberships(object_id)
            .await
            .unwrap_err();
        assert!(error.is_permission());
        assert!(error.to_string().contains("GroupMember.Read.All"));
    }

    #[tokio::test]
    async fn refused_group_read_names_the_group_scope() {
        let server = MockServer::start().await;
        let object_id = "00000000-0000-4000-8000-000000000033";
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1.0/users/{object_id}/transitiveMemberOf"
            )))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_group_memberships(object_id)
            .await
            .unwrap_err();
        assert!(error.is_permission());
        assert!(error.to_string().contains("GroupMember.Read.All"));
        assert!(!error.to_string().contains("lacks delegated User.Read.All"));
    }

    #[tokio::test]
    async fn unknown_object_id_for_group_memberships_is_a_missing_user() {
        let server = MockServer::start().await;
        let object_id = "00000000-0000-4000-8000-000000000034";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}/transitiveMemberOf")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not found"}
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_group_memberships(object_id)
            .await
            .unwrap_err();
        assert!(matches!(error, EntraError::UserNotFound { .. }));
    }

    #[tokio::test]
    async fn group_memberships_follow_next_links() {
        let server = MockServer::start().await;
        let object_id = "00000000-0000-4000-8000-000000000035";
        let first = "00000000-0000-4000-8000-0000000000c1";
        let second = "00000000-0000-4000-8000-0000000000c2";
        let transitive = format!("/v1.0/users/{object_id}/transitiveMemberOf");
        Mock::given(method("GET"))
            .and(path(transitive.clone()))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [group_json(second, "Second", true, false)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(transitive.clone()))
            .and(query_param("$select", GROUP_FIELDS.join(",")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [group_json(first, "First", true, false)],
                "@odata.nextLink": format!("{}{transitive}?page=2", server.uri())
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{object_id}/memberOf")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;

        let (transitive, _) = client(&server)
            .await
            .get_group_memberships(object_id)
            .await
            .unwrap();
        let ids: Vec<_> = transitive.iter().map(|group| group.id.as_str()).collect();
        assert_eq!(ids, [first, second]);
    }

    const QUERY_ID: &str = "00000000-0000-4000-8000-0000000000a1";

    fn query_body() -> Value {
        json!({"displayName": "entra test", "operationFilters": ["CaseAdded"]})
    }

    fn created_query() -> Value {
        json!({"id": QUERY_ID, "displayName": "entra test", "status": "notStarted"})
    }

    async fn mount_create(server: &MockServer, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/v1.0/security/auditLog/queries"))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_created_query_is_sent_once_as_json_and_returned() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/security/auditLog/queries"))
            .and(header("content-type", "application/json"))
            .and(header("authorization", "Bearer test-token"))
            .and(wiremock::matchers::body_json(query_body()))
            .respond_with(ResponseTemplate::new(201).set_body_json(created_query()))
            .expect(1)
            .mount(&server)
            .await;
        let outcome = client(&server)
            .await
            .create_audit_query(&query_body(), "operationFilters: 1")
            .await;
        let CreateOutcome::Created(query) = outcome else {
            panic!("expected a created query, got {outcome:?}");
        };
        assert_eq!(query.id, QUERY_ID);
        assert_eq!(query.status, "notStarted");
    }

    #[tokio::test]
    async fn a_create_refused_with_401_is_never_sent_again_even_with_a_refresher() {
        let server = MockServer::start().await;
        mount_create(
            &server,
            ResponseTemplate::new(401).set_body_json(
                json!({"error": {"code": "InvalidAuthenticationToken", "message": "expired"}}),
            ),
        )
        .await;
        let (refresher, calls) = counting_refresher("fresh-token");
        let outcome = client(&server)
            .await
            .with_token_refresher(refresher)
            .create_audit_query(&query_body(), "")
            .await;
        let CreateOutcome::Refused { error, .. } = outcome else {
            panic!("expected a refusal, got {outcome:?}");
        };
        assert_eq!(error.metadata(), ("InvalidAuthenticationToken", 401));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_throttled_create_is_refused_with_retry_after_and_not_sent_again() {
        let server = MockServer::start().await;
        mount_create(
            &server,
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "120")
                .set_body_json(json!({"error": {"code": "TooManyRequests", "message": "limit"}})),
        )
        .await;
        let outcome = client(&server)
            .await
            .create_audit_query(&query_body(), "")
            .await;
        let CreateOutcome::Refused { error, retry_after } = outcome else {
            panic!("expected a refusal, got {outcome:?}");
        };
        assert_eq!(error.metadata(), ("TooManyRequests", 429));
        assert_eq!(retry_after, Some(Duration::from_secs(120)));
    }

    #[tokio::test]
    async fn a_server_error_on_create_is_an_unknown_outcome_and_not_sent_again() {
        let server = MockServer::start().await;
        mount_create(&server, ResponseTemplate::new(503)).await;
        let outcome = client(&server)
            .await
            .create_audit_query(&query_body(), "")
            .await;
        assert!(
            matches!(outcome, CreateOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_success_is_an_unknown_outcome() {
        let server = MockServer::start().await;
        mount_create(
            &server,
            ResponseTemplate::new(201).set_body_string("not json"),
        )
        .await;
        let outcome = client(&server)
            .await
            .create_audit_query(&query_body(), "")
            .await;
        assert!(
            matches!(outcome, CreateOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_create_that_times_out_is_an_unknown_outcome_sent_once() {
        let server = MockServer::start().await;
        mount_create(
            &server,
            ResponseTemplate::new(201)
                .set_body_json(created_query())
                .set_delay(Duration::from_secs(4)),
        )
        .await;
        let outcome = client(&server)
            .await
            .create_audit_query(&query_body(), "")
            .await;
        let CreateOutcome::Unknown { reason } = outcome else {
            panic!("expected an unknown outcome, got {outcome:?}");
        };
        assert!(reason.contains("timeout"), "{reason}");
    }

    #[tokio::test]
    async fn a_refused_connection_sends_nothing() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let outcome = raw_client(address)
            .create_audit_query(&query_body(), "")
            .await;
        assert!(matches!(outcome, CreateOutcome::NotSent(_)), "{outcome:?}");
    }

    /// The connection closes after the request arrives, with no answer. A
    /// GET would be retried here; the create request must not be.
    #[tokio::test]
    async fn a_create_whose_answer_is_lost_is_sent_on_one_connection_only() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = connections.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut request = vec![0_u8; 8192];
                let _ = stream.read(&mut request).await;
                drop(stream);
            }
        });
        let outcome = raw_client(address)
            .create_audit_query(&query_body(), "")
            .await;
        assert!(
            matches!(outcome, CreateOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        server.abort();
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_audit_query_id_is_one_path_segment() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/security/auditLog/queries/a%2Fb"))
            .respond_with(ResponseTemplate::new(200).set_body_json(created_query()))
            .expect(1)
            .mount(&server)
            .await;
        let query = client(&server).await.get_audit_query("a/b").await.unwrap();
        assert_eq!(query.id, QUERY_ID);
        assert!(client(&server).await.get_audit_query("..").await.is_err());
    }

    #[tokio::test]
    async fn a_refused_audit_read_keeps_graphs_code_and_names_the_permission() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/security/auditLog/queries"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({"error": {"code": "Forbidden", "message": "no"}})),
            )
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .list_audit_queries()
            .await
            .unwrap_err();
        assert_eq!(error.metadata(), ("Forbidden", 403));
        assert!(
            error.to_string().contains("AuditLogsQuery.Read.All"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_malformed_audit_query_is_reported_without_its_values() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/security/auditLog/queries/{QUERY_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"id": QUERY_ID, "userPrincipalNameFilters": "secret.person@example.test"}),
            ))
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .get_audit_query(QUERY_ID)
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("detail withheld"), "{message}");
        assert!(!message.contains("secret.person"), "{message}");
    }

    #[tokio::test]
    async fn an_unknown_query_status_still_decodes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/security/auditLog/queries/{QUERY_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"id": QUERY_ID, "status": "unknownFutureValue", "recordTypeFilters": null}),
            ))
            .mount(&server)
            .await;
        let query = client(&server)
            .await
            .get_audit_query(QUERY_ID)
            .await
            .unwrap();
        assert_eq!(query.status, "unknownFutureValue");
        assert!(query.record_type_filters.is_empty());
    }

    fn graph_group_json(id: &str, name: &str) -> Value {
        json!({
            "id": id,
            "displayName": name,
            "mail": "Example-List@example.test",
            "mailEnabled": true,
            "securityEnabled": false,
            "groupTypes": [],
            "onPremisesSyncEnabled": true,
            "proxyAddresses": ["SMTP:Example-List@example.test", "smtp:Example-List@example.com"]
        })
    }

    #[tokio::test]
    async fn group_address_matches_mail_or_any_alias_without_advanced_queries() {
        let server = MockServer::start().await;
        let group_id = "00000000-0000-4000-8000-0000000000c1";
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .and(query_param(
                "$filter",
                "mail eq 'Example-List@example.com' or proxyAddresses/any(p:p eq 'smtp:example-list@example.com')",
            ))
            .and(query_param("$top", "2"))
            .and(query_param("$select", GROUP_RECORD_FIELDS.join(",")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [graph_group_json(group_id, "Example List")]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let group = client(&server)
            .await
            .get_group("Example-List@example.com")
            .await
            .unwrap();
        assert_eq!(group.group.id, group_id);
        assert_eq!(group.proxy_addresses.len(), 2);
        let requests = server.received_requests().await.unwrap();
        assert!(requests
            .iter()
            .all(|request| !request.headers.contains_key("consistencylevel")));
        assert!(!requests[0]
            .url
            .query_pairs()
            .any(|(name, _)| name == "$count"));
    }

    #[tokio::test]
    async fn an_address_held_by_two_groups_is_refused() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    graph_group_json("00000000-0000-4000-8000-0000000000c2", "First"),
                    graph_group_json("00000000-0000-4000-8000-0000000000c3", "Second")
                ]
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_group("list@example.test")
            .await
            .unwrap_err();
        assert!(
            matches!(error, EntraError::AmbiguousGroup { .. }),
            "{error}"
        );
        assert_eq!(error.metadata(), ("AmbiguousGroup", 0));
    }

    #[tokio::test]
    async fn a_missing_group_is_group_not_found_by_address_and_by_id() {
        let server = MockServer::start().await;
        let group_id = "00000000-0000-4000-8000-0000000000c4";
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{group_id}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not found"}
            })))
            .mount(&server)
            .await;

        let graph = client(&server).await;
        for key in ["nobody@example.test", group_id] {
            let error = graph.get_group(key).await.unwrap_err();
            assert!(
                matches!(error, EntraError::GroupNotFound { .. }),
                "{key}: {error}"
            );
            assert_eq!(error.metadata(), ("ResourceNotFound", 404));
        }
    }

    #[tokio::test]
    async fn group_members_read_both_relationships_by_object_id() {
        let server = MockServer::start().await;
        let group_id = "00000000-0000-4000-8000-0000000000c5";
        for (relation, members) in [
            (
                "transitiveMembers",
                json!([
                    {"@odata.type": "#microsoft.graph.user", "id": "00000000-0000-4000-8000-0000000000d1", "displayName": "Direct Person"},
                    {"@odata.type": "#microsoft.graph.user", "id": "00000000-0000-4000-8000-0000000000d2", "displayName": "Nested Person"}
                ]),
            ),
            (
                "members",
                json!([
                    {"@odata.type": "#microsoft.graph.user", "id": "00000000-0000-4000-8000-0000000000d1", "displayName": "Direct Person"}
                ]),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/v1.0/groups/{group_id}/{relation}")))
                .and(query_param("$select", MEMBER_FIELDS.join(",")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": members})))
                .expect(1)
                .mount(&server)
                .await;
        }

        let (transitive, direct) = client(&server)
            .await
            .get_group_members(group_id, "list@example.test")
            .await
            .unwrap();
        assert_eq!(transitive.len(), 2);
        assert_eq!(direct.len(), 1);
    }

    #[tokio::test]
    async fn refused_owner_read_names_the_group_scope() {
        let server = MockServer::start().await;
        let group_id = "00000000-0000-4000-8000-0000000000c6";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/groups/{group_id}/owners")))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}
            })))
            .mount(&server)
            .await;

        let error = client(&server)
            .await
            .get_group_owners(group_id, "list@example.test")
            .await
            .unwrap_err();
        assert!(error.is_authorization_failure());
        assert!(
            error.to_string().contains("GroupMember.Read.All"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn deleted_groups_are_listed_and_read_from_the_deleted_items() {
        let server = MockServer::start().await;
        let id = "00000000-0000-4000-8000-000000000031";
        let deleted = json!({
            "@odata.type": "#microsoft.graph.group",
            "id": id,
            "displayName": "Old Project",
            "description": null,
            "mail": null,
            "mailEnabled": false,
            "securityEnabled": false,
            "groupTypes": [],
            "onPremisesSyncEnabled": null,
            "createdDateTime": "2026-12-01T09:00:00Z",
            "deletedDateTime": "2026-12-30T11:33:04Z"
        });
        Mock::given(method("GET"))
            .and(path("/v1.0/directory/deletedItems/microsoft.graph.group"))
            .and(query_param("$top", "999"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "value": [deleted.clone()] })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directory/deletedItems/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(deleted))
            .mount(&server)
            .await;
        let missing = "00000000-0000-4000-8000-000000000032";
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/directory/deletedItems/{missing}")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "not there"}
            })))
            .mount(&server)
            .await;
        let graph = client(&server).await;
        let listed = graph.list_deleted_groups().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].deleted_date_time, "2026-12-30T11:33:04Z");
        let record = crate::model::DeletedGroupRecord::from(listed[0].clone());
        // Graph returns a deleted security group with `securityEnabled`
        // false, as above, so the record claims no kind.
        let shown = serde_json::to_value(&record).unwrap();
        assert_eq!(shown["deletedDateTime"], "2026-12-30T11:33:04Z");
        assert!(shown.get("kind").is_none(), "{shown}");
        let found = graph.get_deleted_group(id.parse().unwrap()).await.unwrap();
        assert_eq!(found.group.display_name, "Old Project");
        let error = graph
            .get_deleted_group(missing.parse().unwrap())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("entra group deleted"), "{error}");
    }

    #[tokio::test]
    async fn group_search_matches_name_mail_and_alias_prefixes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/groups"))
            .and(query_param(
                "$filter",
                "startswith(displayName,'O''Brien') or startswith(mail,'O''Brien') or proxyAddresses/any(p:startswith(p,'smtp:o''brien'))",
            ))
            .and(query_param("$top", "5"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [graph_group_json("00000000-0000-4000-8000-0000000000c7", "O'Brien List")]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let found = client(&server)
            .await
            .search_groups("O'Brien", 5)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
    }

    #[tokio::test]
    async fn the_registration_report_sends_the_fixed_filter_and_unwraps_one_row() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/reports/authenticationMethods/userRegistrationDetails",
            ))
            .and(query_param("$filter", "isMfaRegistered eq false"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "00000000-0000-4000-8000-000000000001", "isMfaRegistered": false}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/reports/authenticationMethods/userRegistrationDetails/00000000-0000-4000-8000-000000000001",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#x",
                "value": {"id": "00000000-0000-4000-8000-000000000001", "isMfaRegistered": true}
            })))
            .mount(&server)
            .await;
        let graph = client(&server).await;
        let rows = graph
            .registration_details(Some("isMfaRegistered eq false"))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let row = graph
            .registration_detail("00000000-0000-4000-8000-000000000001")
            .await
            .unwrap();
        assert_eq!(row["isMfaRegistered"], true);
        assert!(row.get("@odata.context").is_none());
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .registration_detail("00000000-0000-4000-8000-000000000002")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("without the user's object id"));
    }

    #[tokio::test]
    async fn a_refused_registration_report_names_the_scope_role_and_licence() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/reports/authenticationMethods/userRegistrationDetails",
            ))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authentication_RequestFromUnsupportedUserRole", "message": "no"}
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .await
            .registration_details(None)
            .await
            .unwrap_err();
        assert!(error.is_authorization_failure(), "{error}");
        assert_eq!(
            error.metadata(),
            ("Authentication_RequestFromUnsupportedUserRole", 403)
        );
        let message = error.to_string();
        assert!(message.contains("AuditLog.Read.All"), "{message}");
        assert!(message.contains("Reports Reader"), "{message}");
        assert!(message.contains("P1 or P2"), "{message}");
    }

    #[tokio::test]
    async fn a_domain_without_federation_settings_is_none_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/domains/managed.example.test/federationConfiguration",
            ))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "none"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/domains/fed.example.test/federationConfiguration",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"federatedIdpMfaBehavior": "rejectMfaByFederatedIdp"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/domains/empty.example.test/federationConfiguration",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/domains/refused.example.test/federationConfiguration",
            ))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "no"}
            })))
            .mount(&server)
            .await;
        let graph = client(&server).await;
        let missing = graph
            .domain_federation("managed.example.test")
            .await
            .unwrap_err();
        assert!(missing.is_not_found());
        assert_eq!(missing.metadata(), ("ResourceNotFound", 404));
        assert!(graph
            .domain_federation("empty.example.test")
            .await
            .unwrap()
            .is_none());
        let settings = graph
            .domain_federation("fed.example.test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            settings["federatedIdpMfaBehavior"],
            "rejectMfaByFederatedIdp"
        );
        let error = graph
            .domain_federation("refused.example.test")
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("Domain-InternalFederation.Read.All"));
        assert!(error.to_string().contains("--domains"));
        for bad in ["", "..", "."] {
            assert!(graph.domain_federation(bad).await.is_err());
        }
    }

    #[tokio::test]
    async fn policy_reads_use_their_routes_and_name_policy_read_all_on_refusal() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/identity/conditionalAccess/policies"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{"id": "00000000-0000-4000-8000-000000000001", "state": "enabled"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy",
            ))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "AccessDenied", "message": "no"}
            })))
            .mount(&server)
            .await;
        let graph = client(&server).await;
        assert_eq!(graph.conditional_access_policies().await.unwrap().len(), 1);
        let error = graph.security_defaults().await.unwrap_err();
        assert!(error.is_permission(), "{error}");
        assert!(error.to_string().contains("Policy.Read.All"));
        assert!(error.to_string().contains("--policies"));
        assert_eq!(error.metadata(), ("AccessDenied", 403));
    }

    #[tokio::test]
    async fn role_holders_keep_tenant_wide_assignments_and_mark_groups() {
        let server = MockServer::start().await;
        let role = Uuid::parse_str("00000000-0000-4000-8000-0000000000b1").unwrap();
        Mock::given(method("GET"))
            .and(path("/v1.0/roleManagement/directory/roleAssignments"))
            .and(query_param(
                "$filter",
                "roleDefinitionId eq '00000000-0000-4000-8000-0000000000b1'",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"principalId": "u1", "directoryScopeId": "/",
                 "principal": {"@odata.type": "#microsoft.graph.user", "id": "u1"}},
                {"principalId": "g1", "directoryScopeId": "/",
                 "principal": {"@odata.type": "#microsoft.graph.group", "id": "g1"}},
                {"principalId": "u2", "directoryScopeId": "/administrativeUnits/x",
                 "principal": {"@odata.type": "#microsoft.graph.user", "id": "u2"}}
            ]})))
            .mount(&server)
            .await;
        let graph = client(&server).await;
        assert_eq!(
            graph.role_assignment_principals(role).await.unwrap(),
            vec![
                ("u1".to_owned(), PrincipalKind::Other),
                ("g1".to_owned(), PrincipalKind::Group)
            ]
        );
    }

    #[tokio::test]
    async fn refused_group_and_role_reads_name_their_permissions() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "no"}
            })))
            .mount(&server)
            .await;
        let graph = client(&server).await;
        let id = Uuid::parse_str("00000000-0000-4000-8000-0000000000a1").unwrap();
        let group = graph.group_transitive_member_ids(id).await.unwrap_err();
        assert!(group.is_authorization_failure());
        assert!(group.to_string().contains("GroupMember.Read.All"));
        let role = graph.role_assignment_principals(id).await.unwrap_err();
        assert!(role.is_authorization_failure());
        assert!(role.to_string().contains("RoleManagement.Read.Directory"));
    }
}
