use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use jiff::{SignedDuration, Timestamp};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use url::Url;
use uuid::Uuid;

use crate::config::{self, atomic_write};
use crate::error::{EntraError, Result};
use crate::output::sanitize_multiline;
use crate::secrets::{delete_value, get_value, store_value, token_key, CredentialStore};

pub const SCOPE_USER: &str = "User.Read";
pub const SCOPE_USER_READ_BASIC_ALL: &str = "User.ReadBasic.All";
pub const SCOPE_USER_READ_ALL: &str = "User.Read.All";
pub const SCOPE_AUDIT_LOG_READ_ALL: &str = "AuditLog.Read.All";
pub const SCOPE_GROUP_MEMBER_READ_ALL: &str = "GroupMember.Read.All";
pub const SCOPE_USER_LIFECYCLE_READ_ALL: &str = "User-LifeCycleInfo.Read.All";
pub const SCOPE_LICENSE_ASSIGNMENT_READ_ALL: &str = "LicenseAssignment.Read.All";
pub const SCOPE_REPORTS_READ_ALL: &str = "Reports.Read.All";
pub const SCOPE_REPORT_SETTINGS_READ_ALL: &str = "ReportSettings.Read.All";
pub const SCOPE_DOMAIN_READ_ALL: &str = "Domain.Read.All";
pub const SCOPE_DOMAIN_INTERNAL_FEDERATION_READ_ALL: &str = "Domain-InternalFederation.Read.All";
pub const SCOPE_POLICY_READ_ALL: &str = "Policy.Read.All";
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
/// The one audit permission that returns eDiscovery audit records. Each
/// single-service `AuditLogsQuery-*` permission creates queries that succeed
/// with no records, so only this one is requested.
pub const SCOPE_AUDIT_LOGS_QUERY_READ_ALL: &str = "AuditLogsQuery.Read.All";

const AUTHORITY_BASE: &str = "https://login.microsoftonline.com";
const GRAPH_ME_URL: &str = "https://graph.microsoft.com/v1.0/me";
const GRAPH_RESOURCE_PREFIX: &str = "https://graph.microsoft.com/";
const MAX_OAUTH_RESPONSE: usize = 100 * 1024;
const EXPIRY_SKEW_SECS: i64 = 60;

pub fn default_scopes() -> Vec<String> {
    [SCOPE_OFFLINE_ACCESS, SCOPE_USER, SCOPE_USER_READ_BASIC_ALL]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

pub fn directory_scopes() -> Vec<String> {
    let mut scopes = default_scopes();
    scopes.extend([SCOPE_USER_READ_ALL, SCOPE_AUDIT_LOG_READ_ALL].map(str::to_owned));
    scopes
}

/// Exactly what the audit sign-in requests: a refresh token, the account's
/// own profile to learn its address, and the audit permission.
pub fn audit_scopes() -> Vec<String> {
    [
        SCOPE_OFFLINE_ACCESS,
        SCOPE_USER,
        SCOPE_AUDIT_LOGS_QUERY_READ_ALL,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Whether a scope is an audit scope: its name, after any resource prefix
/// (`https://graph.microsoft.com/`, a resource's application id, or any
/// other URI ending in `/`), begins with `auditlogsquery` in any case. Entra's
/// own `AuditLog.Read.All` is not one.
pub fn is_audit_scope(scope: &str) -> bool {
    let name = scope.trim().rsplit('/').next().unwrap_or_default();
    name.to_ascii_lowercase().starts_with("auditlogsquery")
}

/// The audit scopes in a scope list or space-separated scope string.
pub fn audit_scopes_in<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    scopes
        .into_iter()
        .flat_map(str::split_whitespace)
        .filter(|scope| is_audit_scope(scope))
        .map(str::to_owned)
        .collect()
}

/// Refuses requested scopes that include an audit scope. The everyday
/// sign-in never asks for one, so that its credential cannot carry the
/// audit permission.
pub fn refuse_audit_scopes(scopes: &[String]) -> Result<()> {
    match audit_scopes_in(scopes.iter().map(String::as_str))
        .into_iter()
        .next()
    {
        Some(scope) => Err(EntraError::AuditScopeRefused { scope }),
        None => Ok(()),
    }
}

/// Whether a granted scope string includes the audit permission that
/// returns eDiscovery records.
pub fn grants_audit_permission(scope: &str) -> bool {
    scope.split_whitespace().any(|granted| {
        granted
            .rsplit('/')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(SCOPE_AUDIT_LOGS_QUERY_READ_ALL))
    })
}

/// The optional permission sets a login or refresh can add to the defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScopeFlags {
    pub directory: bool,
    pub lifecycle: bool,
    pub groups: bool,
    pub licences: bool,
    pub reports: bool,
    pub domains: bool,
    pub policies: bool,
}

impl ScopeFlags {
    /// Whether any optional permission set was asked for.
    pub fn any(self) -> bool {
        self.directory
            || self.lifecycle
            || self.groups
            || self.licences
            || self.reports
            || self.domains
            || self.policies
    }
}

/// The scopes a login or refresh asks for. `directory` adds full profiles and
/// sign-in activity; `lifecycle` adds full profiles and the employee leave
/// date, which Graph returns empty rather than refusing when this permission
/// is missing; `groups` adds full profiles and group memberships; `licences`
/// adds full profiles and the tenant's subscribed licences; `reports` adds
/// full profiles, Microsoft 365 usage reports and the report settings;
/// `domains` adds the tenant's domains and their federation settings;
/// `policies` adds Conditional Access policies and the Security Defaults
/// switch. All seven need administrator consent. The others stay outside
/// `directory` because a login that asks for an unconsented permission fails
/// outright, which would break `directory` wherever they have not been
/// granted.
pub fn requested_scopes(flags: ScopeFlags, extras: &[String]) -> Vec<String> {
    let mut base = if flags.directory {
        directory_scopes()
    } else {
        default_scopes()
    };
    if flags.lifecycle {
        base.extend([SCOPE_USER_READ_ALL, SCOPE_USER_LIFECYCLE_READ_ALL].map(str::to_owned));
    }
    if flags.groups {
        base.extend([SCOPE_USER_READ_ALL, SCOPE_GROUP_MEMBER_READ_ALL].map(str::to_owned));
    }
    if flags.licences {
        base.extend([SCOPE_USER_READ_ALL, SCOPE_LICENSE_ASSIGNMENT_READ_ALL].map(str::to_owned));
    }
    if flags.reports {
        base.extend(
            [
                SCOPE_USER_READ_ALL,
                SCOPE_REPORTS_READ_ALL,
                SCOPE_REPORT_SETTINGS_READ_ALL,
            ]
            .map(str::to_owned),
        );
    }
    if flags.domains {
        base.extend(
            [
                SCOPE_DOMAIN_READ_ALL,
                SCOPE_DOMAIN_INTERNAL_FEDERATION_READ_ALL,
            ]
            .map(str::to_owned),
        );
    }
    if flags.policies {
        base.push(SCOPE_POLICY_READ_ALL.to_owned());
    }
    merge_scopes(base, extras)
}

pub fn merge_scopes(base: Vec<String>, extras: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    base.into_iter()
        .chain(extras.iter().cloned())
        .filter_map(|scope| {
            let trimmed = scope.trim();
            if trimmed.is_empty() || !seen.insert(trimmed.to_ascii_lowercase()) {
                None
            } else {
                Some(trimmed.to_owned())
            }
        })
        .collect()
}

/// The scope string for an explicit refresh: the requested scopes, then any
/// stored scope not among them. Microsoft may report a granted Graph scope
/// with the resource URI in front, so that prefix is removed before the
/// case-insensitive comparison.
fn additive_scope(requested: &[String], stored: &str) -> String {
    let stored: Vec<String> = stored
        .split_whitespace()
        .map(|scope| {
            let lower = scope.to_ascii_lowercase();
            if lower.starts_with(GRAPH_RESOURCE_PREFIX) {
                scope[GRAPH_RESOURCE_PREFIX.len()..].to_owned()
            } else {
                scope.to_owned()
            }
        })
        .collect();
    merge_scopes(requested.to_vec(), &stored).join(" ")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub email: String,
    pub display_name: String,
    pub tenant_id: String,
    pub client_id: String,
    pub login_time: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct TokenData {
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
}

/// Leaves both tokens out, so a debug print can never leak them.
impl std::fmt::Debug for TokenData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenData")
            .field("expires_at", &self.expires_at)
            .field("email", &self.email)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl TokenData {
    /// The recorded expiry. Any RFC 3339 offset is read, since releases
    /// built on another time library wrote `+00:00` where this writes `Z`.
    fn parsed_expiry(&self) -> Option<Timestamp> {
        self.expires_at.parse().ok()
    }

    fn needs_refresh(&self) -> bool {
        if self.access_token.is_empty() {
            return true;
        }
        if self.expires_at.is_empty() {
            return false;
        }
        self.parsed_expiry().is_none_or(|expiry| {
            expiry <= Timestamp::now() + SignedDuration::from_secs(EXPIRY_SKEW_SECS)
        })
    }

    fn is_hard_expired(&self) -> bool {
        if self.access_token.is_empty() {
            return true;
        }
        if self.expires_at.is_empty() {
            return false;
        }
        self.parsed_expiry()
            .is_none_or(|expiry| expiry <= Timestamp::now())
    }
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
    #[serde(default)]
    #[serde(rename = "token_type")]
    _token_type: String,
    #[serde(default)]
    scope: String,
}

fn default_expires_in() -> u64 {
    3600
}

fn safe_expires_in(value: u64) -> i64 {
    if value == 0 || value > 86_400 {
        3_600
    } else {
        value as i64
    }
}

fn refreshed_token_data(
    email: &str,
    previous: &TokenData,
    response: TokenResponse,
    requested_scope: Option<&str>,
) -> TokenData {
    TokenData {
        access_token: response.access_token,
        refresh_token: if response.refresh_token.is_empty() {
            previous.refresh_token.clone()
        } else {
            response.refresh_token
        },
        expires_at: expiry_after(safe_expires_in(response.expires_in)),
        email: email.to_owned(),
        scope: if response.scope.is_empty() {
            requested_scope.unwrap_or(&previous.scope).to_owned()
        } else {
            response.scope
        },
    }
}

#[derive(Debug, Deserialize)]
struct OAuthError {
    error: String,
    #[serde(default)]
    error_description: String,
}

#[derive(Debug, Deserialize)]
struct DeviceCodeResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default = "default_device_expiry")]
    expires_in: u64,
    #[serde(default = "default_poll_interval")]
    interval: u64,
}

fn default_device_expiry() -> u64 {
    900
}

fn default_poll_interval() -> u64 {
    5
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MeResponse {
    #[serde(default)]
    mail: String,
    #[serde(default)]
    user_principal_name: String,
    #[serde(default)]
    display_name: String,
}

/// How an interactive sign-in completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInFlow {
    DeviceCode,
    Browser,
}

/// A completed audit sign-in. It holds the refresh token only; the access
/// token used to read the profile is dropped.
#[derive(Clone)]
pub struct AuditSignIn {
    pub email: String,
    pub display_name: String,
    /// The scope the identity platform reported, or empty when it reported
    /// none.
    pub granted_scope: String,
    pub refresh_token: String,
}

impl std::fmt::Debug for AuditSignIn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditSignIn")
            .field("email", &self.email)
            .field("granted_scope", &self.granted_scope)
            .finish_non_exhaustive()
    }
}

/// An access token redeemed from the audit refresh token, held in memory
/// only, and the refresh token to store if the identity platform rotated it.
#[derive(Clone)]
pub struct AuditRedemption {
    pub access_token: String,
    pub rotated_refresh_token: Option<String>,
    pub granted_scope: String,
}

impl std::fmt::Debug for AuditRedemption {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditRedemption")
            .field("rotated", &self.rotated_refresh_token.is_some())
            .field("granted_scope", &self.granted_scope)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Authenticator {
    store: Arc<dyn CredentialStore>,
    client_id: String,
    tenant_id: String,
    http: reqwest::Client,
    authority_base: Url,
    graph_me_url: Url,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authenticator")
            .field("client_id", &self.client_id)
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}

impl Authenticator {
    pub fn new(
        store: Arc<dyn CredentialStore>,
        client_id: impl Into<String>,
        tenant_id: impl Into<String>,
    ) -> Result<Self> {
        Ok(Self {
            store,
            client_id: client_id.into(),
            tenant_id: tenant_id.into(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            authority_base: Url::parse(AUTHORITY_BASE)?,
            graph_me_url: Url::parse(GRAPH_ME_URL)?,
        })
    }

    #[doc(hidden)]
    pub fn with_endpoints(mut self, authority_base: Url, graph_me_url: Url) -> Self {
        self.authority_base = authority_base;
        self.graph_me_url = graph_me_url;
        self
    }

    pub async fn login_device_code(&self, scopes: &[String], verbose: bool) -> Result<AccountInfo> {
        refuse_audit_scopes(scopes)?;
        self.validate_ids()?;
        let token = self.device_code_token(scopes, verbose).await?;
        self.finish_login(token, scopes).await
    }

    async fn device_code_token(&self, scopes: &[String], verbose: bool) -> Result<TokenResponse> {
        let (verifier, challenge) = generate_pkce()?;
        let response = self
            .http
            .post(self.endpoint("devicecode")?)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("scope", scopes.join(" ").as_str()),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await?;
        let status = response.status();
        let body = bounded_body(response, MAX_OAUTH_RESPONSE).await?;
        if status != StatusCode::OK {
            return Err(oauth_error("device code request failed", status, &body));
        }
        let mut code: DeviceCodeResponse = serde_json::from_slice(&body)?;
        if code.device_code.is_empty() {
            return Err(EntraError::message(
                "device code response contained empty device_code",
            ));
        }
        code.interval = code.interval.clamp(1, 120);
        code.expires_in = code.expires_in.clamp(1, 3600);
        if verbose {
            eprintln!(
                "[verbose] device code response: expires_in={} interval={} verification_uri={}",
                code.expires_in,
                code.interval,
                sanitize_multiline(&code.verification_uri)
            );
            eprintln!(
                "[verbose] client_id={} tenant={} scopes={}",
                self.client_id,
                self.tenant_id,
                scopes.join(" ")
            );
        }
        eprintln!(
            "\nTo sign in, open a browser to:\n  {}\n\nEnter the code: {}\n\nWaiting for authentication...",
            sanitize_multiline(&code.verification_uri),
            sanitize_multiline(&code.user_code)
        );
        let token = self
            .poll_for_token(&code, &verifier, verbose)
            .await
            .map_err(|error| error.context("polling for token"))?;
        eprint!("\r\x1b[K");
        Ok(token)
    }

    pub async fn login_browser(&self, scopes: &[String], verbose: bool) -> Result<AccountInfo> {
        refuse_audit_scopes(scopes)?;
        self.validate_ids()?;
        let token = self.browser_token(scopes, verbose).await?;
        self.finish_login(token, scopes).await
    }

    async fn browser_token(&self, scopes: &[String], verbose: bool) -> Result<TokenResponse> {
        let (verifier, challenge) = generate_pkce()?;
        let state = random_urlsafe(24)?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| {
                EntraError::Io(error).context(
                    "starting loopback listener for browser login (rerun without --browser to use device code flow)",
                )
            })?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://localhost:{port}/callback");
        let authorize = self.authorization_url(&redirect_uri, scopes, &state, &challenge)?;
        if verbose {
            eprintln!("[verbose] loopback listener on port {port}");
            eprintln!(
                "[verbose] client_id={} tenant={} scopes={}",
                self.client_id,
                self.tenant_id,
                scopes.join(" ")
            );
        }
        eprintln!(
            "\nOpening your browser to sign in. If it does not open, visit:\n  {authorize}\n\nWaiting for authentication..."
        );
        if webbrowser::open(authorize.as_str()).is_err() {
            eprintln!("warning: could not open the system browser");
        }
        let code = timeout(Duration::from_secs(900), receive_callback(listener, &state))
            .await
            .map_err(|_| {
                EntraError::message(
                    "timed out waiting for browser authentication; rerun without --browser to use device code flow",
                )
            })??;
        self.exchange_code(&code, &redirect_uri, &verifier, scopes)
            .await
    }

    /// Signs in through the audit registration with exactly the audit
    /// scopes, and returns the result without storing anything: the audit
    /// credential goes to the protected store, never to this
    /// authenticator's credential store.
    pub async fn sign_in_audit(&self, flow: SignInFlow, verbose: bool) -> Result<AuditSignIn> {
        self.validate_ids()?;
        let scopes = audit_scopes();
        let token = match flow {
            SignInFlow::DeviceCode => self.device_code_token(&scopes, verbose).await?,
            SignInFlow::Browser => self.browser_token(&scopes, verbose).await?,
        };
        if token.refresh_token.is_empty() {
            return Err(EntraError::message(
                "no refresh token returned; ensure the offline_access scope was granted",
            ));
        }
        let (email, display_name) = self.signed_in_profile(&token.access_token).await?;
        Ok(AuditSignIn {
            email,
            display_name,
            granted_scope: token.scope,
            refresh_token: token.refresh_token,
        })
    }

    /// Redeems an audit refresh token for an access token with the audit
    /// scopes. Nothing is stored here.
    pub async fn redeem_audit(
        &self,
        refresh_token: &str,
        verbose: bool,
    ) -> Result<AuditRedemption> {
        self.validate_ids()?;
        let scope = audit_scopes().join(" ");
        let response = self
            .refresh_access_token(refresh_token, Some(&scope), verbose)
            .await
            .map_err(|error| error.context("redeeming the audit sign-in"))?;
        let rotated_refresh_token = (!response.refresh_token.is_empty()
            && response.refresh_token != refresh_token)
            .then_some(response.refresh_token);
        Ok(AuditRedemption {
            access_token: response.access_token,
            rotated_refresh_token,
            granted_scope: response.scope,
        })
    }

    pub async fn access_token(&self, email: &str, verbose: bool) -> Result<String> {
        Ok(self.current_token(email, verbose).await?.access_token)
    }

    /// The token a command should use: the stored one, or a fresh one when
    /// it is near expiry. A refreshed token is returned even if it could not
    /// be stored, so its `expires_at` describes the token actually in use,
    /// which may differ from what is stored.
    pub async fn current_token(&self, email: &str, verbose: bool) -> Result<TokenData> {
        self.validate_ids()?;
        let data = self.load_token(email)?;
        if !data.needs_refresh() {
            return Ok(data);
        }
        let scope = (!data.scope.is_empty()).then_some(data.scope.as_str());
        match self
            .refresh_access_token(&data.refresh_token, scope, verbose)
            .await
        {
            Ok(response) => {
                // Checked here, not inside the refresh call, so the fallback
                // to the current token below cannot swallow the refusal.
                refuse_everyday_grant(email, &response.scope)?;
                let refreshed = refreshed_token_data(email, &data, response, scope);
                if let Err(error) = self.store_token(email, &refreshed) {
                    if verbose {
                        eprintln!(
                            "[verbose] refreshed token is usable but could not be persisted: {}",
                            sanitize_multiline(&error.to_string())
                        );
                    }
                }
                Ok(refreshed)
            }
            Err(error) if !data.is_hard_expired() => {
                if verbose {
                    eprintln!(
                        "[verbose] early token refresh failed; using the current token until its hard expiry: {}",
                        sanitize_multiline(&error.to_string())
                    );
                }
                Ok(data)
            }
            Err(error) => Err(error.context(format!("refreshing expired token for {email}"))),
        }
    }

    /// Force a non-interactive refresh. Unlike the background refresh path,
    /// persistence failure is fatal because updating the stored credential is
    /// the command's purpose. Requested scopes are added to the stored ones,
    /// never substituted for them, so asking for one new permission cannot
    /// silently drop another; signing in again is the way to narrow a token.
    pub async fn refresh(
        &self,
        email: &str,
        scopes: Option<&[String]>,
        verbose: bool,
    ) -> Result<TokenData> {
        if let Some(scopes) = scopes {
            refuse_audit_scopes(scopes)?;
        }
        self.validate_ids()?;
        let data = self.load_token(email)?;
        let explicit_scope = scopes
            .filter(|values| !values.is_empty())
            .map(|values| additive_scope(values, &data.scope));
        let scope = explicit_scope
            .as_deref()
            .or_else(|| (!data.scope.is_empty()).then_some(data.scope.as_str()));
        let response = self
            .refresh_access_token(&data.refresh_token, scope, verbose)
            .await?;
        refuse_everyday_grant(email, &response.scope)?;
        let refreshed = refreshed_token_data(email, &data, response, scope);
        self.store_token(email, &refreshed)?;
        Ok(refreshed)
    }

    pub fn logout(&self, email: &str) -> Result<()> {
        let path = account_file_path(email)?;
        delete_value(self.store.as_ref(), &token_key(email))
            .map_err(|error| error.context(format!("deleting token for {email}")))?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountInfo>> {
        list_accounts()
    }

    async fn poll_for_token(
        &self,
        code: &DeviceCodeResponse,
        verifier: &str,
        verbose: bool,
    ) -> Result<TokenResponse> {
        let mut interval = code.interval;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(code.expires_in);
        loop {
            sleep(Duration::from_secs(interval)).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(EntraError::message(
                    "device code expired before login completed",
                ));
            }
            let response = self
                .http
                .post(self.endpoint("token")?)
                .form(&[
                    ("client_id", self.client_id.as_str()),
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", code.device_code.as_str()),
                    ("code_verifier", verifier),
                ])
                .send()
                .await?;
            let status = response.status();
            let body = bounded_body(response, MAX_OAUTH_RESPONSE).await?;
            if status == StatusCode::OK {
                let token: TokenResponse = serde_json::from_slice(&body)?;
                if token.access_token.is_empty() {
                    return Err(EntraError::message(
                        "token response contained empty access token",
                    ));
                }
                return Ok(token);
            }
            let parsed = serde_json::from_slice::<OAuthError>(&body).ok();
            if verbose {
                if let Some(error) = &parsed {
                    eprintln!(
                        "[verbose] poll response: status={} error={} description={}",
                        status,
                        sanitize_multiline(&error.error),
                        sanitize_multiline(&error.error_description)
                    );
                }
            }
            match parsed.as_ref().map(|error| error.error.as_str()) {
                Some("authorization_pending") => continue,
                Some("slow_down") => {
                    interval = (interval + 5).min(120);
                    continue;
                }
                Some("access_denied" | "invalid_grant") => {
                    let base = oauth_error("token request failed", status, &body);
                    return Err(EntraError::message(format!(
                        "{base} (if your organization blocks device code flow or requires a compliant device, retry with --browser)"
                    )));
                }
                _ => return Err(oauth_error("token request failed", status, &body)),
            }
        }
    }

    async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
        scopes: &[String],
    ) -> Result<TokenResponse> {
        let response = self
            .http
            .post(self.endpoint("token")?)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier),
                ("scope", scopes.join(" ").as_str()),
            ])
            .send()
            .await?;
        let status = response.status();
        let body = bounded_body(response, MAX_OAUTH_RESPONSE).await?;
        if status != StatusCode::OK {
            return Err(oauth_error("code exchange failed", status, &body));
        }
        let token: TokenResponse = serde_json::from_slice(&body)?;
        if token.access_token.is_empty() {
            return Err(EntraError::message(
                "code exchange response contained empty access token",
            ));
        }
        Ok(token)
    }

    async fn refresh_access_token(
        &self,
        refresh_token: &str,
        scope: Option<&str>,
        verbose: bool,
    ) -> Result<TokenResponse> {
        let mut form = vec![
            ("client_id", self.client_id.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if let Some(scope) = scope {
            form.push(("scope", scope));
        }
        let response = self
            .http
            .post(self.endpoint("token")?)
            .form(&form)
            .send()
            .await?;
        let status = response.status();
        let body = bounded_body(response, MAX_OAUTH_RESPONSE).await?;
        if status != StatusCode::OK {
            if verbose {
                eprintln!("[verbose] refresh failed: status={status}");
            }
            return Err(oauth_error("refresh token failed", status, &body));
        }
        if verbose {
            eprintln!("[verbose] token refresh successful");
        }
        let token: TokenResponse = serde_json::from_slice(&body)?;
        if token.access_token.is_empty() {
            return Err(EntraError::message(
                "refresh response contained empty access token",
            ));
        }
        Ok(token)
    }

    async fn finish_login(
        &self,
        token: TokenResponse,
        requested_scopes: &[String],
    ) -> Result<AccountInfo> {
        if token.refresh_token.is_empty() {
            return Err(EntraError::message(
                "no refresh token returned; ensure the offline_access scope was granted",
            ));
        }
        // Refused before the profile request, so an audit-scoped token is
        // never sent anywhere. The address is not known yet.
        refuse_everyday_grant("the account signing in", &token.scope)?;
        let (email, display_name) = self.signed_in_profile(&token.access_token).await?;
        // Checked before the token is stored, so a refused address never
        // leaves a credential with no account file to find it by.
        account_file_path(&email)?;
        self.store_token(
            &email,
            &TokenData {
                access_token: token.access_token,
                refresh_token: token.refresh_token,
                expires_at: expiry_after(safe_expires_in(token.expires_in)),
                email: email.clone(),
                scope: if token.scope.is_empty() {
                    requested_scopes.join(" ")
                } else {
                    token.scope
                },
            },
        )?;
        let info = AccountInfo {
            email,
            display_name,
            tenant_id: self.tenant_id.clone(),
            client_id: self.client_id.clone(),
            login_time: system_time_rfc3339(),
        };
        save_account(&info)?;
        Ok(info)
    }

    /// The address (primary mail, else sign-in name, in lower case) and
    /// display name of the account an access token belongs to.
    async fn signed_in_profile(&self, access_token: &str) -> Result<(String, String)> {
        let response = self
            .http
            .get(self.graph_me_url.clone())
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = response.status();
        let body = bounded_body(response, MAX_OAUTH_RESPONSE).await?;
        if status != StatusCode::OK {
            return Err(EntraError::message(format!(
                "profile request failed with status {}",
                status.as_u16()
            )));
        }
        let me: MeResponse = serde_json::from_slice(&body)?;
        let email = if me.mail.is_empty() {
            me.user_principal_name
        } else {
            me.mail
        }
        .to_ascii_lowercase();
        if email.is_empty() {
            return Err(EntraError::message(
                "profile response contained no mail or userPrincipalName",
            ));
        }
        Ok((email, me.display_name))
    }

    fn load_token(&self, email: &str) -> Result<TokenData> {
        let raw = get_value(self.store.as_ref(), &token_key(email))?;
        let data: TokenData = serde_json::from_str(&raw)?;
        if data.refresh_token.is_empty() {
            return Err(EntraError::message(
                "stored token data contains empty refresh token",
            ));
        }
        refuse_everyday_grant(email, &data.scope)?;
        Ok(data)
    }

    fn store_token(&self, email: &str, data: &TokenData) -> Result<()> {
        store_value(
            self.store.as_ref(),
            &token_key(email),
            &serde_json::to_string(data)?,
        )
        .map_err(|error| error.context("storing token in keyring"))
    }

    fn endpoint(&self, leaf: &str) -> Result<Url> {
        let mut url = self.authority_base.clone();
        url.path_segments_mut()
            .map_err(|_| EntraError::message("authority URL cannot hold path segments"))?
            .pop_if_empty()
            .push(&self.tenant_id)
            .push("oauth2")
            .push("v2.0")
            .push(leaf);
        Ok(url)
    }

    fn authorization_url(
        &self,
        redirect_uri: &str,
        scopes: &[String],
        state: &str,
        challenge: &str,
    ) -> Result<Url> {
        let mut authorize = self.endpoint("authorize")?;
        authorize
            .query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_mode", "query")
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("prompt", "select_account");
        Ok(authorize)
    }

    fn validate_ids(&self) -> Result<()> {
        if Uuid::parse_str(&self.client_id).is_err() {
            return Err(EntraError::message(format!(
                "invalid client ID {:?}: must be a UUID",
                self.client_id
            )));
        }
        if !matches!(
            self.tenant_id.as_str(),
            "common" | "organizations" | "consumers"
        ) && Uuid::parse_str(&self.tenant_id).is_err()
        {
            return Err(EntraError::message(format!(
                "invalid tenant ID {:?}: must be a UUID or one of: common, organizations, consumers",
                self.tenant_id
            )));
        }
        Ok(())
    }
}

/// Refuses an everyday token whose granted scope includes an audit scope.
/// It can arrive only if the audit permission was consented on the everyday
/// registration, because the identity platform may return every consented
/// scope whatever the sign-in asked for.
fn refuse_everyday_grant(email: &str, granted: &str) -> Result<()> {
    match audit_scopes_in([granted]).into_iter().next() {
        Some(scope) => Err(EntraError::AuditScopeInEverydayToken {
            email: email.to_owned(),
            scope,
        }),
        None => Ok(()),
    }
}

async fn receive_callback(listener: TcpListener, expected_state: &str) -> Result<String> {
    let (mut stream, _) = listener.accept().await?;
    let mut buffer = vec![0_u8; 16 * 1024];
    let read = stream.read(&mut buffer).await?;
    let request = String::from_utf8_lossy(&buffer[..read]);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| EntraError::message("browser callback was not a valid HTTP request"))?;
    let callback = Url::parse(&format!("http://localhost{target}"))?;
    let query: std::collections::HashMap<_, _> = callback.query_pairs().into_owned().collect();
    let result = callback_result(&query, expected_state);
    let (status, body) = if result.is_ok() {
        (
            "200 OK",
            "Authentication complete. You can close this window.",
        )
    } else {
        (
            "400 Bad Request",
            "Authentication failed. Return to the terminal.",
        )
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    result
}

/// Reads the authorization response from the callback's query. Entra returns
/// `state` on errors as well as on success, so the state is checked first and
/// an error is reported in Entra's own words only when the state matches.
fn callback_result(
    query: &std::collections::HashMap<String, String>,
    expected_state: &str,
) -> Result<String> {
    if query.get("state").map(String::as_str) != Some(expected_state) {
        return Err(EntraError::message(
            "browser callback state did not match; refusing the authorization response",
        ));
    }
    match (query.get("code"), query.get("error")) {
        (Some(code), None) => Ok(code.clone()),
        (_, Some(error)) => Err(EntraError::message(format!(
            "browser authentication failed: {error}: {}",
            query.get("error_description").map_or("", String::as_str)
        ))),
        (None, None) => Err(EntraError::message(
            "browser callback did not contain an authorization code",
        )),
    }
}

fn generate_pkce() -> Result<(String, String)> {
    let verifier = random_urlsafe(32)?;
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    Ok((verifier, challenge))
}

fn random_urlsafe(length: usize) -> Result<String> {
    let mut bytes = vec![0_u8; length];
    getrandom::fill(&mut bytes)
        .map_err(|error| EntraError::message(format!("generating secure random value: {error}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

async fn bounded_body(mut response: reqwest::Response, maximum: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(EntraError::message(format!(
            "response exceeds the {maximum}-byte limit"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > maximum {
            return Err(EntraError::message(format!(
                "response exceeds the {maximum}-byte limit"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn oauth_error(context: &str, status: StatusCode, body: &[u8]) -> EntraError {
    if let Ok(error) = serde_json::from_slice::<OAuthError>(body) {
        return EntraError::OAuth {
            status: status.as_u16(),
            operation: context.to_owned(),
            code: sanitize_multiline(&error.error),
            description: sanitize_multiline(&error.error_description),
        };
    }
    EntraError::message(format!("{context} with status {}", status.as_u16()))
}

/// The account file for an address. The address becomes a file name, so any
/// character that separates paths or is invalid in a Windows file name is
/// refused outright; rewriting it instead would let two different addresses
/// share one file. Everything else an address may hold, such as `!`, `#` in
/// guest sign-in names, or non-ASCII letters, is kept.
fn account_file_path(email: &str) -> Result<PathBuf> {
    const UNSAFE: &str = "/\\:*?\"<>|";
    let lowered = email.trim().to_ascii_lowercase();
    let safe = !lowered.is_empty()
        && !lowered.starts_with('.')
        && !lowered.ends_with('.')
        && !lowered.contains("..")
        && !lowered
            .chars()
            .any(|character| character.is_control() || UNSAFE.contains(character));
    if !safe {
        return Err(EntraError::message(format!(
            "account address {email:?} cannot be used as a file name"
        )));
    }
    Ok(config::accounts_dir()?.join(format!("{lowered}.json")))
}

fn save_account(info: &AccountInfo) -> Result<()> {
    config::ensure_config_dirs()?;
    atomic_write(
        &account_file_path(&info.email)?,
        &serde_json::to_vec_pretty(info)?,
    )
}

pub fn list_accounts() -> Result<Vec<AccountInfo>> {
    let directory = config::accounts_dir()?;
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut accounts: Vec<AccountInfo> = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || entry.path().extension().and_then(|value| value.to_str()) != Some("json")
        {
            continue;
        }
        match fs::read(entry.path())
            .map_err(EntraError::from)
            .and_then(|data| serde_json::from_slice(&data).map_err(Into::into))
        {
            Ok(info) => accounts.push(info),
            Err(error) => eprintln!(
                "warning: skipping account file {:?}: {}",
                entry.file_name(),
                sanitize_multiline(&error.to_string())
            ),
        }
    }
    accounts.sort_by(|left, right| left.email.cmp(&right.email));
    Ok(accounts)
}

fn system_time_rfc3339() -> String {
    Timestamp::now().to_string()
}

/// The RFC 3339 time `seconds` from now, as stored beside an access token.
fn expiry_after(seconds: i64) -> String {
    (Timestamp::now() + SignedDuration::from_secs(seconds)).to_string()
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::secrets::test_support::MemoryStore;

    use super::*;

    #[test]
    fn debug_output_never_shows_a_token() {
        let token = TokenData {
            access_token: "access-secret".into(),
            refresh_token: "refresh-secret".into(),
            email: "a@example.test".into(),
            ..TokenData::default()
        };
        let graph =
            crate::graph::GraphClient::new("bearer-secret", Duration::from_secs(1), false).unwrap();
        let shown = format!("{token:?} {graph:?}");
        for secret in ["access-secret", "refresh-secret", "bearer-secret"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("a@example.test"), "{shown}");
    }

    fn callback(pairs: &[(&str, &str)]) -> Result<String> {
        let query = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        callback_result(&query, "expected")
    }

    #[test]
    fn a_callback_error_with_the_right_state_reports_entras_reason() {
        let error = callback(&[
            ("state", "expected"),
            ("error", "access_denied"),
            ("error_description", "The user cancelled."),
        ])
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("access_denied: The user cancelled."),
            "{error}"
        );
    }

    #[test]
    fn a_callback_without_the_right_state_is_refused_whatever_it_holds() {
        for pairs in [
            &[("state", "other"), ("code", "abc")][..],
            &[("state", "other"), ("error", "access_denied")],
            &[("error", "access_denied")],
            &[("code", "abc")],
        ] {
            let error = callback(pairs).unwrap_err().to_string();
            assert!(error.contains("state did not match"), "{pairs:?}: {error}");
        }
    }

    #[test]
    fn a_callback_with_the_right_state_returns_its_code() {
        assert_eq!(
            callback(&[("state", "expected"), ("code", "abc")]).unwrap(),
            "abc"
        );
        let error = callback(&[("state", "expected")]).unwrap_err().to_string();
        assert!(
            error.contains("did not contain an authorization code"),
            "{error}"
        );
    }

    struct FailingWriteStore {
        value: String,
    }

    impl CredentialStore for FailingWriteStore {
        fn get_password(&self, _key: &str) -> Result<Option<String>> {
            Ok(Some(self.value.clone()))
        }

        fn set_password(&self, _key: &str, _value: &str) -> Result<()> {
            Err(EntraError::message("simulated keyring write failure"))
        }

        fn get_secret(&self, _key: &str) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }

        fn set_secret(&self, _key: &str, _value: &[u8]) -> Result<()> {
            Err(EntraError::message("simulated keyring write failure"))
        }

        fn delete(&self, _key: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn scope_merge_is_ordered_trimmed_and_case_insensitive() {
        let scopes = merge_scopes(
            default_scopes(),
            &[" user.read ".into(), "AuditLog.Read.All".into()],
        );
        assert_eq!(
            scopes,
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "AuditLog.Read.All"
            ]
        );
    }

    #[test]
    fn directory_scopes_include_full_profiles_and_sign_in_activity() {
        assert_eq!(
            directory_scopes(),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "AuditLog.Read.All"
            ]
        );
    }

    #[test]
    fn account_files_are_named_only_by_plain_addresses() {
        let file = |email: &str| {
            account_file_path(email)
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        };
        assert_eq!(
            file(" Alex.Smith@Example.test ").unwrap(),
            "alex.smith@example.test.json"
        );
        assert_eq!(
            file("person_example.com#EXT#@tenant.onmicrosoft.com").unwrap(),
            "person_example.com#ext#@tenant.onmicrosoft.com.json"
        );
        for valid in [
            "o'brien@example.test",
            "alex!smith@example.test",
            "a~b^c$d%e&f=g{h}i`j@example.test",
            "zoë@example.test",
        ] {
            assert_eq!(file(valid).unwrap(), format!("{valid}.json"));
        }
        for unsafe_address in [
            "",
            "../victim@example.test",
            "evil/ben@example.test",
            "evil\\ben@example.test",
            "c:ben@example.test",
            "ben?@example.test",
            "ben|x@example.test",
            ".hidden@example.test",
            "trailing@example.test.",
            "a..b@example.test",
            "ben\u{0}@example.test",
        ] {
            assert!(file(unsafe_address).is_err(), "{unsafe_address:?}");
        }
    }

    #[test]
    fn refused_logout_address_leaves_the_stored_token_alone() {
        let account = "evil/ben@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(&token_key(account), r#"{"refresh_token":"kept"}"#)
            .unwrap();
        let auth = Authenticator::new(
            store.clone(),
            "00000000-0000-4000-8000-000000000001",
            "common",
        )
        .unwrap();

        assert!(auth.logout(account).is_err());
        assert!(store.get_password(&token_key(account)).is_ok());
    }

    #[test]
    fn lifecycle_scope_is_opt_in_and_brings_full_profiles() {
        let directory = ScopeFlags {
            directory: true,
            ..ScopeFlags::default()
        };
        let lifecycle = ScopeFlags {
            lifecycle: true,
            ..ScopeFlags::default()
        };
        assert_eq!(requested_scopes(directory, &[]), directory_scopes());
        assert!(!requested_scopes(directory, &[])
            .iter()
            .any(|scope| scope == SCOPE_USER_LIFECYCLE_READ_ALL));
        assert_eq!(
            requested_scopes(lifecycle, &[]),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "User-LifeCycleInfo.Read.All"
            ]
        );
        assert_eq!(
            requested_scopes(
                ScopeFlags {
                    directory: true,
                    lifecycle: true,
                    ..ScopeFlags::default()
                },
                &["user-lifecycleinfo.read.all".into()]
            ),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "AuditLog.Read.All",
                "User-LifeCycleInfo.Read.All"
            ]
        );
    }

    #[test]
    fn group_scope_is_opt_in_and_brings_full_profiles() {
        let groups = ScopeFlags {
            groups: true,
            ..ScopeFlags::default()
        };
        assert!(!requested_scopes(
            ScopeFlags {
                directory: true,
                lifecycle: true,
                groups: false,
                licences: true,
                reports: false,
                ..ScopeFlags::default()
            },
            &[]
        )
        .iter()
        .any(|scope| scope == SCOPE_GROUP_MEMBER_READ_ALL));
        assert_eq!(
            requested_scopes(groups, &[]),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "GroupMember.Read.All"
            ]
        );
        assert_eq!(
            requested_scopes(
                ScopeFlags {
                    directory: true,
                    groups: true,
                    ..ScopeFlags::default()
                },
                &[]
            ),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "AuditLog.Read.All",
                "GroupMember.Read.All"
            ]
        );
    }

    #[test]
    fn report_scopes_are_opt_in_and_bring_full_profiles() {
        assert_eq!(
            requested_scopes(
                ScopeFlags {
                    reports: true,
                    ..ScopeFlags::default()
                },
                &[]
            ),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "Reports.Read.All",
                "ReportSettings.Read.All"
            ]
        );
        let directory = requested_scopes(
            ScopeFlags {
                directory: true,
                ..ScopeFlags::default()
            },
            &[],
        );
        assert!(!directory.iter().any(|scope| scope.starts_with("Report")));
    }

    #[test]
    fn domain_and_policy_scopes_are_opt_in_and_need_no_full_profiles() {
        assert_eq!(
            requested_scopes(
                ScopeFlags {
                    domains: true,
                    policies: true,
                    ..ScopeFlags::default()
                },
                &[]
            ),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "Domain.Read.All",
                "Domain-InternalFederation.Read.All",
                "Policy.Read.All"
            ]
        );
        let everything_else = ScopeFlags {
            directory: true,
            lifecycle: true,
            groups: true,
            licences: true,
            reports: true,
            ..ScopeFlags::default()
        };
        assert!(!everything_else.domains && !everything_else.policies);
        assert!(!requested_scopes(everything_else, &[])
            .iter()
            .any(|scope| scope.starts_with("Domain") || scope.starts_with("Policy")));
        assert!(!ScopeFlags::default().any());
        assert!(ScopeFlags {
            policies: true,
            ..ScopeFlags::default()
        }
        .any());
    }

    #[test]
    fn licence_scope_is_opt_in_and_brings_full_profiles() {
        let everything_else = ScopeFlags {
            directory: true,
            lifecycle: true,
            groups: true,
            licences: false,
            reports: true,
            ..ScopeFlags::default()
        };
        assert!(!requested_scopes(everything_else, &[])
            .iter()
            .any(|scope| scope == SCOPE_LICENSE_ASSIGNMENT_READ_ALL));
        assert_eq!(
            requested_scopes(
                ScopeFlags {
                    licences: true,
                    ..ScopeFlags::default()
                },
                &[]
            ),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "LicenseAssignment.Read.All"
            ]
        );
        assert_eq!(
            requested_scopes(
                ScopeFlags {
                    groups: true,
                    licences: true,
                    ..ScopeFlags::default()
                },
                &[]
            ),
            vec![
                "offline_access",
                "User.Read",
                "User.ReadBasic.All",
                "User.Read.All",
                "GroupMember.Read.All",
                "LicenseAssignment.Read.All"
            ]
        );
    }

    #[test]
    fn token_data_accepts_the_existing_go_keyring_json() {
        let token: TokenData = serde_json::from_str(
            r#"{"access_token":"","refresh_token":"secret","expires_at":"0001-01-01T00:00:00Z","email":"person@example.test"}"#,
        )
        .unwrap();
        assert_eq!(token.refresh_token, "secret");
    }

    #[test]
    fn an_expiry_written_by_any_release_is_read_the_same() {
        let token = |expires_at: &str| TokenData {
            access_token: "opaque-access".into(),
            refresh_token: "refresh".into(),
            expires_at: expires_at.into(),
            ..TokenData::default()
        };
        // Earlier releases wrote a numeric offset and nanoseconds.
        for past in [
            "2020-01-01T00:00:00.123456789+00:00",
            "2020-01-01T00:00:00Z",
            "2020-01-01T01:00:00+01:00",
        ] {
            assert!(token(past).is_hard_expired(), "{past}");
        }
        for future in [
            "2999-01-01T00:00:00.123456789+00:00",
            "2999-01-01T00:00:00Z",
            "2999-01-01T00:00:00-08:00",
        ] {
            assert!(!token(future).needs_refresh(), "{future}");
        }
        // What this release writes is RFC 3339 in UTC, and it reads it back.
        let written = expiry_after(3600);
        assert!(written.ends_with('Z'), "{written}");
        assert!(!token(&written).needs_refresh());
        assert!(token(&expiry_after(EXPIRY_SKEW_SECS - 5)).needs_refresh());
        assert!(!token(&expiry_after(EXPIRY_SKEW_SECS - 5)).is_hard_expired());
    }

    #[test]
    fn token_without_expiry_is_assumed_valid_but_malformed_expiry_is_not() {
        let mut token = TokenData {
            access_token: "opaque-access".into(),
            refresh_token: "refresh".into(),
            ..TokenData::default()
        };
        assert!(!token.needs_refresh());
        assert!(!token.is_hard_expired());
        token.expires_at = "not-a-timestamp".into();
        assert!(token.needs_refresh());
        assert!(token.is_hard_expired());
    }

    #[test]
    fn account_info_accepts_the_existing_go_json() {
        let account: AccountInfo = serde_json::from_str(
            r#"{"email":"person@example.test","display_name":"Test Person","tenant_id":"tenant","client_id":"client","login_time":"2026-01-02T03:04:05Z"}"#,
        )
        .unwrap();
        assert_eq!(account.display_name, "Test Person");
        assert_eq!(account.login_time, "2026-01-02T03:04:05Z");
    }

    #[tokio::test]
    async fn reuses_a_still_valid_access_token_from_the_go_keyring_shape() {
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                &serde_json::json!({
                    "access_token": "cached-access",
                    "refresh_token": "refresh",
                    "expires_at": expiry_after(3600),
                    "email": account
                })
                .to_string(),
            )
            .unwrap();
        let auth =
            Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common").unwrap();

        assert_eq!(
            auth.access_token(account, false).await.unwrap(),
            "cached-access"
        );
    }

    #[test]
    fn pkce_values_have_the_required_shape() {
        let (verifier, challenge) = generate_pkce().unwrap();
        assert!(verifier.len() >= 43);
        assert!(!challenge.contains('='));
    }

    #[test]
    fn browser_login_forces_the_account_picker() {
        let auth = Authenticator::new(
            Arc::new(MemoryStore::default()),
            "00000000-0000-4000-8000-000000000001",
            "common",
        )
        .unwrap();
        let url = auth
            .authorization_url(
                "http://localhost:1234/callback",
                &default_scopes(),
                "state",
                "challenge",
            )
            .unwrap();
        assert!(url
            .query_pairs()
            .any(|(key, value)| key == "prompt" && value == "select_account"));
    }

    #[tokio::test]
    async fn refreshes_the_existing_token_shape_and_persists_rotation() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let client_id = "00000000-0000-4000-8000-000000000001";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                r#"{"access_token":"","refresh_token":"old-refresh","expires_at":"0001-01-01T00:00:00Z","email":"person@example.test"}"#,
            )
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=old-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access",
                "refresh_token": "new-refresh",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(store.clone(), client_id, "common")
            .unwrap()
            .with_endpoints(base.clone(), base);

        assert_eq!(
            auth.access_token(account, false).await.unwrap(),
            "new-access"
        );
        let stored: TokenData =
            serde_json::from_str(&get_value(store.as_ref(), &token_key(account)).unwrap()).unwrap();
        assert_eq!(stored.refresh_token, "new-refresh");
        assert_eq!(stored.access_token, "new-access");
        assert!(stored.expires_at.parse::<Timestamp>().is_ok());
    }

    #[tokio::test]
    async fn early_refresh_failure_keeps_a_not_yet_expired_token() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                &serde_json::json!({
                    "access_token": "still-usable",
                    "refresh_token": "old-refresh",
                    "expires_at": expiry_after(30),
                    "email": account,
                    "scope": "User.Read offline_access"
                })
                .to_string(),
            )
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(503).set_body_string("temporarily unavailable"))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common")
            .unwrap()
            .with_endpoints(base.clone(), base);

        assert_eq!(
            auth.access_token(account, false).await.unwrap(),
            "still-usable"
        );
    }

    #[tokio::test]
    async fn refresh_failure_does_not_reuse_a_hard_expired_token() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                r#"{"access_token":"expired","refresh_token":"old-refresh","expires_at":"2020-01-01T00:00:00Z","email":"person@example.test"}"#,
            )
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "refresh token revoked"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common")
            .unwrap()
            .with_endpoints(base.clone(), base);

        let error = auth.access_token(account, false).await.unwrap_err();
        assert!(error.to_string().contains("refreshing expired token"));
        assert!(error.to_string().contains("invalid_grant"));
    }

    #[tokio::test]
    async fn refresh_preserves_scope_and_refresh_token_when_response_omits_them() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                &serde_json::json!({
                    "access_token": "expired",
                    "refresh_token": "old-refresh",
                    "expires_at": "2020-01-01T00:00:00Z",
                    "email": account,
                    "scope": "User.Read.All offline_access"
                })
                .to_string(),
            )
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .and(body_string_contains("scope=User.Read.All+offline_access"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(
            store.clone(),
            "00000000-0000-4000-8000-000000000001",
            "common",
        )
        .unwrap()
        .with_endpoints(base.clone(), base);

        assert_eq!(
            auth.access_token(account, false).await.unwrap(),
            "new-access"
        );
        let stored: TokenData =
            serde_json::from_str(&get_value(store.as_ref(), &token_key(account)).unwrap()).unwrap();
        assert_eq!(stored.refresh_token, "old-refresh");
        assert_eq!(stored.scope, "User.Read.All offline_access");
    }

    #[tokio::test]
    async fn explicit_refresh_requests_the_override_and_persists_granted_scope() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                r#"{"access_token":"old","refresh_token":"old-refresh","expires_at":"2030-01-01T00:00:00Z","email":"person@example.test","scope":"User.Read offline_access"}"#,
            )
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .and(body_string_contains(
                "scope=offline_access+User.Read+User.ReadBasic.All+User.Read.All+AuditLog.Read.All",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "upgraded-access",
                "refresh_token": "rotated-refresh",
                "expires_in": 3600,
                "scope": "User.Read User.ReadBasic.All User.Read.All AuditLog.Read.All offline_access"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(
            store.clone(),
            "00000000-0000-4000-8000-000000000001",
            "common",
        )
        .unwrap()
        .with_endpoints(base.clone(), base);

        let refreshed = auth
            .refresh(account, Some(&directory_scopes()), false)
            .await
            .unwrap();
        assert_eq!(refreshed.access_token, "upgraded-access");
        assert_eq!(refreshed.refresh_token, "rotated-refresh");
        assert!(refreshed.scope.contains("User.Read.All"));
        assert!(refreshed.scope.contains("AuditLog.Read.All"));
    }

    #[test]
    fn explicit_refresh_scope_keeps_stored_scopes_without_duplicates() {
        let requested = requested_scopes(
            ScopeFlags {
                licences: true,
                ..ScopeFlags::default()
            },
            &[],
        );
        let stored =
            "https://graph.microsoft.com/AuditLog.Read.All user.read.all openid offline_access";
        assert_eq!(
            additive_scope(&requested, stored),
            "offline_access User.Read User.ReadBasic.All User.Read.All LicenseAssignment.Read.All AuditLog.Read.All openid"
        );
        assert_eq!(
            additive_scope(&requested, ""),
            requested.join(" "),
            "an account with no stored scope asks for exactly what was requested"
        );
    }

    #[tokio::test]
    async fn refreshing_with_one_flag_keeps_the_scopes_already_held() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                r#"{"access_token":"old","refresh_token":"old-refresh","expires_at":"2030-01-01T00:00:00Z","email":"person@example.test","scope":"User.Read User.ReadBasic.All User.Read.All AuditLog.Read.All GroupMember.Read.All offline_access"}"#,
            )
            .unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .and(body_string_contains(
                "scope=offline_access+User.Read+User.ReadBasic.All+User.Read.All+LicenseAssignment.Read.All+AuditLog.Read.All+GroupMember.Read.All",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "upgraded-access",
                "refresh_token": "rotated-refresh",
                "expires_in": 3600,
                "scope": "User.Read User.ReadBasic.All User.Read.All AuditLog.Read.All GroupMember.Read.All LicenseAssignment.Read.All"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(
            store.clone(),
            "00000000-0000-4000-8000-000000000001",
            "common",
        )
        .unwrap()
        .with_endpoints(base.clone(), base);
        let licences_only = requested_scopes(
            ScopeFlags {
                licences: true,
                ..ScopeFlags::default()
            },
            &[],
        );

        let refreshed = auth
            .refresh(account, Some(&licences_only), false)
            .await
            .unwrap();
        assert!(refreshed.scope.contains("AuditLog.Read.All"));
        assert!(refreshed.scope.contains("LicenseAssignment.Read.All"));
    }

    #[tokio::test]
    async fn background_refresh_uses_the_new_token_when_persistence_fails() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(FailingWriteStore {
            value: serde_json::json!({
                "access_token": "expired",
                "refresh_token": "old-refresh",
                "expires_at": "2020-01-01T00:00:00Z",
                "email": account,
                "scope": "User.Read offline_access"
            })
            .to_string(),
        });
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access",
                "refresh_token": "rotated-refresh",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common")
            .unwrap()
            .with_endpoints(base.clone(), base);

        let token = auth.current_token(account, false).await.unwrap();
        assert_eq!(token.access_token, "new-access");
        // The expiry is the new token's, not the stale stored one.
        assert!(token.expires_at.as_str() > "2020-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn explicit_refresh_reports_a_persistence_failure() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(FailingWriteStore {
            value: serde_json::json!({
                "access_token": "old",
                "refresh_token": "old-refresh",
                "expires_at": "2030-01-01T00:00:00Z",
                "email": account,
                "scope": "User.Read offline_access"
            })
            .to_string(),
        });
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();
        let auth = Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common")
            .unwrap()
            .with_endpoints(base.clone(), base);

        let error = auth.refresh(account, None, false).await.unwrap_err();
        assert!(error
            .to_string()
            .contains("simulated keyring write failure"));
    }

    #[test]
    fn audit_scopes_are_recognised_in_every_spelling() {
        for scope in [
            "AuditLogsQuery.Read.All",
            "auditlogsquery.read.all",
            "AuditLogsQuery-Exchange.Read.All",
            "https://graph.microsoft.com/AuditLogsQuery.Read.All",
            "HTTPS://GRAPH.MICROSOFT.COM/auditlogsquery-entra.read.all",
            "00000003-0000-0000-c000-000000000000/AuditLogsQuery.Read.All",
            " AuditLogsQuery.Read.All ",
        ] {
            assert!(is_audit_scope(scope), "{scope}");
        }
        for scope in [
            SCOPE_AUDIT_LOG_READ_ALL,
            "https://graph.microsoft.com/AuditLog.Read.All",
            "User.Read",
            "",
        ] {
            assert!(!is_audit_scope(scope), "{scope}");
        }
        assert!(directory_scopes()
            .iter()
            .all(|scope| !is_audit_scope(scope)));
        assert_eq!(
            audit_scopes_in(["User.Read AuditLogsQuery.Read.All", "offline_access"]),
            ["AuditLogsQuery.Read.All"]
        );
    }

    #[test]
    fn requested_audit_scopes_are_refused_with_a_typed_error() {
        let error = refuse_audit_scopes(&["User.Read".into(), "auditlogsquery.read.all".into()])
            .unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeRefused");
        assert!(refuse_audit_scopes(&directory_scopes()).is_ok());
    }

    #[test]
    fn only_the_all_services_permission_counts_as_granted() {
        assert!(grants_audit_permission("User.Read AuditLogsQuery.Read.All"));
        assert!(grants_audit_permission(
            "https://graph.microsoft.com/auditlogsquery.read.all"
        ));
        assert!(!grants_audit_permission("AuditLogsQuery-Exchange.Read.All"));
        assert!(!grants_audit_permission(""));
    }

    fn mock_base(server: &MockServer) -> Url {
        Url::parse(&format!("{}/", server.uri())).unwrap()
    }

    async fn mount_device_code_sign_in(server: &MockServer, token: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path(
                "/00000000-0000-4000-8000-000000000009/oauth2/v2.0/devicecode",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "device",
                "user_code": "USER",
                "verification_uri": "https://example.test/device",
                "interval": 1
            })))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/00000000-0000-4000-8000-000000000009/oauth2/v2.0/token",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(token))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "mail": "Person@Example.test",
                "displayName": "Person"
            })))
            .mount(server)
            .await;
    }

    fn tenant_authenticator(store: Arc<MemoryStore>, base: Url) -> Authenticator {
        Authenticator::new(
            store,
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000009",
        )
        .unwrap()
        .with_endpoints(base.clone(), base)
    }

    #[tokio::test]
    async fn an_everyday_login_refuses_a_requested_audit_scope_before_any_request() {
        let server = MockServer::start().await;
        let auth = tenant_authenticator(Arc::new(MemoryStore::default()), mock_base(&server));
        let scopes = merge_scopes(default_scopes(), &["AuditLogsQuery.Read.All".into()]);
        let error = auth.login_device_code(&scopes, false).await.unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeRefused");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_everyday_login_granted_an_audit_scope_stores_nothing() {
        let server = MockServer::start().await;
        mount_device_code_sign_in(
            &server,
            serde_json::json!({
                "access_token": "access",
                "refresh_token": "refresh",
                "scope": "User.Read https://graph.microsoft.com/AuditLogsQuery.Read.All"
            }),
        )
        .await;
        let store = Arc::new(MemoryStore::default());
        let auth = tenant_authenticator(store.clone(), mock_base(&server));
        let error = auth
            .login_device_code(&default_scopes(), false)
            .await
            .unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeInEverydayToken");
        assert!(error.to_string().contains("entra auth logout"), "{error}");
        assert!(store.keys().is_empty(), "{:?}", store.keys());
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .all(|request| request.method.as_str() != "GET"),
            "the audit-scoped token reached the profile request"
        );
    }

    #[tokio::test]
    async fn an_audit_sign_in_requests_only_the_audit_scopes_and_stores_nothing() {
        let server = MockServer::start().await;
        mount_device_code_sign_in(
            &server,
            serde_json::json!({
                "access_token": "access",
                "refresh_token": "audit-refresh",
                "scope": "User.Read AuditLogsQuery.Read.All"
            }),
        )
        .await;
        let store = Arc::new(MemoryStore::default());
        let auth = tenant_authenticator(store.clone(), mock_base(&server));
        let signed_in = auth
            .sign_in_audit(SignInFlow::DeviceCode, false)
            .await
            .unwrap();
        assert_eq!(signed_in.email, "person@example.test");
        assert_eq!(signed_in.refresh_token, "audit-refresh");
        assert_eq!(signed_in.granted_scope, "User.Read AuditLogsQuery.Read.All");
        assert!(store.keys().is_empty(), "{:?}", store.keys());
        let requests = server.received_requests().await.unwrap();
        let device = String::from_utf8_lossy(&requests[0].body).into_owned();
        assert!(
            device.contains("scope=offline_access+User.Read+AuditLogsQuery.Read.All&"),
            "{device}"
        );
        assert!(!format!("{signed_in:?}").contains("audit-refresh"));
    }

    #[tokio::test]
    async fn an_audit_redemption_reports_a_rotated_refresh_token_only_when_it_changed() {
        for (returned, rotated) in [("same", None), ("", None), ("new", Some("new"))] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(
                    "/00000000-0000-4000-8000-000000000009/oauth2/v2.0/token",
                ))
                .and(body_string_contains("refresh_token=same"))
                .and(body_string_contains("AuditLogsQuery.Read.All"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "access",
                    "refresh_token": returned,
                })))
                .expect(1)
                .mount(&server)
                .await;
            let auth = tenant_authenticator(Arc::new(MemoryStore::default()), mock_base(&server));
            let redeemed = auth.redeem_audit("same", false).await.unwrap();
            assert_eq!(redeemed.access_token, "access");
            assert_eq!(redeemed.rotated_refresh_token.as_deref(), rotated);
        }
    }

    #[tokio::test]
    async fn a_stored_everyday_credential_with_an_audit_scope_is_not_used() {
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        store
            .set_password(
                &token_key(account),
                &serde_json::json!({
                    "access_token": "usable",
                    "refresh_token": "refresh",
                    "expires_at": expiry_after(3600),
                    "email": account,
                    "scope": "User.Read AuditLogsQuery.Read.All"
                })
                .to_string(),
            )
            .unwrap();
        let auth =
            Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common").unwrap();
        let error = auth.access_token(account, false).await.unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeInEverydayToken");
    }

    #[tokio::test]
    async fn a_background_refresh_granted_an_audit_scope_is_refused_not_swallowed() {
        let server = MockServer::start().await;
        let account = "person@example.test";
        let store = Arc::new(MemoryStore::default());
        let original = serde_json::json!({
            "access_token": "still-usable",
            "refresh_token": "old-refresh",
            "expires_at": expiry_after(30),
            "email": account,
            "scope": "User.Read offline_access"
        })
        .to_string();
        store.set_password(&token_key(account), &original).unwrap();
        Mock::given(method("POST"))
            .and(path("/common/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access",
                "refresh_token": "new-refresh",
                "scope": "User.Read AuditLogsQuery.Read.All"
            })))
            .expect(2)
            .mount(&server)
            .await;
        let base = mock_base(&server);
        let auth = Authenticator::new(
            store.clone(),
            "00000000-0000-4000-8000-000000000001",
            "common",
        )
        .unwrap()
        .with_endpoints(base.clone(), base);
        let error = auth.access_token(account, false).await.unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeInEverydayToken");
        assert_eq!(
            get_value(store.as_ref(), &token_key(account)).unwrap(),
            original
        );

        let error = auth
            .refresh(account, Some(&["User.Read".to_owned()]), false)
            .await
            .unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeInEverydayToken");
        assert_eq!(
            get_value(store.as_ref(), &token_key(account)).unwrap(),
            original
        );
    }

    #[tokio::test]
    async fn an_explicit_refresh_refuses_a_requested_audit_scope_before_any_request() {
        let store = Arc::new(MemoryStore::default());
        let auth =
            Authenticator::new(store, "00000000-0000-4000-8000-000000000001", "common").unwrap();
        let error = auth
            .refresh(
                "person@example.test",
                Some(&["https://graph.microsoft.com/AuditLogsQuery.Read.All".to_owned()]),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(error.metadata().0, "AuditScopeRefused");
    }
}
