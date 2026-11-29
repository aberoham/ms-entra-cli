//! The audit credential: the refresh token of the audit sign-in, kept in a
//! store that releases it only after Touch ID.
//!
//! This module is platform independent. It defines the stored record, the
//! [`ProtectedStore`] operations the credential needs, and the sequences that
//! use them: storing a new sign-in, removing it, and redeeming it for an
//! access token. The macOS data protection keychain implements the store in
//! `protected.rs`; tests use an in-memory store.

use serde::{Deserialize, Serialize};

use crate::auth::{grants_audit_permission, AuditRedemption, SCOPE_AUDIT_LOGS_QUERY_READ_ALL};
use crate::error::{EntraError, ProtectedFailure, Result};
use crate::output::sanitize;
use crate::secrets::CredentialLock;

const AUDIT_TOKEN_PREFIX: &str = "entra:audit-token:";
const RECORD_VERSION: u32 = 1;

/// The protected store's key for an account's audit credential.
pub fn audit_token_key(email: &str) -> String {
    format!("{AUDIT_TOKEN_PREFIX}{}", email.trim().to_ascii_lowercase())
}

/// The label the keychain shows for an account's audit credential.
pub fn audit_item_label(email: &str) -> String {
    format!("entra — audit — {}", email.trim().to_ascii_lowercase())
}

/// The stored audit credential. It holds no access token: each command
/// redeems the refresh token and keeps the access token in memory.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCredential {
    pub version: u32,
    pub email: String,
    pub tenant_id: String,
    pub client_id: String,
    pub scope: String,
    pub refresh_token: String,
}

/// Leaves the refresh token out, so a debug print can never leak it.
impl std::fmt::Debug for AuditCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditCredential")
            .field("version", &self.version)
            .field("email", &self.email)
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl AuditCredential {
    pub fn new(
        email: &str,
        tenant_id: &str,
        client_id: &str,
        scope: &str,
        refresh_token: &str,
    ) -> Self {
        Self {
            version: RECORD_VERSION,
            email: email.trim().to_ascii_lowercase(),
            tenant_id: tenant_id.to_owned(),
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            refresh_token: refresh_token.to_owned(),
        }
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(Into::into)
    }

    fn from_bytes(email: &str, bytes: &[u8]) -> Result<Self> {
        let record: Self = serde_json::from_slice(bytes)
            .map_err(|error| EntraError::from(error).context("reading the audit credential"))?;
        if record.version != RECORD_VERSION {
            return Err(EntraError::message(format!(
                "the audit credential has record version {}, which this entra does not read; run 'entra auth login --audit'",
                record.version
            )));
        }
        if !record.email.eq_ignore_ascii_case(email.trim()) || record.refresh_token.is_empty() {
            return Err(EntraError::message(
                "the stored audit credential does not belong to this account or holds no refresh token; run 'entra auth login --audit'",
            ));
        }
        Ok(record)
    }
}

/// An access token redeemed from the audit credential. Only an audit
/// session creates one, so an audit route cannot be called with the
/// everyday token.
#[derive(Clone)]
pub struct AuditAccessToken(String);

impl AuditAccessToken {
    pub fn secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AuditAccessToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AuditAccessToken(..)")
    }
}

/// The operations the audit credential needs from a store that asks for
/// Touch ID before it releases an item.
pub trait ProtectedStore {
    /// Fails unless this build may use the store at all: on macOS, the
    /// signature must carry the release entitlements.
    fn check_entitled(&self) -> Result<()>;

    /// Fails unless Touch ID can be asked for now.
    fn check_biometry(&self) -> Result<()>;

    /// Adds a new item. Fails if one already exists under the key.
    fn add(&self, key: &str, label: &str, value: &[u8]) -> Result<()>;

    /// Reads an item, asking for Touch ID with `reason` as the prompt text.
    fn read(&self, key: &str, reason: &str) -> Result<Vec<u8>>;

    /// Replaces an existing item's data in place. It never creates an item:
    /// an absent item is a `NotFound` failure.
    fn update(&self, key: &str, value: &[u8]) -> Result<()>;

    /// Deletes an item, returning whether one existed.
    fn delete(&self, key: &str) -> Result<bool>;

    /// Locks one account's audit credential against other processes until
    /// the guard is dropped.
    fn lock(&self, email: &str) -> Result<Option<CredentialLock>>;
}

/// A store that refuses everything, for platforms and builds that cannot
/// hold the audit credential.
#[derive(Debug)]
pub struct UnavailableStore {
    pub reason: String,
}

impl UnavailableStore {
    fn refuse<T>(&self) -> Result<T> {
        Err(EntraError::ProtectedStoreUnavailable {
            reason: self.reason.clone(),
        })
    }
}

impl ProtectedStore for UnavailableStore {
    fn check_entitled(&self) -> Result<()> {
        self.refuse()
    }

    fn check_biometry(&self) -> Result<()> {
        self.refuse()
    }

    fn add(&self, _key: &str, _label: &str, _value: &[u8]) -> Result<()> {
        self.refuse()
    }

    fn read(&self, _key: &str, _reason: &str) -> Result<Vec<u8>> {
        self.refuse()
    }

    fn update(&self, _key: &str, _value: &[u8]) -> Result<()> {
        self.refuse()
    }

    fn delete(&self, _key: &str) -> Result<bool> {
        self.refuse()
    }

    fn lock(&self, _email: &str) -> Result<Option<CredentialLock>> {
        self.refuse()
    }
}

/// The protected store for this platform and build.
pub fn platform_store() -> Box<dyn ProtectedStore> {
    #[cfg(target_os = "macos")]
    {
        Box::new(crate::protected::KeychainProtectedStore::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(UnavailableStore {
            reason: "the audit sign-in is kept behind Touch ID, which only the signed macOS release build can use".into(),
        })
    }
}

/// Stores a new audit sign-in, replacing any earlier one for the account.
/// A new sign-in is explicit, so the earlier item is deleted (which needs no
/// Touch ID) and the new one added, rather than updated in place. The caller
/// holds the account's lock from `ProtectedStore::lock` across this call and
/// the matching `config.json` update, so the two cannot interleave with a
/// concurrent logout.
pub fn store_audit_sign_in(store: &dyn ProtectedStore, credential: &AuditCredential) -> Result<()> {
    let key = audit_token_key(&credential.email);
    store.delete(&key)?;
    store.add(
        &key,
        &audit_item_label(&credential.email),
        &credential.to_bytes()?,
    )
}

/// Removes an account's audit credential, returning whether one existed. As
/// for `store_audit_sign_in`, the caller holds the account's lock.
pub fn remove_audit_credential(store: &dyn ProtectedStore, email: &str) -> Result<bool> {
    store.delete(&audit_token_key(email))
}

/// The prompt text for reading the audit credential. macOS shows it after
/// the application's name, as in "Entra is trying to …".
pub fn read_reason(email: &str, command: &str) -> String {
    format!(
        "use the audit sign-in of {} for 'entra {}'",
        sanitize(email),
        sanitize(command)
    )
}

/// Reads the audit credential once, with Touch ID, and redeems it for an
/// access token held in memory. The read, the redemption and any update run
/// under the account's audit lock. A rotated refresh token replaces the
/// stored one in place; if that update fails, the command keeps the access
/// token it holds and warns.
pub async fn audit_access_token(
    store: &dyn ProtectedStore,
    email: &str,
    command: &str,
    redeem: impl AsyncFnOnce(&AuditCredential) -> Result<AuditRedemption>,
) -> Result<AuditAccessToken> {
    store.check_entitled()?;
    store.check_biometry()?;
    let _lock = store.lock(email)?;
    let key = audit_token_key(email);
    let mut record =
        AuditCredential::from_bytes(email, &store.read(&key, &read_reason(email, command))?)?;
    let redemption = redeem(&record).await?;
    warn_without_audit_permission(&redemption.granted_scope);
    if let Some(rotated) = redemption.rotated_refresh_token {
        record.refresh_token = rotated;
        if !redemption.granted_scope.is_empty() {
            record.scope = redemption.granted_scope;
        }
        if let Err(error) = store.update(&key, &record.to_bytes()?) {
            eprintln!(
                "warning: the audit sign-in was renewed but could not be saved, so the next command uses the previous one: {}",
                sanitize(&error.to_string())
            );
        }
    }
    Ok(AuditAccessToken(redemption.access_token))
}

/// The warning for a granted scope that lacks the audit permission, if one
/// is due. Every narrower audit permission creates queries that succeed
/// with no records, so an empty result would look like a fact.
pub fn audit_permission_warning(granted: &str) -> Option<String> {
    if granted.trim().is_empty() {
        return Some(format!(
            "warning: the identity platform did not report the granted scopes, so entra cannot check that the audit sign-in carries {SCOPE_AUDIT_LOGS_QUERY_READ_ALL}. Without it, audit queries return no records and report no error"
        ));
    }
    (!grants_audit_permission(granted)).then(|| {
        format!(
            "warning: the audit sign-in does not carry {SCOPE_AUDIT_LOGS_QUERY_READ_ALL} (granted: {}). Without it, audit queries return no records and report no error; ask an administrator to grant it on the audit app registration, then run 'entra auth login --audit'",
            sanitize(granted)
        )
    })
}

fn warn_without_audit_permission(granted: &str) {
    if let Some(warning) = audit_permission_warning(granted) {
        eprintln!("{warning}");
    }
}

/// Whether an error says that no audit credential is stored.
pub fn is_not_stored(error: &EntraError) -> bool {
    match error {
        EntraError::Protected { kind, .. } => *kind == ProtectedFailure::NotFound,
        EntraError::Context { source, .. } => is_not_stored(source),
        _ => false,
    }
}

#[cfg(test)]
pub mod test_support {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// An in-memory protected store that records the prompt reasons it was
    /// given, and can be told to refuse operations.
    #[derive(Debug, Default)]
    pub struct MemoryProtectedStore {
        pub items: RefCell<BTreeMap<String, Vec<u8>>>,
        pub reasons: RefCell<Vec<String>>,
        pub entitled: Option<String>,
        pub read_status: Option<i32>,
        pub update_status: Option<i32>,
        pub locks: std::cell::Cell<usize>,
    }

    impl MemoryProtectedStore {
        pub fn entitled() -> Self {
            Self::default()
        }

        pub fn value(&self, key: &str) -> Option<Vec<u8>> {
            self.items.borrow().get(key).cloned()
        }
    }

    impl ProtectedStore for MemoryProtectedStore {
        fn check_entitled(&self) -> Result<()> {
            match &self.entitled {
                Some(reason) => Err(EntraError::ProtectedStoreUnavailable {
                    reason: reason.clone(),
                }),
                None => Ok(()),
            }
        }

        fn check_biometry(&self) -> Result<()> {
            self.check_entitled()
        }

        fn add(&self, key: &str, _label: &str, value: &[u8]) -> Result<()> {
            self.check_entitled()?;
            let mut items = self.items.borrow_mut();
            if items.contains_key(key) {
                // errSecDuplicateItem.
                return Err(EntraError::protected(-25299));
            }
            items.insert(key.to_owned(), value.to_vec());
            Ok(())
        }

        fn read(&self, key: &str, reason: &str) -> Result<Vec<u8>> {
            self.check_entitled()?;
            self.reasons.borrow_mut().push(reason.to_owned());
            if let Some(status) = self.read_status {
                return Err(EntraError::protected(status));
            }
            self.value(key).ok_or_else(|| EntraError::protected(-25300))
        }

        fn update(&self, key: &str, value: &[u8]) -> Result<()> {
            self.check_entitled()?;
            if let Some(status) = self.update_status {
                return Err(EntraError::protected(status));
            }
            match self.items.borrow_mut().get_mut(key) {
                Some(stored) => {
                    *stored = value.to_vec();
                    Ok(())
                }
                None => Err(EntraError::protected(-25300)),
            }
        }

        fn delete(&self, key: &str) -> Result<bool> {
            self.check_entitled()?;
            Ok(self.items.borrow_mut().remove(key).is_some())
        }

        fn lock(&self, _email: &str) -> Result<Option<CredentialLock>> {
            self.locks.set(self.locks.get() + 1);
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MemoryProtectedStore;
    use super::*;

    const EMAIL: &str = "person@example.test";
    const TENANT: &str = "00000000-0000-4000-8000-000000000001";
    const CLIENT: &str = "00000000-0000-4000-8000-000000000002";

    fn credential(refresh: &str) -> AuditCredential {
        AuditCredential::new(
            EMAIL,
            TENANT,
            CLIENT,
            "AuditLogsQuery.Read.All User.Read",
            refresh,
        )
    }

    fn stored(store: &MemoryProtectedStore) -> AuditCredential {
        AuditCredential::from_bytes(EMAIL, &store.value(&audit_token_key(EMAIL)).unwrap()).unwrap()
    }

    fn redemption(rotated: Option<&str>, scope: &str) -> AuditRedemption {
        AuditRedemption {
            access_token: "access-secret".into(),
            rotated_refresh_token: rotated.map(str::to_owned),
            granted_scope: scope.into(),
        }
    }

    #[test]
    fn the_key_and_label_name_the_lowercase_account() {
        assert_eq!(
            audit_token_key(" Person@Example.TEST "),
            "entra:audit-token:person@example.test"
        );
        assert_eq!(
            audit_item_label("Person@Example.test"),
            "entra — audit — person@example.test"
        );
    }

    #[test]
    fn debug_output_never_shows_a_token() {
        let shown = format!(
            "{:?} {:?}",
            credential("refresh-secret"),
            AuditAccessToken("access-secret".into())
        );
        assert!(!shown.contains("refresh-secret"), "{shown}");
        assert!(!shown.contains("access-secret"), "{shown}");
    }

    #[test]
    fn the_record_has_the_documented_shape_and_no_access_token() {
        let value: serde_json::Value =
            serde_json::from_slice(&credential("refresh").to_bytes().unwrap()).unwrap();
        let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "client_id",
                "email",
                "refresh_token",
                "scope",
                "tenant_id",
                "version"
            ]
        );
    }

    #[test]
    fn a_record_for_another_account_or_version_is_refused() {
        let other = AuditCredential::new("other@example.test", TENANT, CLIENT, "", "refresh");
        assert!(AuditCredential::from_bytes(EMAIL, &other.to_bytes().unwrap()).is_err());
        let mut future = credential("refresh");
        future.version = 2;
        assert!(AuditCredential::from_bytes(EMAIL, &future.to_bytes().unwrap()).is_err());
    }

    #[test]
    fn a_new_sign_in_replaces_the_earlier_item() {
        let store = MemoryProtectedStore::entitled();
        store_audit_sign_in(&store, &credential("first")).unwrap();
        store_audit_sign_in(&store, &credential("second")).unwrap();
        assert_eq!(stored(&store).refresh_token, "second");
    }

    #[test]
    fn removal_reports_whether_an_item_existed() {
        let store = MemoryProtectedStore::entitled();
        store_audit_sign_in(&store, &credential("first")).unwrap();
        assert!(remove_audit_credential(&store, EMAIL).unwrap());
        assert!(!remove_audit_credential(&store, EMAIL).unwrap());
    }

    #[test]
    fn a_build_without_entitlements_stores_nothing() {
        let store = MemoryProtectedStore {
            entitled: Some("not the release build".into()),
            ..MemoryProtectedStore::default()
        };
        let error = store_audit_sign_in(&store, &credential("first")).unwrap_err();
        assert_eq!(error.metadata().0, "ProtectedStoreUnavailable");
    }

    #[tokio::test]
    async fn a_redemption_reads_once_with_a_reason_naming_the_command() {
        let store = MemoryProtectedStore::entitled();
        store_audit_sign_in(&store, &credential("refresh")).unwrap();
        let token = audit_access_token(&store, EMAIL, "audit query list", async |record| {
            assert_eq!(record.refresh_token, "refresh");
            Ok(redemption(None, "AuditLogsQuery.Read.All"))
        })
        .await
        .unwrap();
        assert_eq!(token.secret(), "access-secret");
        assert_eq!(store.locks.get(), 1);
        let reasons = store.reasons.borrow();
        assert_eq!(reasons.len(), 1);
        assert!(
            reasons[0].contains("'entra audit query list'"),
            "{}",
            reasons[0]
        );
        assert_eq!(stored(&store).refresh_token, "refresh");
    }

    #[tokio::test]
    async fn a_rotated_refresh_token_is_updated_in_place() {
        let store = MemoryProtectedStore::entitled();
        store_audit_sign_in(&store, &credential("old")).unwrap();
        audit_access_token(&store, EMAIL, "audit query list", async |_| {
            Ok(redemption(Some("new"), "AuditLogsQuery.Read.All User.Read"))
        })
        .await
        .unwrap();
        let record = stored(&store);
        assert_eq!(record.refresh_token, "new");
        assert_eq!(record.scope, "AuditLogsQuery.Read.All User.Read");
    }

    #[tokio::test]
    async fn a_failed_update_keeps_the_previous_token_and_the_command_continues() {
        let mut store = MemoryProtectedStore::entitled();
        store_audit_sign_in(&store, &credential("old")).unwrap();
        store.update_status = Some(-128);
        let token = audit_access_token(&store, EMAIL, "audit query list", async |_| {
            Ok(redemption(Some("new"), "AuditLogsQuery.Read.All"))
        })
        .await
        .unwrap();
        assert_eq!(token.secret(), "access-secret");
        assert_eq!(stored(&store).refresh_token, "old");
    }

    #[tokio::test]
    async fn an_update_after_logout_does_not_recreate_the_item() {
        let store = MemoryProtectedStore::entitled();
        let error = store.update(&audit_token_key(EMAIL), b"value").unwrap_err();
        assert!(is_not_stored(&error), "{error}");
        assert!(store.value(&audit_token_key(EMAIL)).is_none());
    }

    #[tokio::test]
    async fn a_refused_read_ends_the_command_before_any_redemption() {
        for (status, code) in [
            (-128, "ProtectedCredentialCancelled"),
            (-34018, "ProtectedCredentialMissingEntitlement"),
            (-25308, "ProtectedCredentialRefused"),
        ] {
            let mut store = MemoryProtectedStore::entitled();
            store_audit_sign_in(&store, &credential("refresh")).unwrap();
            store.read_status = Some(status);
            let error = audit_access_token(&store, EMAIL, "audit query list", async |_| {
                panic!("redeemed after a refused read")
            })
            .await
            .unwrap_err();
            assert_eq!(error.metadata().0, code);
        }
    }

    #[tokio::test]
    async fn a_missing_credential_names_the_login_command() {
        let store = MemoryProtectedStore::entitled();
        let error = audit_access_token(&store, EMAIL, "audit query list", async |_| {
            panic!("redeemed without a credential")
        })
        .await
        .unwrap_err();
        assert!(is_not_stored(&error));
        assert!(
            error.to_string().contains("entra auth login --audit"),
            "{error}"
        );
    }

    #[test]
    fn the_permission_warning_names_the_audit_permission() {
        assert!(audit_permission_warning("User.Read AuditLogsQuery.Read.All").is_none());
        assert!(
            audit_permission_warning("https://graph.microsoft.com/AuditLogsQuery.Read.All")
                .is_none()
        );
        let narrow =
            audit_permission_warning("User.Read AuditLogsQuery-Exchange.Read.All").unwrap();
        assert!(narrow.contains("AuditLogsQuery.Read.All"), "{narrow}");
        assert!(narrow.contains("no records"), "{narrow}");
        let unknown = audit_permission_warning("").unwrap();
        assert!(unknown.contains("did not report"), "{unknown}");
    }
}
