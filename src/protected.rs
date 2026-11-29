//! The data protection keychain on macOS, which can require Touch ID before it
//! releases an item.
//!
//! Only a program signed with entitlements that a provisioning profile
//! authorises can use it, so the release ships `entra` inside an app bundle.
//! This module reads the signature's entitlements and implements
//! [`ProtectedStore`] for the audit credential. Pre-release builds also carry
//! the `auth keychain-selftest` command, which runs the same store against
//! one fixed item and reports each step without printing the item's bytes.

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{kCFAllocatorDefault, CFType, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::{CFString, CFStringRef};
use objc2::rc::Retained;
use objc2_foundation::NSString;
use objc2_local_authentication::{LAContext, LAPolicy};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::passwords_options::AccessControlOptions;
use security_framework_sys::base::errSecItemNotFound;
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrAccount, kSecAttrLabel, kSecAttrService,
    kSecClass, kSecClassGenericPassword, kSecReturnData, kSecUseAuthenticationContext,
    kSecUseDataProtectionKeychain, kSecValueData,
};
use security_framework_sys::keychain_item::{
    SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
};

use crate::audit_credential::ProtectedStore;
use crate::error::{EntraError, ProtectedFailure, Result};
use crate::secrets::{audit_lock, CredentialLock};

/// The signing identifier of release builds, which is also the bundle
/// identifier, prefixed by the Apple team that signs them. Apple publishes the
/// team identifier in every release signature.
pub const APPLICATION_IDENTIFIER: &str = "2VLHJGU477.com.aberoham.entra";

/// The one keychain access group the release entitlements name. Every query
/// names it, so an item can never land in another group by default.
pub const ACCESS_GROUP: &str = APPLICATION_IDENTIFIER;

const SERVICE: &str = "entra";

type OSStatus = i32;
type SecTaskRef = *const c_void;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecTaskCreateFromSelf(allocator: *const c_void) -> SecTaskRef;
    fn SecTaskCopyValueForEntitlement(
        task: SecTaskRef,
        entitlement: CFStringRef,
        error: *mut *const c_void,
    ) -> CFTypeRef;
}

/// The keychain entitlements in this process's own code signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entitlements {
    pub application_identifier: Option<String>,
    pub access_groups: Vec<String>,
}

impl Entitlements {
    /// Reads the entitlements from the running process's signature. Holding
    /// them shows only that the build could use the protected keychain; the
    /// keychain itself decides whether the provisioning profile authorises
    /// them.
    pub fn of_this_process() -> Self {
        // SAFETY: SecTaskCreateFromSelf returns an owned reference or null,
        // and the reference is released once on every path below.
        let task = unsafe { SecTaskCreateFromSelf(kCFAllocatorDefault) };
        if task.is_null() {
            return Self {
                application_identifier: None,
                access_groups: Vec::new(),
            };
        }
        let application_identifier = entitlement(task, "com.apple.application-identifier")
            .and_then(|value| value.downcast_into::<CFString>())
            .map(|value| value.to_string());
        let access_groups = entitlement(task, "keychain-access-groups")
            .and_then(|value| value.downcast_into::<CFArray>())
            .map(|groups| {
                groups
                    .get_all_values()
                    .into_iter()
                    // SAFETY: the array holds live CF objects for as long as
                    // `groups` does; get_rule retains each one.
                    .map(|group| unsafe { CFType::wrap_under_get_rule(group) })
                    .filter_map(|group| group.downcast_into::<CFString>())
                    .map(|group| group.to_string())
                    .collect()
            })
            .unwrap_or_default();
        // SAFETY: `task` came from a Create function and is not used again.
        unsafe { core_foundation::base::CFRelease(task) };
        Self {
            application_identifier,
            access_groups,
        }
    }

    /// True when the signature carries exactly the release identity and its
    /// one access group.
    pub fn are_release(&self) -> bool {
        self.application_identifier.as_deref() == Some(APPLICATION_IDENTIFIER)
            && self.access_groups == [ACCESS_GROUP]
    }
}

fn entitlement(task: SecTaskRef, name: &str) -> Option<CFType> {
    let name = CFString::new(name);
    // SAFETY: `task` is a live SecTask; the result is an owned reference or
    // null, and wrap_under_create_rule takes ownership of it.
    let value = unsafe {
        SecTaskCopyValueForEntitlement(task, name.as_concrete_TypeRef(), ptr::null_mut())
    };
    if value.is_null() {
        None
    } else {
        Some(unsafe { CFType::wrap_under_create_rule(value) })
    }
}

/// The audit credential's store in the data protection keychain. Each item
/// is a generic password under service `entra` in the release access group,
/// readable only on this Mac while it is unlocked and only after Touch ID
/// for the fingers enrolled when it was added.
///
/// A read creates a new authentication context that carries the prompt's
/// reason text. A later update in the same process passes that context, so
/// the keychain can reuse the read's authentication if it chooses to.
#[derive(Debug, Default)]
pub struct KeychainProtectedStore {
    context: RefCell<Option<Retained<LAContext>>>,
}

impl KeychainProtectedStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ProtectedStore for KeychainProtectedStore {
    fn check_entitled(&self) -> Result<()> {
        if Entitlements::of_this_process().are_release() {
            Ok(())
        } else {
            Err(EntraError::ProtectedStoreUnavailable {
                reason: "this copy of entra is not the signed macOS release build, which alone may keep the audit sign-in behind Touch ID. Install a release from GitHub or Homebrew; a source build or a re-signed copy cannot use it".into(),
            })
        }
    }

    fn check_biometry(&self) -> Result<()> {
        // SAFETY: LAContext::new returns a fresh, owned context, and
        // canEvaluatePolicy only reads it.
        let available = unsafe {
            LAContext::new()
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
        };
        available.map_err(|_| EntraError::Protected {
            kind: ProtectedFailure::BiometryUnavailable,
            status: 0,
        })
    }

    fn add(&self, key: &str, label: &str, value: &[u8]) -> Result<()> {
        add_item(key, label, value).map_err(EntraError::protected)
    }

    fn read(&self, key: &str, reason: &str) -> Result<Vec<u8>> {
        // SAFETY: a fresh, owned context; setting its reason only stores the
        // string.
        let context = unsafe {
            let context = LAContext::new();
            context.setLocalizedReason(&NSString::from_str(reason));
            context
        };
        let bytes = read_item(key, &context).map_err(EntraError::protected)?;
        *self.context.borrow_mut() = Some(context);
        Ok(bytes)
    }

    fn update(&self, key: &str, value: &[u8]) -> Result<()> {
        update_item(key, value, self.context.borrow().as_deref()).map_err(EntraError::protected)
    }

    fn delete(&self, key: &str) -> Result<bool> {
        match delete_item(key) {
            Ok(()) => Ok(true),
            Err(status) if status == errSecItemNotFound => Ok(false),
            Err(status) => Err(EntraError::protected(status)),
        }
    }

    fn lock(&self, email: &str) -> Result<Option<CredentialLock>> {
        audit_lock(email).map(Some)
    }
}

/// The attributes that identify an item in every operation: class, service,
/// account, the data protection keychain and the exact access group.
fn item_query(key: &str) -> Vec<(CFString, CFType)> {
    // SAFETY: the kSec constants are static CFStrings owned by Security.
    unsafe {
        vec![
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrService),
                CFString::new(SERVICE).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccount),
                CFString::new(key).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccessGroup),
                CFString::new(ACCESS_GROUP).into_CFType(),
            ),
        ]
    }
}

/// The context as a Core Foundation value for `kSecUseAuthenticationContext`.
/// An Objective-C object is a valid `CFTypeRef`, and get_rule retains it.
fn context_value(context: &LAContext) -> CFType {
    let pointer: *const LAContext = context;
    // SAFETY: `context` is a live Objective-C object for the whole call.
    unsafe { CFType::wrap_under_get_rule(pointer.cast()) }
}

fn status(code: OSStatus) -> std::result::Result<(), OSStatus> {
    if code == 0 {
        Ok(())
    } else {
        Err(code)
    }
}

fn add_item(key: &str, label: &str, value: &[u8]) -> std::result::Result<(), OSStatus> {
    // Touch ID for the fingers enrolled now, with no passcode fallback, on
    // this Mac only and only while it is unlocked.
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
    )
    .map_err(|error| error.code())?;
    let mut query = item_query(key);
    // SAFETY: static CFString constants owned by Security.
    unsafe {
        query.push((
            CFString::wrap_under_get_rule(kSecAttrAccessControl),
            access.into_CFType(),
        ));
        query.push((
            CFString::wrap_under_get_rule(kSecAttrLabel),
            CFString::new(label).into_CFType(),
        ));
        query.push((
            CFString::wrap_under_get_rule(kSecValueData),
            CFData::from_buffer(value).into_CFType(),
        ));
    }
    let query = CFDictionary::from_CFType_pairs(&query);
    // SAFETY: `query` is a valid dictionary; no result is requested.
    status(unsafe { SecItemAdd(query.as_concrete_TypeRef(), ptr::null_mut()) })
}

fn read_item(key: &str, context: &LAContext) -> std::result::Result<Vec<u8>, OSStatus> {
    let mut query = item_query(key);
    // SAFETY: static CFString constants owned by Security.
    unsafe {
        query.push((
            CFString::wrap_under_get_rule(kSecReturnData),
            CFBoolean::true_value().into_CFType(),
        ));
        query.push((
            CFString::wrap_under_get_rule(kSecUseAuthenticationContext),
            context_value(context),
        ));
    }
    let query = CFDictionary::from_CFType_pairs(&query);
    let mut result: CFTypeRef = ptr::null();
    // SAFETY: `query` is a valid dictionary and `result` receives an owned
    // reference, which wrap_under_create_rule takes over.
    status(unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) })?;
    if result.is_null() {
        return Err(errSecItemNotFound);
    }
    let result = unsafe { CFType::wrap_under_create_rule(result) };
    result
        .downcast_into::<CFData>()
        .map(|data| data.bytes().to_vec())
        // errSecDecode: the keychain returned something other than data.
        .ok_or(-26275)
}

/// Replaces an item's data. It never creates an item, so a failed or
/// cancelled update leaves the previous value stored.
fn update_item(
    key: &str,
    value: &[u8],
    context: Option<&LAContext>,
) -> std::result::Result<(), OSStatus> {
    let mut query = item_query(key);
    if let Some(context) = context {
        // SAFETY: static CFString constant owned by Security.
        query.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
            context_value(context),
        ));
    }
    let query = CFDictionary::from_CFType_pairs(&query);
    // SAFETY: static CFString constant owned by Security.
    let changes = CFDictionary::from_CFType_pairs(&[(
        unsafe { CFString::wrap_under_get_rule(kSecValueData) },
        CFData::from_buffer(value).into_CFType(),
    )]);
    // SAFETY: both dictionaries are valid for the call.
    status(unsafe { SecItemUpdate(query.as_concrete_TypeRef(), changes.as_concrete_TypeRef()) })
}

fn delete_item(key: &str) -> std::result::Result<(), OSStatus> {
    let query = CFDictionary::from_CFType_pairs(&item_query(key));
    // SAFETY: `query` is a valid dictionary.
    status(unsafe { SecItemDelete(query.as_concrete_TypeRef()) })
}

#[cfg(feature = "keychain-selftest")]
pub use selftest::{run_selftest, Outcome, SelftestMode, StepReport};

/// The pre-release self-test: the keychain store's own add, read, update
/// and delete, run against one fixed item.
#[cfg(feature = "keychain-selftest")]
mod selftest {
    use std::time::Instant;

    use super::{Entitlements, KeychainProtectedStore};
    use crate::audit_credential::ProtectedStore;
    use crate::error::{EntraError, Result};

    const SELFTEST_KEY: &str = "entra:keychain-selftest";
    const SELFTEST_LABEL: &str = "entra — keychain self-test";
    const SELFTEST_REASON: &str = "run the keychain self-test";
    const SELFTEST_BYTES: usize = 32;

    /// Which keychain operations the self-test runs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SelftestMode {
        /// Add, read, update, read again, then delete the item.
        Full,
        /// As `Full`, but leave the item in place for another build to read.
        Keep,
        /// Only read an item left by an earlier `Keep` run, possibly by a
        /// different build. The entitlements are reported for information
        /// only, because a build without them is exactly what this mode
        /// tests, and the exit status is the read's alone.
        ReadOnly,
    }

    /// Whether a step passed, failed, or was reported without being judged.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Outcome {
        Passed,
        Failed,
        Info,
    }

    impl Outcome {
        pub fn label(self) -> &'static str {
            match self {
                Self::Passed => "passed",
                Self::Failed => "FAILED",
                Self::Info => "info",
            }
        }

        fn from_passed(passed: bool) -> Self {
            if passed {
                Self::Passed
            } else {
                Self::Failed
            }
        }
    }

    /// One self-test step's outcome, never containing the item's bytes.
    #[derive(Debug, Clone, PartialEq)]
    pub struct StepReport {
        pub step: &'static str,
        pub outcome: Outcome,
        pub detail: String,
        pub seconds: f64,
    }

    /// Runs the self-test against the fixed item. Each step is reported as
    /// it finishes, so a person watching can match a Touch ID prompt to the
    /// step that raised it, and count how many prompts the update raises
    /// when it reuses the read's authentication context. Returns an error
    /// naming the failed steps.
    pub fn run_selftest(mode: SelftestMode, report: impl FnMut(&StepReport)) -> Result<()> {
        let mut run = Run {
            failed: Vec::new(),
            report,
        };
        let entitlements = Entitlements::of_this_process();
        let entitled = entitlements.are_release();
        run.record(StepReport {
            step: "entitlements",
            outcome: if mode == SelftestMode::ReadOnly {
                Outcome::Info
            } else {
                Outcome::from_passed(entitled)
            },
            detail: describe_entitlements(&entitlements),
            seconds: 0.0,
        });
        let mut biometry = timed("touch id available", || {
            KeychainProtectedStore::new()
                .check_biometry()
                .map(|()| "yes".into())
        });
        if mode == SelftestMode::ReadOnly {
            biometry.outcome = Outcome::Info;
        }
        run.record(biometry);
        match mode {
            SelftestMode::ReadOnly => {
                let store = KeychainProtectedStore::new();
                run.record(timed("read", || {
                    store
                        .read(SELFTEST_KEY, SELFTEST_REASON)
                        .map(|bytes| format!("{} bytes", bytes.len()))
                }));
            }
            SelftestMode::Full | SelftestMode::Keep if entitled => run_writes(&mut run, mode)?,
            SelftestMode::Full | SelftestMode::Keep => {}
        }
        run.finish()
    }

    fn run_writes(run: &mut Run<impl FnMut(&StepReport)>, mode: SelftestMode) -> Result<()> {
        let first = random_value()?;
        let second = random_value()?;
        let store = KeychainProtectedStore::new();
        run.record(timed("remove leftover", || {
            store.delete(SELFTEST_KEY).map(|existed| {
                if existed {
                    "removed an item left by an earlier run".into()
                } else {
                    "none found".into()
                }
            })
        }));
        if !run.record(timed("add", || {
            store
                .add(SELFTEST_KEY, SELFTEST_LABEL, &first)
                .map(|()| "added".into())
        })) {
            return Ok(());
        }
        run.record(timed("read", || {
            compare(store.read(SELFTEST_KEY, SELFTEST_REASON), &first)
        }));
        run.record(timed("update in place", || {
            store
                .update(SELFTEST_KEY, &second)
                .map(|()| "updated, reusing the read's authentication context".into())
        }));
        // A new store has no context, so this read asks for Touch ID again,
        // as the next command would.
        let fresh = KeychainProtectedStore::new();
        run.record(timed("read after update", || {
            compare(fresh.read(SELFTEST_KEY, SELFTEST_REASON), &second)
        }));
        if mode == SelftestMode::Full {
            run.record(timed("delete", || {
                store.delete(SELFTEST_KEY).map(|_| "deleted".into())
            }));
        }
        Ok(())
    }

    struct Run<F> {
        failed: Vec<&'static str>,
        report: F,
    }

    impl<F: FnMut(&StepReport)> Run<F> {
        fn record(&mut self, step: StepReport) -> bool {
            let failed = step.outcome == Outcome::Failed;
            if failed {
                self.failed.push(step.step);
            }
            (self.report)(&step);
            !failed
        }

        fn finish(self) -> Result<()> {
            finish(&self.failed)
        }
    }

    fn finish(failed: &[&'static str]) -> Result<()> {
        if failed.is_empty() {
            Ok(())
        } else {
            Err(EntraError::Message(format!(
                "keychain self-test failed at: {}",
                failed.join(", ")
            )))
        }
    }

    fn describe_entitlements(entitlements: &Entitlements) -> String {
        let identifier = entitlements
            .application_identifier
            .as_deref()
            .unwrap_or("none");
        let groups = if entitlements.access_groups.is_empty() {
            "none".to_string()
        } else {
            entitlements.access_groups.join(", ")
        };
        format!("application identifier {identifier}; access groups {groups}")
    }

    fn timed(step: &'static str, operation: impl FnOnce() -> Result<String>) -> StepReport {
        let started = Instant::now();
        let outcome = operation();
        let seconds = started.elapsed().as_secs_f64();
        match outcome {
            Ok(detail) => StepReport {
                step,
                outcome: Outcome::Passed,
                detail,
                seconds,
            },
            Err(error) => StepReport {
                step,
                outcome: Outcome::Failed,
                detail: error.to_string(),
                seconds,
            },
        }
    }

    fn compare(read: Result<Vec<u8>>, expected: &[u8]) -> Result<String> {
        if read? == expected {
            Ok("value matches what was written".into())
        } else {
            // errSecDecode: the item exists but does not hold the value
            // written.
            Err(EntraError::protected(-26275))
        }
    }

    fn random_value() -> Result<Vec<u8>> {
        let mut value = vec![0u8; SELFTEST_BYTES];
        getrandom::fill(&mut value)
            .map_err(|error| EntraError::Message(format!("generating a test value: {error}")))?;
        Ok(value)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_mismatched_read_is_a_failure_that_hides_both_values() {
            let report = timed("read", || compare(Ok(vec![1, 2, 3]), &[4, 5, 6]));
            assert_eq!(report.outcome, Outcome::Failed);
            assert!(
                report.detail.contains("OSStatus -26275"),
                "{}",
                report.detail
            );
            assert!(!report.detail.contains("[1, 2, 3]"), "{}", report.detail);
        }

        #[test]
        fn an_informational_step_does_not_fail_the_run() {
            let mut seen = Vec::new();
            let mut run = Run {
                failed: Vec::new(),
                report: |step: &StepReport| seen.push(step.outcome),
            };
            assert!(run.record(StepReport {
                step: "entitlements",
                outcome: Outcome::Info,
                detail: String::new(),
                seconds: 0.0,
            }));
            assert!(run.finish().is_ok());
            assert_eq!(seen, [Outcome::Info]);
        }

        #[test]
        fn failed_steps_are_named_in_the_error() {
            let error = finish(&["add", "read"]).unwrap_err();
            assert_eq!(error.to_string(), "keychain self-test failed at: add, read");
            assert!(finish(&[]).is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_entitlements_need_the_identifier_and_exactly_one_group() {
        let release = Entitlements {
            application_identifier: Some(APPLICATION_IDENTIFIER.into()),
            access_groups: vec![ACCESS_GROUP.into()],
        };
        assert!(release.are_release());

        let mut extra_group = release.clone();
        extra_group.access_groups.push("2VLHJGU477.other".into());
        assert!(!extra_group.are_release());

        let mut other_identifier = release.clone();
        other_identifier.application_identifier = Some("AAAAAAAAAA.com.aberoham.entra".into());
        assert!(!other_identifier.are_release());

        let unsigned = Entitlements {
            application_identifier: None,
            access_groups: Vec::new(),
        };
        assert!(!unsigned.are_release());
    }

    #[test]
    fn a_test_binary_has_no_release_entitlements() {
        // cargo test binaries are ad-hoc signed with no entitlements.
        assert!(!Entitlements::of_this_process().are_release());
        let error = KeychainProtectedStore::new().check_entitled().unwrap_err();
        assert_eq!(error.metadata().0, "ProtectedStoreUnavailable");
    }
}
