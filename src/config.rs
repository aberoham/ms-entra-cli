use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{EntraError, Result};

pub const DEFAULT_TENANT_ID: &str = "common";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_account: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<String, ClientConfig>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub timezone: String,
    /// The audit app registration for each account that has signed in with
    /// `auth login --audit`. It is separate from `clients` so that the
    /// everyday sign-in never selects the audit registration.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub audit_clients: BTreeMap<String, ClientConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tenant_id: String,
}

/// The registration saved for an address, ignoring case. Sign-ins save
/// lower-case addresses, so that entry wins over one in another case.
fn registration<'a>(
    saved: &'a BTreeMap<String, ClientConfig>,
    email: &str,
) -> Option<(&'a String, &'a ClientConfig)> {
    saved
        .get_key_value(&email.to_ascii_lowercase())
        .or_else(|| {
            saved
                .iter()
                .find(|(address, _)| address.eq_ignore_ascii_case(email))
        })
}

/// Removes every entry for an address, ignoring case, and says whether there
/// was one.
fn remove_registrations(saved: &mut BTreeMap<String, ClientConfig>, email: &str) -> bool {
    let before = saved.len();
    saved.retain(|address, _| !address.eq_ignore_ascii_case(email));
    saved.len() != before
}

impl Config {
    pub fn load() -> Result<Self> {
        refuse_shared_directories()?;
        Self::load_from(&config_file_path()?)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            return Err(EntraError::message(format!(
                "config file {} is a symlink, refusing to load",
                path.display()
            )));
        }
        harden_file_permissions(path, &metadata)?;
        let contents = fs::read(path)?;
        serde_json::from_slice(&contents).map_err(Into::into)
    }

    pub fn save(&self) -> Result<()> {
        let dir = ensure_config_dirs()?;
        let data = serde_json::to_vec_pretty(self)?;
        atomic_write(&dir.join("config.json"), &data)
    }

    pub fn client_for(&self, email: &str) -> ClientConfig {
        let mut client = self
            .saved_client(email)
            .map(|(_, client)| client.clone())
            .unwrap_or_default();
        if client.tenant_id.is_empty() {
            client.tenant_id = DEFAULT_TENANT_ID.to_owned();
        }
        client
    }
}

impl Config {
    /// The everyday registration saved for an account, with the address it
    /// is saved under.
    pub fn saved_client(&self, email: &str) -> Option<(&String, &ClientConfig)> {
        registration(&self.clients, email)
    }

    /// The registrations in force: `saved_client` for each address, without
    /// the entries it passes over.
    pub fn saved_clients(&self) -> impl Iterator<Item = (&String, &ClientConfig)> {
        self.clients.iter().filter(|(email, _)| {
            self.saved_client(email)
                .is_some_and(|(winner, _)| winner == *email)
        })
    }

    /// Saves an account's everyday registration in place of any entry for
    /// the same address in another case.
    pub fn set_client(&mut self, email: &str, client: ClientConfig) {
        remove_registrations(&mut self.clients, email);
        self.clients.insert(email.to_owned(), client);
    }

    /// The audit registration saved for an account, if it has one.
    pub fn audit_client_for(&self, email: &str) -> Option<&ClientConfig> {
        registration(&self.audit_clients, email).map(|(_, client)| client)
    }

    /// `set_client` for the audit registration.
    pub fn set_audit_client(&mut self, email: &str, client: ClientConfig) {
        remove_registrations(&mut self.audit_clients, email);
        self.audit_clients.insert(email.to_owned(), client);
    }

    /// Removes an account's audit registration, in whatever case it is
    /// saved, and says whether there was one.
    pub fn remove_audit_client(&mut self, email: &str) -> bool {
        remove_registrations(&mut self.audit_clients, email)
    }

    /// Whether any account saved this client id as its audit registration.
    pub fn is_audit_client(&self, client_id: &str) -> bool {
        self.audit_clients
            .values()
            .any(|client| client.client_id.eq_ignore_ascii_case(client_id.trim()))
    }

    /// Whether any account saved this client id as its everyday registration.
    pub fn is_everyday_client(&self, client_id: &str) -> bool {
        self.clients
            .values()
            .any(|client| client.client_id.eq_ignore_ascii_case(client_id.trim()))
    }
}

pub fn config_dir() -> Result<PathBuf> {
    if let Some(value) = std::env::var_os("ENTRA_CONFIG_DIR") {
        return Ok(PathBuf::from(value));
    }
    dirs::config_dir()
        .map(|root| root.join("entra"))
        .ok_or_else(|| EntraError::message("could not determine the user configuration directory"))
}

pub fn accounts_dir() -> Result<PathBuf> {
    Ok(config_dir()?.join("accounts"))
}

pub fn config_file_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("config.json"))
}

pub fn ensure_config_dirs() -> Result<PathBuf> {
    let root = config_dir()?;
    ensure_dirs_at(&root)?;
    Ok(root)
}

/// Makes the configuration directory and its `accounts` directory. One that
/// `entra` creates is private to the user. One that already exists keeps its
/// permissions, because `ENTRA_CONFIG_DIR` may name a directory that serves
/// other purposes: it is refused when other users can write to it, and
/// reported when they can list it.
fn ensure_dirs_at(root: &Path) -> Result<()> {
    for path in [root.to_path_buf(), root.join("accounts")] {
        let existed = path.is_dir();
        // The mode is given at creation, so a directory that appears between
        // the check and here is never changed afterwards, only checked.
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        refuse_shared_directory(&path)?;
        if existed {
            warn_if_listable(&path);
        }
    }
    Ok(())
}

/// Refuses to read account or registration metadata from a configuration
/// directory, or an `accounts` directory in it, that other users can change.
pub fn refuse_shared_directories() -> Result<()> {
    refuse_shared_directory(&config_dir()?)?;
    refuse_shared_directory(&accounts_dir()?)
}

/// Whether a directory's owner is someone else. The administrator, `root`,
/// can change any file already, and may use a user's directory, as `sudo`
/// does on macOS.
#[cfg(unix)]
fn owned_by_another(owner: u32, user: u32) -> bool {
    owner != user && owner != 0 && user != 0
}

/// Refuses a configuration directory that other users own or can write to. The
/// files in it choose the app registration and tenant a sign-in goes
/// through, so whoever can replace them can redirect it. A directory that
/// does not exist yet is fine: it will be created private.
pub fn refuse_shared_directory(path: &Path) -> Result<()> {
    // SAFETY: geteuid takes nothing, cannot fail and touches no memory.
    #[cfg(unix)]
    let user = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let user = 0;
    refuse_shared_directory_as(path, user)
}

/// `refuse_shared_directory` for the user with this id.
fn refuse_shared_directory_as(path: &Path, user: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(EntraError::from(error)
                    .context(format!("checking config directory {}", path.display())));
            }
        };
        if metadata.is_dir() && owned_by_another(metadata.uid(), user) {
            return Err(EntraError::message(format!(
                "config directory {} belongs to another user, who can change the files in it; choose a directory of your own with ENTRA_CONFIG_DIR",
                path.display()
            )));
        }
        let mode = metadata.permissions().mode() & 0o777;
        if metadata.is_dir() && mode & 0o022 != 0 {
            return Err(EntraError::message(format!(
                "config directory {} has permissions {mode:o}, so other users can change the files in it; remove their write access (chmod go-w) or choose another directory with ENTRA_CONFIG_DIR",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, user);
    Ok(())
}

fn warn_if_listable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mode = metadata.permissions().mode() & 0o777;
            // Listing a directory needs its read bit; search alone does not
            // show the names in it.
            if mode & 0o044 != 0 {
                eprintln!(
                    "warning: config directory {} has permissions {mode:o}, so other users can see which accounts are signed in; entra did not create it and leaves it as it is (chmod 700 makes it private)",
                    path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| EntraError::message("configuration path has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let unique = format!(
        ".tmp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let temporary = parent.join(unique);
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        set_mode(&temporary, 0o600)?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn harden_file_permissions(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: config file {} has permissions {:o}, expected 600; fixing",
                path.display(),
                mode
            );
            set_mode(path, 0o600)?;
        }
    }
    #[cfg(not(unix))]
    let _ = (path, metadata);
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn reads_the_stored_config_format() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(
            &path,
            br#"{"default_account":"person@example.test","clients":{"person@example.test":{"client_id":"client","tenant_id":"tenant"}}}"#,
        )
        .unwrap();
        let config = Config::load_from(&path).unwrap();
        assert_eq!(config.default_account, "person@example.test");
        assert_eq!(config.client_for("person@example.test").client_id, "client");
    }

    #[test]
    fn audit_clients_are_optional_and_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, br#"{"default_account":"person@example.test"}"#).unwrap();
        let mut config = Config::load_from(&path).unwrap();
        assert!(config.audit_clients.is_empty());
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("audit_clients"));

        config.audit_clients.insert(
            "person@example.test".into(),
            ClientConfig {
                client_id: "00000000-0000-4000-8000-000000000002".into(),
                tenant_id: "00000000-0000-4000-8000-000000000001".into(),
            },
        );
        let reloaded: Config =
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        let audit = reloaded.audit_client_for("Person@Example.test").unwrap();
        assert_eq!(audit.client_id, "00000000-0000-4000-8000-000000000002");
        assert!(reloaded.is_audit_client("00000000-0000-4000-8000-000000000002"));
        assert!(!reloaded.is_everyday_client("00000000-0000-4000-8000-000000000002"));
    }

    #[cfg(unix)]
    #[test]
    fn only_directories_entra_creates_are_made_private() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = tempdir().unwrap();

        let created = dir.path().join("created");
        ensure_dirs_at(&created).unwrap();
        assert_eq!(mode(&created), 0o700);
        assert_eq!(mode(&created.join("accounts")), 0o700);

        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_dirs_at(&existing).unwrap();
        assert_eq!(
            mode(&existing),
            0o755,
            "an existing directory is left alone"
        );
        assert_eq!(mode(&existing.join("accounts")), 0o700);
    }

    #[test]
    fn the_lower_case_registration_wins_and_a_sign_in_replaces_the_others() {
        let client = |id: &str| ClientConfig {
            client_id: id.into(),
            tenant_id: String::new(),
        };
        let mut config = Config::default();
        config
            .clients
            .insert("Jane@example.test".into(), client("old"));
        let saved = |config: &Config, email: &str| {
            config
                .saved_client(email)
                .map(|(_, client)| client.client_id.clone())
        };
        assert_eq!(saved(&config, "jane@example.test").unwrap(), "old");
        config
            .clients
            .insert("jane@example.test".into(), client("new"));
        for email in ["jane@example.test", "Jane@example.test"] {
            assert_eq!(saved(&config, email).unwrap(), "new");
            assert_eq!(config.client_for(email).client_id, "new");
        }
        let in_force: Vec<_> = config.saved_clients().map(|(email, _)| email).collect();
        assert_eq!(in_force, ["jane@example.test"]);
        config.set_client("jane@example.test", client("newest"));
        assert_eq!(config.clients.len(), 1);
        assert_eq!(saved(&config, "JANE@example.test").unwrap(), "newest");
        assert_eq!(saved(&config, "john@example.test"), None);

        // The audit registrations follow the same rules.
        let audit = |config: &Config| {
            config
                .audit_client_for("jane@example.test")
                .map(|client| client.client_id.clone())
        };
        for (email, id) in [("Jane@example.test", "old"), ("jane@example.test", "new")] {
            config.audit_clients.insert(email.into(), client(id));
            assert_eq!(audit(&config).unwrap(), id);
        }
        let mut signed_in = config.clone();
        signed_in.set_audit_client("jane@example.test", client("newest"));
        assert_eq!(signed_in.audit_clients.len(), 1);
        assert_eq!(audit(&signed_in).unwrap(), "newest");
        assert!(config.remove_audit_client("jane@example.test"));
        assert!(config.audit_clients.is_empty());
        assert!(!config.remove_audit_client("jane@example.test"));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_of_another_user_is_not_trusted() {
        assert!(owned_by_another(502, 501));
        assert!(!owned_by_another(501, 501));
        assert!(!owned_by_another(0, 501), "root can change any file anyway");
        assert!(
            !owned_by_another(501, 0),
            "sudo with the user's own directory"
        );

        use std::os::unix::fs::MetadataExt;
        let dir = tempdir().unwrap();
        let owner = fs::metadata(dir.path()).unwrap().uid();
        refuse_shared_directory_as(dir.path(), owner).unwrap();
        // Tests run as root create directories every user accepts.
        if owner != 0 {
            let error = refuse_shared_directory_as(dir.path(), owner + 1).unwrap_err();
            assert!(
                error.to_string().contains("belongs to another user"),
                "{error}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_other_users_can_write_to_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        for mode in [0o777, 0o775, 0o1777] {
            let shared = dir.path().join(format!("shared-{mode:o}"));
            fs::create_dir(&shared).unwrap();
            fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
            let error = refuse_shared_directory(&shared).unwrap_err().to_string();
            assert!(error.contains("other users can change"), "{error}");
            assert!(ensure_dirs_at(&shared).is_err());
            assert!(!shared.join("accounts").exists());
        }
        refuse_shared_directory(&dir.path().join("missing")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_config() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("config.json");
        fs::write(&target, b"{}").unwrap();
        symlink(&target, &link).unwrap();
        assert!(Config::load_from(&link)
            .unwrap_err()
            .to_string()
            .contains("symlink"));
    }
}
