use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{CertificateConfig, Config};
use crate::error::{Error, Result};
use crate::files::{self, Attributes};
use crate::permissions::{CERT_MODE, KEY_MODE};

/// The mode of the state file, which certforge alone reads.
const STATE_MODE: u32 = 0o600;

/// Persistent state for tracking pre-publication and pending operations.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// Pending key rotations keyed by certificate name.
    #[serde(default)]
    pub pending_rotations: HashMap<String, PendingRotation>,
    /// The `domains` of the certificates that the CA issued for other names, as
    /// they were then, keyed by certificate name.
    #[serde(default)]
    pub other_names: HashMap<String, Vec<String>>,
    /// The names of the certificates whose TLSA records are still to be
    /// published after a renewal.
    #[serde(default)]
    pub tlsa_to_publish: BTreeSet<String>,
    /// The names of the certificates whose inline hooks haven't all succeeded
    /// since a renewal.
    #[serde(default)]
    pub inline_hooks_to_run: BTreeSet<String>,
    /// The names of the named hooks that a renewal triggered and that haven't
    /// succeeded since.
    #[serde(default)]
    pub hooks_to_run: BTreeSet<String>,
    #[serde(skip)]
    pub last_saved: LastSaved,
}

/// What the state file has, as far as this process loaded or saved it. It is no
/// part of the state itself, so it is the same in every comparison.
#[derive(Debug, Default, Clone)]
pub struct LastSaved(Option<Box<State>>);

impl PartialEq for LastSaved {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// State for a pending key rotation with DANE pre-publication.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingRotation {
    /// Path to the pending key
    pub pending_key_path: PathBuf,
    /// When the new TLSA was published at every name, or None while it isn't
    pub published_at: Option<DateTime<Utc>>,
    /// The old TLSA TTL in seconds (we must wait this long)
    pub old_ttl: u32,
}

impl PendingRotation {
    /// Check if enough time has elapsed for the old TLSA TTL to expire.
    pub fn ttl_expired(&self) -> bool {
        self.published_at.is_some_and(|published_at| {
            (Utc::now() - published_at).num_seconds() >= self.old_ttl as i64
        })
    }
}

impl State {
    /// Load state from the state directory.
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("state.json");
        let data = match std::fs::read_to_string(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    last_saved: LastSaved(Some(Box::default())),
                    ..Self::default()
                });
            }
            Err(e) => return Err(Error::State(format!("failed to read state file: {e}"))),
        };
        let mut state: State = serde_json::from_str(&data)
            .map_err(|e| Error::State(format!("failed to parse state file: {e}")))?;
        state.last_saved = LastSaved(Some(Box::new(state.clone())));
        Ok(state)
    }

    /// Notes all that is to be done once a new certificate is in its place: its
    /// TLSA records and its hooks, as far as it has them.
    pub fn mark_steps(&mut self, certificate: &CertificateConfig) {
        let name = &certificate.name;
        if !certificate.dane.is_empty() {
            self.tlsa_to_publish.insert(name.clone());
        }
        if !certificate.inline_hooks.is_empty() {
            self.inline_hooks_to_run.insert(name.clone());
        }
        self.hooks_to_run.extend(certificate.hooks.iter().cloned());
    }

    /// Forgets the TLSA records and the hooks to try again that `config` doesn't
    /// have any more.
    pub fn forget_unconfigured(&mut self, config: &Config) {
        let has = |name: &str, what: fn(&CertificateConfig) -> bool| {
            let mut certificates = config.certificates.iter();
            certificates.any(|certificate| certificate.name == name && what(certificate))
        };
        self.tlsa_to_publish
            .retain(|name| has(name, |certificate| !certificate.dane.is_empty()));
        self.inline_hooks_to_run
            .retain(|name| has(name, |certificate| !certificate.inline_hooks.is_empty()));
        self.hooks_to_run
            .retain(|name| config.hook.iter().any(|hook| hook.name == *name));
    }

    /// Has the state in `state_dir` no longer say that the TLSA records of the
    /// certificate `name` are to be published, if it does.
    pub fn forget_tlsa(state_dir: &Path, name: &str) -> Result<()> {
        let mut state = Self::load(state_dir)?;
        if state.tlsa_to_publish.remove(name) {
            state.save(state_dir)?;
        }
        Ok(())
    }

    /// Saves the state to the state directory if it isn't what was last loaded
    /// or saved there.
    pub fn save_changes(&mut self, state_dir: &Path) -> Result<()> {
        if self.last_saved.0.as_deref() == Some(&*self) {
            return Ok(());
        }
        self.save(state_dir)
    }

    /// Save state to the state directory.
    pub fn save(&mut self, state_dir: &Path) -> Result<()> {
        let path = state_dir.join("state.json");
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| Error::State(format!("failed to serialize state: {e}")))?;
        files::write(&path, data.as_bytes(), &Attributes::mode(STATE_MODE))
            .map_err(|e| Error::State(format!("failed to write {}: {e}", path.display())))?;
        self.last_saved = LastSaved(None);
        self.last_saved = LastSaved(Some(Box::new(self.clone())));
        Ok(())
    }
}

/// A certificate that the CA issued and that couldn't be put in its place,
/// which is kept in files of its own in the state directory.
pub struct Issued {
    /// The certificate chain.
    pub cert_pem: String,
    /// The private key, if it is a new one that isn't in its place either.
    pub key: Option<Vec<u8>>,
}

impl Issued {
    /// What the names of the files end with, of the certificate and of its key.
    const SUFFIXES: [&str; 2] = [".pem", ".key"];

    fn directory(state_dir: &Path) -> PathBuf {
        state_dir.join("issued")
    }

    /// The files of the certificate `name` and of its key.
    fn paths(state_dir: &Path, name: &str) -> [PathBuf; 2] {
        Self::SUFFIXES.map(|suffix| Self::directory(state_dir).join(format!("{name}{suffix}")))
    }

    /// Removes what is kept for the certificates that `config` doesn't have any
    /// more, or, with `dry_run`, logs that it would.
    pub fn remove_unconfigured(state_dir: &Path, config: &Config, dry_run: bool) {
        let entries = std::fs::read_dir(Self::directory(state_dir));
        for entry in entries.into_iter().flatten().flatten() {
            let file = entry.file_name();
            let file = file.to_str().unwrap_or_default();
            let mut suffixes = Self::SUFFIXES.iter();
            let name = suffixes.find_map(|suffix| file.strip_suffix(suffix));
            let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
            let gone = |name| config.certificates.iter().all(|cert| cert.name != name);
            if !is_file || !name.is_some_and(gone) {
                continue;
            }
            let path = entry.path();
            if dry_run {
                tracing::info!(path = %path.display(), "dry-run: would remove a kept file of a certificate that isn't configured");
            } else if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!(path = %path.display(), error = %e, "failed to remove a file of a kept certificate");
            } else {
                tracing::info!(path = %path.display(), "removed a kept file of a certificate that isn't configured");
            }
        }
    }

    /// Reads what is kept for the certificate `name`, if anything is.
    pub fn load(state_dir: &Path, name: &str) -> Result<Option<Self>> {
        let read = |path: &Path| match std::fs::read(path) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::State(format!(
                "failed to read {}: {e}",
                path.display()
            ))),
        };
        let [cert_path, key_path] = Self::paths(state_dir, name);
        let Some(cert_pem) = read(&cert_path)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            cert_pem: String::from_utf8_lossy(&cert_pem).into_owned(),
            key: read(&key_path)?,
        }))
    }

    /// Keeps the certificate `name`, in place of one that may be there. An
    /// error leaves nothing of it.
    pub fn save(&self, state_dir: &Path, name: &str) -> Result<()> {
        Self::remove(state_dir, name);
        let [cert_path, key_path] = Self::paths(state_dir, name);
        let write = |path: &Path, data: &[u8], mode| {
            files::write(path, data, &Attributes::mode(mode))
                .map_err(|e| Error::State(format!("failed to write {}: {e}", path.display())))
        };
        let key = self.key.as_ref();
        key.map_or(Ok(()), |key| write(&key_path, key, KEY_MODE))
            .and_then(|()| write(&cert_path, self.cert_pem.as_bytes(), CERT_MODE))
            .inspect_err(|_| Self::remove(state_dir, name))
    }

    /// Removes what is kept for the certificate `name`, if anything is, and
    /// logs a warning when it can't.
    pub fn remove(state_dir: &Path, name: &str) {
        for path in Self::paths(state_dir, name) {
            if let Err(e) = std::fs::remove_file(&path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %path.display(), error = %e, "failed to remove a file of a kept certificate");
            }
        }
    }
}
