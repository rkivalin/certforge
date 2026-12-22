use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::files::{self, Attributes};

/// The mode of the state file, which certforge alone reads.
const STATE_MODE: u32 = 0o600;

/// Persistent state for tracking pre-publication and pending operations.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// Pending key rotations keyed by certificate name.
    #[serde(default)]
    pub pending_rotations: HashMap<String, PendingRotation>,
}

/// State for a pending key rotation with DANE pre-publication.
#[derive(Debug, Serialize, Deserialize)]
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(Error::State(format!("failed to read state file: {e}"))),
        };
        let state: State = serde_json::from_str(&data)
            .map_err(|e| Error::State(format!("failed to parse state file: {e}")))?;
        Ok(state)
    }

    /// Save state to the state directory.
    pub fn save(&self, state_dir: &Path) -> Result<()> {
        let path = state_dir.join("state.json");
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| Error::State(format!("failed to serialize state: {e}")))?;
        files::write(&path, data.as_bytes(), &Attributes::mode(STATE_MODE))
            .map_err(|e| Error::State(format!("failed to write {}: {e}", path.display())))
    }
}
