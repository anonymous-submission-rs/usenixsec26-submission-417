use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::types::{AuthorizationReply, ContinuityAnchor, ExitBundle};

/// Signer state that should survive process restarts.
///
/// This is compact: it captures the minimum information
/// needed to (i) reject host-side rollback after signer restart and
/// (ii) maintain Exit-to-L1 recovery artifacts.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedState {
    pub last_anchor: Option<ContinuityAnchor>,
    pub last_seq: HashMap<String, u64>,

    /// Latest Exit Bundle per channel (simplified model).
    pub exit_bundles: HashMap<String, ExitBundle>,

    /// Optional: last reply cache per channel to preserve idempotent retries
    /// even across signer restart.
    pub last_reply: HashMap<String, PersistedReply>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedReply {
    pub seq: u64,
    pub digest: [u8; 32],
    pub reply: AuthorizationReply,
}

pub trait Store: Send + Sync {
    fn load(&self) -> Result<PersistedState, StoreError>;
    fn save(&self, state: &PersistedState) -> Result<(), StoreError>;
}

#[derive(thiserror::Error, Debug)]
pub enum StoreError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("serde error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// In-memory store (default for tests).
#[derive(Default)]
pub struct MemoryStore {
    inner: std::sync::Mutex<PersistedState>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store for MemoryStore {
    fn load(&self) -> Result<PersistedState, StoreError> {
        Ok(self.inner.lock().expect("poison").clone())
    }

    fn save(&self, state: &PersistedState) -> Result<(), StoreError> {
        *self.inner.lock().expect("poison") = state.clone();
        Ok(())
    }
}

/// File-backed store.
///
/// Uses JSON + atomic rename to provide crash-safe updates.
///
/// Production deployments should consider a small embedded DB and explicit
/// directory fsync semantics, depending on durability requirements.
pub struct FileStore {
    dir: PathBuf,
    filename: String,
}

impl FileStore {
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            filename: "remote_signer_state.json".to_string(),
        })
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join(&self.filename)
    }

    fn tmp_path(&self) -> PathBuf {
        self.dir.join(format!("{}.tmp", &self.filename))
    }
}

impl Store for FileStore {
    fn load(&self) -> Result<PersistedState, StoreError> {
        let p = self.state_path();
        match fs::read(&p) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(PersistedState::default()),
            Err(e) => Err(StoreError::Io(e)),
        }
    }

    fn save(&self, state: &PersistedState) -> Result<(), StoreError> {
        let data = serde_json::to_vec_pretty(state)?;

        let tmp = self.tmp_path();
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
        }

        fs::rename(tmp, self.state_path())?;
        Ok(())
    }
}
