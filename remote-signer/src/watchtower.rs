use std::sync::Mutex;

use crate::types::PenaltyKit;

pub trait WatchtowerClient: Send + Sync {
    fn handoff_penalty_kit(&self, kit: &PenaltyKit) -> Result<(), WatchtowerError>;
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum WatchtowerError {
    #[error("watchtower handoff failed")]
    HandoffFailed,
}

/// A default in-memory watchtower client.
///
/// It records handoffs and always returns Ok.
#[derive(Default)]
pub struct InMemoryWatchtower {
    handoffs: Mutex<Vec<(String, u64)>>,
}

impl InMemoryWatchtower {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn handoff_count(&self) -> usize {
        self.handoffs.lock().expect("poison").len()
    }
}

impl WatchtowerClient for InMemoryWatchtower {
    fn handoff_penalty_kit(&self, kit: &PenaltyKit) -> Result<(), WatchtowerError> {
        self.handoffs
            .lock()
            .expect("poison")
            .push((kit.channel_id.clone(), kit.seq));
        Ok(())
    }
}

/// Test helper: a watchtower client that always fails.
pub struct FailingWatchtower;

impl WatchtowerClient for FailingWatchtower {
    fn handoff_penalty_kit(&self, _kit: &PenaltyKit) -> Result<(), WatchtowerError> {
        Err(WatchtowerError::HandoffFailed)
    }
}
