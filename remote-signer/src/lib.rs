//! Reference implementation of a Remote Signer verification set.
//!
//! This crate models signer-side authorization checks discussed in the paper:
//! Remote Attestation (RA) allowlisting, Attested Channel (AC) binding, Epoch fencing,
//! Continuity Anchor checks, lightweight Policy Context checks, per-channel commitment
//! sequence monotonicity (`last_seq[channel]`), and safety-critical hand-offs
//! (Exit Bundle + Penalty Kit) prior to releasing outputs derived from private keys.
//!
//! The signer includes a small, file-backed persistence layer so that rollback-detection
//! anchors and per-channel sequence state survive process restarts.

pub mod types;
pub mod store;
pub mod watchtower;
pub mod signer;

pub use signer::{RemoteSigner, RemoteSignerConfig, SignerError, VERIFICATION_SET};
pub use store::{FileStore, MemoryStore, PersistedState, Store};
pub use watchtower::{FailingWatchtower, InMemoryWatchtower, WatchtowerClient};
pub use types::*;
