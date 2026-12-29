//! AsterWarden Core — Pure Rust Zero-Knowledge Bitwarden / Vaultwarden Engine

pub mod api;
pub mod biometric;
pub mod crypto;
pub mod cxf;
pub mod db;
pub mod generator;
pub mod mapper;
pub mod outbox;
pub mod portability;
pub mod psl;
pub mod realtime;
pub mod send;
pub mod ssh_keygen;
pub mod store;
pub mod templates;
pub mod totp;
pub mod types;
#[cfg(feature = "v2-preview")]
mod v2;
#[cfg(feature = "v2-create")]
pub use v2::ProjectChange;
pub mod vault;
pub mod wallet;
pub mod watchtower;

pub use outbox::{
    RemoteCreateCandidate, ResolvedUnconfirmedOp, UnconfirmedCreateCheckResult,
    UnconfirmedPendingOp,
};
pub use types::*;
pub use vault::{DevicePollOutcome, VaultError, VaultLoginOutcome, VaultService, VaultStatus};
