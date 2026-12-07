//! Platform-agnostic WAL transactional state machine (`GuardEngine`), OS `Platform` trait,
//! and in-memory fault-injectable `FakePlatform` for exhaustive verification.

pub mod fake;
pub mod fsm;
pub mod platform;
pub mod wal;

pub use fake::FakePlatform;
pub use fsm::GuardEngine;
pub use platform::{NetworkSnapshot, Platform};
#[cfg(windows)]
pub use wal::apply_strict_private_dacl;
pub use wal::WalState;

use guard_protocol::ErrorCode;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("{message}")]
pub struct EngineError {
    pub code: ErrorCode,
    pub message: String,
}

impl EngineError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
