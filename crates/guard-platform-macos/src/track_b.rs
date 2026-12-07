use guard_engine::EngineError;
use guard_policy::FirewallPolicy;
use serde::{Deserialize, Serialize};

/// Dual-track macOS isolation selector:
/// - `PfAnchor`: Track A (v1 shipping) — in-kernel PF private anchor + LaunchDaemon.
/// - `SystemExtension`: Track B (future App Store / MDM) — signed Network Extension XPC bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacIsolationTrack {
    PfAnchor,
    SystemExtension,
}

/// Extension point reserved for macOS Track B (`NEPacketTunnelProvider` + `NEFilter*`).
pub trait SystemExtensionBridge: Send + Sync {
    fn is_extension_approved(&self) -> Result<bool, EngineError>;
    fn push_policy_via_xpc(&self, policy: &FirewallPolicy) -> Result<(), EngineError>;
    fn clear_policy_via_xpc(&self) -> Result<(), EngineError>;
}
