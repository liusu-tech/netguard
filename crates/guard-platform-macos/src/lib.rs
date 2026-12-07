//! macOS platform backend (Dual-Track Interface):
//! - Track A (v1 shipping): LaunchDaemon + PF private anchor (`org.netguard.isolation`) +
//!   reference-counted `pfctl -E`/`-X` token + dedicated `_netguard` UID + `/32` host routes +
//!   `SCDynamicStore` DNS takeover.
//! - Track B (extension point): Signed Network Extension (`NEPacketTunnelProvider` + `NEFilter*`).

pub mod pf;
pub mod track_b;

pub use pf::{render_pf_anchor, MacHostRoute, PF_ANCHOR_NAME};
pub use track_b::{MacIsolationTrack, SystemExtensionBridge};
