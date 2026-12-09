//! macOS platform backend (Dual-Track Interface):
//! - Track A (v1 shipping): LaunchDaemon + PF private sub-anchor (`com.apple/000.netguard.isolation`) +
//!   reference-counted `pfctl -E`/`-X` token + dedicated `_netguard` UID/GID + `/2` suppression &
//!   `/32` host routes + `networksetup`/`mDNSResponder` DNS takeover.
//! - Track B (extension point): Signed Network Extension (`NEPacketTunnelProvider` + `NEFilter*`).

#[cfg(target_os = "macos")]
pub mod macos;
pub mod parse_net;
pub mod pf;
pub mod track_b;

#[cfg(target_os = "macos")]
pub use macos::{emergency_cleanup_offline, MacPlatform, NG_MAC_TUN_ROUTES};
pub use pf::{
    parse_pf_rule_counters, parse_pf_token, render_pf_anchor, render_pf_anchor_with_group,
    MacHostRoute, PF_ANCHOR_NAME, PF_LAN_TABLE,
};
pub use track_b::{MacIsolationTrack, SystemExtensionBridge};
