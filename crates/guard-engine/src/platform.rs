use crate::EngineError;
use guard_drivers::CoreLaunchSpec;
use guard_policy::{DialerIdentity, FirewallPolicy};
use guard_protocol::{
    CapabilityMatrix, ConnectionsSnapshot, ExternalHandoverSpec, FirewallCounters, LanPolicy,
    ProxyProbeResult, RemoteSessionWarning, UplinkMode, DEFAULT_TUN_NAME,
};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub type LanSubnets = Vec<(String, Ipv4Net)>;
pub type LanAndSessions = (LanSubnets, Vec<RemoteSessionWarning>);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub captured_at_unix: u64,
    pub dns_backend: String,
    pub original_resolv_conf: Option<String>,
    pub had_system_proxy: bool,
    pub platform_opaque: Option<String>,
}

/// Unified OS abstraction implemented by Linux, Windows, macOS, and FakePlatform.
pub trait Platform: Send + Sync {
    fn capabilities(&self) -> CapabilityMatrix;
    fn tun_interface_name(&self) -> String {
        DEFAULT_TUN_NAME.to_string()
    }
    fn dialer_identity(&self) -> Result<DialerIdentity, EngineError>;
    fn detect_uplinks_and_bridges(
        &self,
        mode: &UplinkMode,
        configured_bridges: &[String],
    ) -> Result<(Vec<String>, Vec<String>), EngineError>;
    fn check_conflicts(
        &self,
        uplinks: &[String],
        bridges: &[String],
        allow_own_tun: bool,
    ) -> Result<(), EngineError>;
    fn snapshot_normal_network(&self) -> Result<NetworkSnapshot, EngineError>;
    fn restore_normal_network(&self, snapshot: &NetworkSnapshot) -> Result<(), EngineError>;
    fn compute_lan_and_sessions(
        &self,
        uplinks: &[String],
        lan_policy: &LanPolicy,
    ) -> Result<LanAndSessions, EngineError>;

    fn apply_firewall(&self, policy: &FirewallPolicy) -> Result<(), EngineError>;
    fn update_lan_allowlist(&self, subnets: &[(String, Ipv4Net)]) -> Result<(), EngineError>;
    fn remove_firewall(&self) -> Result<(), EngineError>;
    fn is_firewall_active(&self) -> Result<bool, EngineError>;
    fn firewall_counters(&self) -> FirewallCounters;

    fn validate_core_config(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError>;
    fn start_capture_and_core(
        &self,
        spec: &CoreLaunchSpec,
        policy: &FirewallPolicy,
    ) -> Result<(), EngineError>;
    fn swap_core_backend(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError>;
    fn stop_capture_and_core(&self) -> Result<(), EngineError>;
    fn is_capture_ready(&self) -> bool;

    fn apply_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError>;
    fn remove_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError>;
    fn apply_dns(&self, dns_ip: Ipv4Addr) -> Result<(), EngineError>;
    fn restore_dns(&self) -> Result<(), EngineError>;
    fn probe_proxy(&self, spec: &CoreLaunchSpec) -> ProxyProbeResult;

    /// Zero-Leak Handover: called AFTER `arm` has locked the kernel firewall to ask the
    /// external proxy client (e.g. Clash Verge Rev) to release its TUN cleanly.
    fn yield_external_proxy(&self, _spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        Ok(())
    }

    /// Optional restore of external proxy TUN after `finish_disable` returns to normal network.
    fn restore_external_proxy(&self, _spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        Ok(())
    }

    /// Snapshot of active/recently-closed connections observed by our TUN capture plane.
    fn connections_snapshot(&self) -> ConnectionsSnapshot {
        ConnectionsSnapshot::default()
    }

    /// Force-close a single tracked TUN connection by ID.
    fn close_connection(&self, _id: &str) -> Result<(), EngineError> {
        Ok(())
    }

    /// Force-close all tracked active TUN connections.
    fn close_all_connections(&self) -> Result<(), EngineError> {
        Ok(())
    }
}
