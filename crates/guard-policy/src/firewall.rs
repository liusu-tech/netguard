use guard_protocol::{
    ApprovedEndpoint, LanPolicy, DEFAULT_DNS_LISTEN_IPV4, DEFAULT_MACOS_TUN_NAME, DEFAULT_TUN_NAME,
};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DialerIdentity {
    UnixUid {
        uid: u32,
        cgroup_path: Option<String>,
    },
    WindowsService {
        app_path: String,
        service_sid: String,
        sha256: String,
    },
}

/// Platform-agnostic Firewall Intent IR consumed by Linux (nftables), Windows (WFP),
/// macOS (PF / Network Extension), and FakePlatform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPolicy {
    pub tun_interface: String,
    pub dns_listen_addr: Ipv4Addr,
    pub uplinks: Vec<String>,
    pub bridges: Vec<String>,
    pub approved_endpoints: Vec<ApprovedEndpoint>,
    pub dialer_identity: DialerIdentity,
    pub lan_policy: LanPolicy,
    pub lan_subnets: Vec<(String, Ipv4Net)>,
    pub block_ipv6: bool,
    /// When true, drops all outbound/forward except loopback (used during early boot or arm).
    pub deny_all_mode: bool,
}

impl FirewallPolicy {
    pub fn deny_all(dialer_identity: DialerIdentity) -> Self {
        let default_tun = if cfg!(target_os = "macos") {
            DEFAULT_MACOS_TUN_NAME
        } else {
            DEFAULT_TUN_NAME
        };
        Self {
            tun_interface: default_tun.to_string(),
            dns_listen_addr: DEFAULT_DNS_LISTEN_IPV4
                .parse()
                .expect("valid static DNS IPv4"),
            uplinks: Vec::new(),
            bridges: Vec::new(),
            approved_endpoints: Vec::new(),
            dialer_identity,
            lan_policy: LanPolicy::default(),
            lan_subnets: Vec::new(),
            block_ipv6: true,
            deny_all_mode: true,
        }
    }
}

pub fn default_remote_ports() -> Vec<u16> {
    LanPolicy::default().inbound_remote_ports
}
