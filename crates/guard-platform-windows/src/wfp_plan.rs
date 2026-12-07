use guard_policy::{parse_private_lan_cidr, DialerIdentity, FirewallPolicy};
use guard_protocol::{LanAccessMode, LanDirection, LanPortSpec, LanProto, TransportProto};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

pub const NETGUARD_WFP_PROVIDER_GUID: &str = "4b7f8d32-9e54-4a12-8b3d-2a7c1f910001";
pub const NETGUARD_WFP_SUBLAYER_GUID: &str = "4b7f8d32-9e54-4a12-8b3d-2a7c1f910002";
pub const NETGUARD_SUBLAYER_WEIGHT: u16 = 0xFFFF;

/// Read-only Named Pipe SDDL: SYSTEM + Builtin Admins + Authenticated Users minimal client mask (`0x0012019B`).
/// Grants `SYNCHRONIZE | READ_CONTROL | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES`,
/// strictly EXCLUDING `FILE_CREATE_PIPE_INSTANCE (0x0004)` so unprivileged users can never squat or instantiate server pipe handles!
pub const NETGUARD_PIPE_READ_AU_ACCESS_MASK: u32 = 0x0012_019B;
pub const NETGUARD_PIPE_READ_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)";
/// Privileged Write Named Pipe SDDL: strictly SYSTEM + Builtin Administrators only.
pub const NETGUARD_PIPE_WRITE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    OutboundTransportV4,
    OutboundTransportV6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WfpAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterRule {
    pub name: String,
    pub layer: WfpLayer,
    pub action: WfpAction,
    pub weight: u8,
    pub persistent: bool,
    pub boottime: bool,
    pub match_app_path: Option<String>,
    pub match_service_sid: Option<String>,
    pub remote_ip: Option<IpAddr>,
    pub remote_cidr: Option<Ipv4Net>,
    pub remote_port: Option<u16>,
    pub remote_port_range: Option<(u16, u16)>,
    pub local_port: Option<u16>,
    pub local_port_range: Option<(u16, u16)>,
    pub proto: Option<TransportProto>,
    pub only_non_tun_interfaces: bool,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRouteEntry {
    pub destination_ipv4: String,
    pub prefix_len: u8,
    pub via_physical_gateway: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpTransactionPlan {
    pub provider_guid: String,
    pub sublayer_guid: String,
    pub sublayer_weight: u16,
    pub filters: Vec<WfpFilterRule>,
    pub host_routes: Vec<HostRouteEntry>,
}

fn wfp_protos(proto: LanProto) -> &'static [TransportProto] {
    match proto {
        LanProto::Tcp => &[TransportProto::Tcp],
        LanProto::Udp => &[TransportProto::Udp],
        LanProto::TcpAndUdp => &[TransportProto::Tcp, TransportProto::Udp],
    }
}

/// Compile platform-agnostic `FirewallPolicy` into a complete, atomic Windows WFP transaction plan.
pub fn compile_wfp_transaction(policy: &FirewallPolicy) -> WfpTransactionPlan {
    let mut filters = Vec::new();
    let mut host_routes = Vec::new();

    // 1. Boot-time + Persistent baseline permits: Loopback, DHCP (68 -> 67), and inbound LAN remote ports.
    for (persistent, boottime, suffix) in [(true, false, "persistent"), (false, true, "boottime")] {
        filters.push(WfpFilterRule {
            name: format!("ng_permit_loopback_v4_{suffix}"),
            layer: WfpLayer::AleAuthConnectV4,
            action: WfpAction::Permit,
            weight: 15,
            persistent,
            boottime,
            match_app_path: None,
            match_service_sid: None,
            remote_ip: None,
            remote_cidr: Some("127.0.0.0/8".parse().unwrap()),
            remote_port: None,
            remote_port_range: None,
            local_port: None,
            local_port_range: None,
            proto: None,
            only_non_tun_interfaces: false,
            description: "Allow local loopback (needed for guard-tun <-> local SOCKS5)".into(),
        });
        filters.push(WfpFilterRule {
            name: format!("ng_permit_loopback_v6_{suffix}"),
            layer: WfpLayer::AleAuthConnectV6,
            action: WfpAction::Permit,
            weight: 15,
            persistent,
            boottime,
            match_app_path: None,
            match_service_sid: None,
            remote_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            remote_cidr: None,
            remote_port: None,
            remote_port_range: None,
            local_port: None,
            local_port_range: None,
            proto: None,
            only_non_tun_interfaces: false,
            description:
                "Allow local IPv6 loopback ::1 (preserves localhost IPC for external apps)".into(),
        });
        filters.push(WfpFilterRule {
            name: format!("ng_permit_dhcp_v4_{suffix}"),
            layer: WfpLayer::AleAuthConnectV4,
            action: WfpAction::Permit,
            weight: 14,
            persistent,
            boottime,
            match_app_path: None,
            match_service_sid: None,
            remote_ip: None,
            remote_cidr: None,
            remote_port: Some(67),
            remote_port_range: None,
            local_port: Some(68),
            local_port_range: None,
            proto: Some(TransportProto::Udp),
            only_non_tun_interfaces: false,
            description: "Allow DHCPv4 renewal during boot and runtime".into(),
        });

        // Preserve inbound LAN remote services (RDP 3389, SSH 22, SMB 445, custom ports).
        for &port in &policy.lan_policy.inbound_remote_ports {
            for (_iface, subnet) in &policy.lan_subnets {
                filters.push(WfpFilterRule {
                    name: format!("ng_lan_inbound_{port}_{suffix}"),
                    layer: WfpLayer::AleAuthRecvAcceptV4,
                    action: WfpAction::Permit,
                    weight: 13,
                    persistent,
                    boottime,
                    match_app_path: None,
                    match_service_sid: None,
                    remote_ip: None,
                    remote_cidr: Some(*subnet),
                    remote_port: None,
                    remote_port_range: None,
                    local_port: Some(port),
                    local_port_range: None,
                    proto: Some(TransportProto::Tcp),
                    only_non_tun_interfaces: false,
                    description: format!("Permit inbound LAN remote service port {port}"),
                });
                filters.push(WfpFilterRule {
                    name: format!("ng_lan_reply_{port}_{suffix}"),
                    layer: WfpLayer::OutboundTransportV4,
                    action: WfpAction::Permit,
                    weight: 13,
                    persistent,
                    boottime,
                    match_app_path: None,
                    match_service_sid: None,
                    remote_ip: None,
                    remote_cidr: Some(*subnet),
                    remote_port: None,
                    remote_port_range: None,
                    local_port: Some(port),
                    local_port_range: None,
                    proto: Some(TransportProto::Tcp),
                    only_non_tun_interfaces: false,
                    description: format!(
                        "Permit outbound reply packets for existing LAN port {port}"
                    ),
                });
            }
        }

        // Default catch-all BLOCK rules in our dedicated high-weight sublayer.
        filters.push(WfpFilterRule {
            name: format!("ng_block_all_v4_{suffix}"),
            layer: WfpLayer::AleAuthConnectV4,
            action: WfpAction::Block,
            weight: 1,
            persistent,
            boottime,
            match_app_path: None,
            match_service_sid: None,
            remote_ip: None,
            remote_cidr: None,
            remote_port: None,
            remote_port_range: None,
            local_port: None,
            local_port_range: None,
            proto: None,
            only_non_tun_interfaces: true,
            description: "Fail-Closed catch-all IPv4 outbound block on physical NICs".into(),
        });

        if policy.block_ipv6 {
            filters.push(WfpFilterRule {
                name: format!("ng_block_all_v6_{suffix}"),
                layer: WfpLayer::AleAuthConnectV6,
                action: WfpAction::Block,
                weight: 1,
                persistent,
                boottime,
                match_app_path: None,
                match_service_sid: None,
                remote_ip: None,
                remote_cidr: None,
                remote_port: None,
                remote_port_range: None,
                local_port: None,
                local_port_range: None,
                proto: None,
                only_non_tun_interfaces: false,
                description: "Fail-Closed strict IPv6 outbound block".into(),
            });
        }
    }

    // 2. Defeat Windows SMHNR & local router DNS/DoT/DoQ leaks (weight 13 > outbound LAN rules weight 8).
    if policy.lan_policy.block_lan_dns {
        for (port, proto) in [
            (53, TransportProto::Udp),
            (53, TransportProto::Tcp),
            (853, TransportProto::Tcp),
            (853, TransportProto::Udp),
        ] {
            filters.push(WfpFilterRule {
                name: format!("ng_block_smhnr_dns_{port}_{proto:?}"),
                layer: WfpLayer::AleAuthConnectV4,
                action: WfpAction::Block,
                weight: 13,
                persistent: true,
                boottime: false,
                match_app_path: None,
                match_service_sid: None,
                remote_ip: None,
                remote_cidr: None,
                remote_port: Some(port),
                remote_port_range: None,
                local_port: None,
                local_port_range: None,
                proto: Some(proto),
                only_non_tun_interfaces: true,
                description: "Block direct DNS/DoT/DoQ on physical adapters (overrides LAN rules)"
                    .into(),
            });
        }
    }

    // 3. Permit custom LAN computers / private subnets and optional full local subnet mode.
    if !policy.deny_all_mode {
        if matches!(
            policy.lan_policy.mode,
            LanAccessMode::AllowListedPeers | LanAccessMode::AllowLocalSubnet
        ) {
            for rule in &policy.lan_policy.custom_rules {
                if !rule.enabled {
                    continue;
                }
                let Ok(cidr) = parse_private_lan_cidr(&rule.target_cidr) else {
                    continue;
                };
                let allow_out = matches!(
                    rule.direction,
                    LanDirection::Outbound | LanDirection::Bidirectional
                );
                let allow_in = matches!(
                    rule.direction,
                    LanDirection::InboundReply | LanDirection::Bidirectional
                );

                for &proto in wfp_protos(rule.proto) {
                    if allow_out {
                        match &rule.ports {
                            LanPortSpec::Any => filters.push(WfpFilterRule {
                                name: format!("ng_lan_custom_out_{}_{proto:?}", rule.id),
                                layer: WfpLayer::AleAuthConnectV4,
                                action: WfpAction::Permit,
                                weight: 8,
                                persistent: true,
                                boottime: false,
                                match_app_path: None,
                                match_service_sid: None,
                                remote_ip: None,
                                remote_cidr: Some(cidr),
                                remote_port: None,
                                remote_port_range: None,
                                local_port: None,
                                local_port_range: None,
                                proto: Some(proto),
                                only_non_tun_interfaces: false,
                                description: format!("Outbound LAN rule {} ({cidr})", rule.label),
                            }),
                            LanPortSpec::Ports { ports } => {
                                for &p in ports {
                                    filters.push(WfpFilterRule {
                                        name: format!(
                                            "ng_lan_custom_out_{}_{p}_{proto:?}",
                                            rule.id
                                        ),
                                        layer: WfpLayer::AleAuthConnectV4,
                                        action: WfpAction::Permit,
                                        weight: 8,
                                        persistent: true,
                                        boottime: false,
                                        match_app_path: None,
                                        match_service_sid: None,
                                        remote_ip: None,
                                        remote_cidr: Some(cidr),
                                        remote_port: Some(p),
                                        remote_port_range: None,
                                        local_port: None,
                                        local_port_range: None,
                                        proto: Some(proto),
                                        only_non_tun_interfaces: false,
                                        description: format!(
                                            "Outbound LAN rule {} ({cidr}:{p})",
                                            rule.label
                                        ),
                                    });
                                }
                            }
                            LanPortSpec::Range { start, end } => filters.push(WfpFilterRule {
                                name: format!(
                                    "ng_lan_custom_out_{}_{start}_{end}_{proto:?}",
                                    rule.id
                                ),
                                layer: WfpLayer::AleAuthConnectV4,
                                action: WfpAction::Permit,
                                weight: 8,
                                persistent: true,
                                boottime: false,
                                match_app_path: None,
                                match_service_sid: None,
                                remote_ip: None,
                                remote_cidr: Some(cidr),
                                remote_port: None,
                                remote_port_range: Some((*start, *end)),
                                local_port: None,
                                local_port_range: None,
                                proto: Some(proto),
                                only_non_tun_interfaces: false,
                                description: format!(
                                    "Outbound LAN rule {} ({cidr}:{start}-{end})",
                                    rule.label
                                ),
                            }),
                        }
                    }
                    if allow_in {
                        match &rule.ports {
                            LanPortSpec::Any => filters.push(WfpFilterRule {
                                name: format!("ng_lan_custom_in_{}_{proto:?}", rule.id),
                                layer: WfpLayer::AleAuthRecvAcceptV4,
                                action: WfpAction::Permit,
                                weight: 8,
                                persistent: true,
                                boottime: false,
                                match_app_path: None,
                                match_service_sid: None,
                                remote_ip: None,
                                remote_cidr: Some(cidr),
                                remote_port: None,
                                remote_port_range: None,
                                local_port: None,
                                local_port_range: None,
                                proto: Some(proto),
                                only_non_tun_interfaces: false,
                                description: format!("Inbound LAN rule {} ({cidr})", rule.label),
                            }),
                            LanPortSpec::Ports { ports } => {
                                for &lp in ports {
                                    filters.push(WfpFilterRule {
                                        name: format!(
                                            "ng_lan_custom_in_{}_{lp}_{proto:?}",
                                            rule.id
                                        ),
                                        layer: WfpLayer::AleAuthRecvAcceptV4,
                                        action: WfpAction::Permit,
                                        weight: 8,
                                        persistent: true,
                                        boottime: false,
                                        match_app_path: None,
                                        match_service_sid: None,
                                        remote_ip: None,
                                        remote_cidr: Some(cidr),
                                        remote_port: None,
                                        remote_port_range: None,
                                        local_port: Some(lp),
                                        local_port_range: None,
                                        proto: Some(proto),
                                        only_non_tun_interfaces: false,
                                        description: format!(
                                            "Inbound LAN rule {} ({cidr}:{lp})",
                                            rule.label
                                        ),
                                    });
                                }
                            }
                            LanPortSpec::Range { start, end } => filters.push(WfpFilterRule {
                                name: format!(
                                    "ng_lan_custom_in_{}_{start}_{end}_{proto:?}",
                                    rule.id
                                ),
                                layer: WfpLayer::AleAuthRecvAcceptV4,
                                action: WfpAction::Permit,
                                weight: 8,
                                persistent: true,
                                boottime: false,
                                match_app_path: None,
                                match_service_sid: None,
                                remote_ip: None,
                                remote_cidr: Some(cidr),
                                remote_port: None,
                                remote_port_range: None,
                                local_port: None,
                                local_port_range: Some((*start, *end)),
                                proto: Some(proto),
                                only_non_tun_interfaces: false,
                                description: format!(
                                    "Inbound LAN rule {} ({cidr}:{start}-{end})",
                                    rule.label
                                ),
                            }),
                        }
                    }
                }
            }
        }

        if policy.lan_policy.mode == LanAccessMode::AllowLocalSubnet {
            for (_iface, subnet) in &policy.lan_subnets {
                filters.push(WfpFilterRule {
                    name: format!("ng_lan_subnet_out_{subnet}"),
                    layer: WfpLayer::AleAuthConnectV4,
                    action: WfpAction::Permit,
                    weight: 7,
                    persistent: true,
                    boottime: false,
                    match_app_path: None,
                    match_service_sid: None,
                    remote_ip: None,
                    remote_cidr: Some(*subnet),
                    remote_port: None,
                    remote_port_range: None,
                    local_port: None,
                    local_port_range: None,
                    proto: None,
                    only_non_tun_interfaces: false,
                    description: format!(
                        "Allow full on-link LAN subnet {subnet} (DNS still blocked at weight 13)"
                    ),
                });
            }
        }

        // 4. Permit ONLY the verified proxy engine identity to approved endpoints + `/32` host routes.
        let (app_path, service_sid) = match &policy.dialer_identity {
            DialerIdentity::WindowsService {
                app_path,
                service_sid,
                ..
            } => (Some(app_path.clone()), Some(service_sid.clone())),
            DialerIdentity::UnixUid { .. } => (None, None),
        };
        for (idx, ep) in policy.approved_endpoints.iter().enumerate() {
            filters.push(WfpFilterRule {
                name: format!("ng_permit_dialer_{idx}"),
                layer: match ep.ip {
                    IpAddr::V4(_) => WfpLayer::AleAuthConnectV4,
                    IpAddr::V6(_) => WfpLayer::AleAuthConnectV6,
                },
                action: WfpAction::Permit,
                weight: 14,
                persistent: true,
                boottime: false,
                match_app_path: app_path.clone(),
                match_service_sid: service_sid.clone(),
                remote_ip: Some(ep.ip),
                remote_cidr: None,
                remote_port: Some(ep.port),
                remote_port_range: None,
                local_port: None,
                local_port_range: None,
                proto: Some(ep.proto),
                only_non_tun_interfaces: false,
                description: format!("Permit approved dialer to {}:{}", ep.ip, ep.port),
            });
            if let IpAddr::V4(v4) = ep.ip {
                host_routes.push(HostRouteEntry {
                    destination_ipv4: v4.to_string(),
                    prefix_len: 32,
                    via_physical_gateway: true,
                });
            }
        }
    }

    WfpTransactionPlan {
        provider_guid: NETGUARD_WFP_PROVIDER_GUID.to_string(),
        sublayer_guid: NETGUARD_WFP_SUBLAYER_GUID.to_string(),
        sublayer_weight: NETGUARD_SUBLAYER_WEIGHT,
        filters,
        host_routes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_protocol::{ApprovedEndpoint, LanExclusionRule, LanPolicy};
    use std::net::Ipv4Addr;

    #[test]
    fn compiles_wfp_plan_with_boottime_smhnr_rdp_custom_lan_and_host_routes() {
        let policy = FirewallPolicy {
            tun_interface: "ng0".into(),
            dns_listen_addr: Ipv4Addr::new(127, 77, 0, 1),
            uplinks: vec!["Ethernet".into()],
            bridges: vec![],
            approved_endpoints: vec![ApprovedEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                port: 443,
                proto: TransportProto::Tcp,
            }],
            dialer_identity: DialerIdentity::WindowsService {
                app_path: r"C:\Program Files\NetGuard\bin\xray.exe".into(),
                service_sid: "S-1-5-80-12345".into(),
                sha256: "deadbeef".into(),
            },
            lan_policy: LanPolicy {
                mode: LanAccessMode::AllowListedPeers,
                inbound_remote_ports: vec![3389, 22, 445],
                custom_rules: vec![LanExclusionRule {
                    id: "dev-pc".into(),
                    label: "Office Linux PC".into(),
                    target_cidr: "192.168.10.55/32".into(),
                    direction: LanDirection::Outbound,
                    proto: LanProto::Tcp,
                    ports: LanPortSpec::Ports {
                        ports: vec![22, 8080],
                    },
                    enabled: true,
                }],
                block_lan_dns: true,
                allow_lan_icmp: false,
            },
            lan_subnets: vec![("Ethernet".into(), "192.168.10.0/24".parse().unwrap())],
            block_ipv6: true,
            deny_all_mode: false,
        };
        let plan = compile_wfp_transaction(&policy);
        assert_eq!(plan.sublayer_weight, 0xFFFF);
        assert!(plan
            .filters
            .iter()
            .any(|f| f.boottime && f.action == WfpAction::Block));
        let dns_rule = plan
            .filters
            .iter()
            .find(|f| f.name.contains("smhnr_dns_53"))
            .unwrap();
        let lan_rule = plan
            .filters
            .iter()
            .find(|f| f.name.contains("lan_custom_out_dev-pc_8080"))
            .unwrap();
        // Verify DNS block strictly outranks custom LAN outbound permit!
        assert!(dns_rule.weight > lan_rule.weight);
        assert!(plan
            .filters
            .iter()
            .any(|f| f.name.contains("lan_reply_3389")));
        assert!(plan
            .filters
            .iter()
            .any(|f| f.name.contains("lan_reply_445")));
        assert_eq!(plan.host_routes.len(), 1);
        assert_eq!(plan.host_routes[0].destination_ipv4, "9.9.9.9");
    }

    #[test]
    fn pipe_read_sddl_excludes_create_pipe_instance_and_lan_inbound_preserves_port_range() {
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0004;
        const FILE_READ_DATA: u32 = 0x0001;
        const FILE_WRITE_DATA: u32 = 0x0002;
        assert_eq!(
            NETGUARD_PIPE_READ_AU_ACCESS_MASK & FILE_CREATE_PIPE_INSTANCE,
            0,
            "Read-only pipe AU ACL MUST NOT grant FILE_CREATE_PIPE_INSTANCE"
        );
        assert_ne!(NETGUARD_PIPE_READ_AU_ACCESS_MASK & FILE_READ_DATA, 0);
        assert_ne!(NETGUARD_PIPE_READ_AU_ACCESS_MASK & FILE_WRITE_DATA, 0);
        assert!(NETGUARD_PIPE_READ_SDDL.contains("0x12019b"));

        let policy = FirewallPolicy {
            tun_interface: "ng0".into(),
            dns_listen_addr: Ipv4Addr::new(127, 77, 0, 1),
            uplinks: vec!["Ethernet".into()],
            bridges: vec![],
            approved_endpoints: vec![],
            dialer_identity: DialerIdentity::WindowsService {
                app_path: r"C:\Program Files\NetGuard\engines\mihomo.exe".into(),
                service_sid: "NetGuardService".into(),
                sha256: "abc".into(),
            },
            lan_policy: LanPolicy {
                mode: LanAccessMode::AllowListedPeers,
                inbound_remote_ports: vec![3389],
                custom_rules: vec![LanExclusionRule {
                    id: "media-range".into(),
                    label: "LAN Range".into(),
                    target_cidr: "192.168.10.0/24".into(),
                    direction: LanDirection::Bidirectional,
                    proto: LanProto::Udp,
                    ports: LanPortSpec::Range {
                        start: 10000,
                        end: 10100,
                    },
                    enabled: true,
                }],
                block_lan_dns: true,
                allow_lan_icmp: false,
            },
            lan_subnets: vec![("Ethernet".into(), "192.168.10.0/24".parse().unwrap())],
            block_ipv6: true,
            deny_all_mode: false,
        };
        let plan = compile_wfp_transaction(&policy);
        let inbound_range = plan
            .filters
            .iter()
            .find(|f| f.name == "ng_lan_custom_in_media-range_10000_10100_Udp")
            .expect("inbound range rule must exist");
        assert_eq!(inbound_range.local_port_range, Some((10000, 10100)));
        assert_eq!(inbound_range.local_port, None);
        // DoQ (UDP 853) must also be blocked at weight 13 > LAN weight 8.
        let doq = plan
            .filters
            .iter()
            .find(|f| f.name == "ng_block_smhnr_dns_853_Udp")
            .expect("UDP 853 DoQ block rule must exist");
        assert!(doq.weight > inbound_range.weight);

        // IPv6 local loopback ::1 must outrank catch-all IPv6 block so localhost IPC never stalls.
        let v6_loopback = plan
            .filters
            .iter()
            .find(|f| f.name == "ng_permit_loopback_v6_persistent")
            .expect("IPv6 ::1 loopback permit rule must exist");
        let v6_block = plan
            .filters
            .iter()
            .find(|f| f.name == "ng_block_all_v6_persistent")
            .expect("IPv6 catch-all block rule must exist");
        assert_eq!(v6_loopback.remote_ip, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(v6_loopback.weight > v6_block.weight);
    }
}
