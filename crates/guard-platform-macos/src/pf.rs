use guard_policy::{parse_private_lan_cidr, DialerIdentity, FirewallPolicy};
use guard_protocol::{LanAccessMode, LanDirection, LanPortSpec, LanProto, TransportProto};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const PF_ANCHOR_NAME: &str = "org.netguard.isolation";
pub const PF_LAN_TABLE: &str = "netguard_lan";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacHostRoute {
    pub destination_ipv4: String,
    pub gateway_ipv4: String,
}

fn pf_proto_expr(proto: LanProto) -> &'static str {
    match proto {
        LanProto::Tcp => "tcp",
        LanProto::Udp => "udp",
        LanProto::TcpAndUdp => "{ tcp, udp }",
    }
}

fn pf_port_clause(spec: &LanPortSpec) -> String {
    match spec {
        LanPortSpec::Any => String::new(),
        LanPortSpec::Ports { ports } if ports.is_empty() => String::new(),
        LanPortSpec::Ports { ports } => {
            let joined = ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!(" port {{ {joined} }}")
        }
        LanPortSpec::Range { start, end } => format!(" port {start}:{end}"),
    }
}

/// Compile platform-agnostic `FirewallPolicy` into a self-contained macOS PF private anchor.
/// Never modifies `/etc/pf.conf`; loaded exclusively via `pfctl -a org.netguard.isolation -f -`
/// paired with a persisted `pfctl -E` reference token released via `pfctl -X <token>` on disable.
pub fn render_pf_anchor(policy: &FirewallPolicy, service_user: &str) -> String {
    let mut lines = vec![
        format!("# NetGuard private PF anchor ({PF_ANCHOR_NAME})"),
        "set block-policy drop".to_string(),
        "set skip on lo0".to_string(),
    ];

    let lan_cidrs: Vec<String> = policy
        .lan_subnets
        .iter()
        .map(|(_, net)| net.to_string())
        .collect();
    if lan_cidrs.is_empty() {
        lines.push(format!("table <{PF_LAN_TABLE}> persist"));
    } else {
        lines.push(format!(
            "table <{PF_LAN_TABLE}> persist {{ {} }}",
            lan_cidrs.join(", ")
        ));
    }

    // Default Fail-Closed outbound drop.
    lines.push("block drop out all".to_string());
    if policy.block_ipv6 {
        lines.push("block drop out quick inet6 all".to_string());
    }

    if !policy.deny_all_mode {
        // Allow traffic entering the isolated utun device.
        if policy.block_ipv6 {
            lines.push(format!(
                "pass out quick on {} inet all keep state",
                policy.tun_interface
            ));
        } else {
            lines.push(format!(
                "pass out quick on {} all keep state",
                policy.tun_interface
            ));
        }

        let uid_spec = match &policy.dialer_identity {
            DialerIdentity::UnixUid { uid, .. } if *uid != 0 => uid.to_string(),
            _ => service_user.to_string(),
        };

        for uplink in &policy.uplinks {
            // 1. Allow ONLY the dedicated low-priv proxy engine user to dial approved (IP, port, proto).
            for ep in &policy.approved_endpoints {
                if let IpAddr::V4(v4) = ep.ip {
                    let proto = match ep.proto {
                        TransportProto::Tcp => "tcp",
                        TransportProto::Udp => "udp",
                    };
                    lines.push(format!(
                        "pass out quick on {uplink} inet proto {proto} from any to {v4} port {} user {uid_spec} keep state",
                        ep.port
                    ));
                }
            }

            // 2. Hard-block direct DNS & DoT on physical uplinks BEFORE LAN rules to stop mDNSResponder/router DNS leaks.
            if policy.lan_policy.block_lan_dns {
                lines.push(format!(
                    "block drop out quick on {uplink} proto {{ tcp, udp }} to any port {{ 53, 853 }}"
                ));
            }

            // 3. Allow DHCPv4 client renewal on physical interface.
            lines.push(format!(
                "pass out quick on {uplink} inet proto udp from any port 68 to any port 67 keep state"
            ));

            // 4. Preserve macOS Screen Sharing (5900), SSH (22), SMB (445) & custom inbound ports from directly connected LAN.
            if !policy.lan_policy.inbound_remote_ports.is_empty() {
                let ports = policy
                    .lan_policy
                    .inbound_remote_ports
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!(
                    "pass in quick on {uplink} inet proto tcp from <{PF_LAN_TABLE}> to ({uplink}) port {{ {ports} }} keep state"
                ));
            }

            // 5. Custom LAN computer / private subnet exclusions (NAS, other dev PCs, printers).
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
                    let proto = pf_proto_expr(rule.proto);
                    let port_clause = pf_port_clause(&rule.ports);

                    if matches!(
                        rule.direction,
                        LanDirection::Outbound | LanDirection::Bidirectional
                    ) {
                        lines.push(format!(
                            "pass out quick on {uplink} inet proto {proto} from ({uplink}) to {cidr}{port_clause} keep state"
                        ));
                    }
                    if matches!(
                        rule.direction,
                        LanDirection::InboundReply | LanDirection::Bidirectional
                    ) {
                        lines.push(format!(
                            "pass in quick on {uplink} inet proto {proto} from {cidr} to ({uplink}){port_clause} keep state"
                        ));
                    }
                    if policy.lan_policy.allow_lan_icmp
                        && matches!(
                            rule.direction,
                            LanDirection::Outbound | LanDirection::Bidirectional
                        )
                    {
                        lines.push(format!(
                            "pass out quick on {uplink} inet proto icmp from ({uplink}) to {cidr} keep state"
                        ));
                    }
                }
            }

            // 6. Optional full directly-connected LAN subnet mode (DNS 53/853 already blocked above).
            if policy.lan_policy.mode == LanAccessMode::AllowLocalSubnet {
                lines.push(format!(
                    "pass out quick on {uplink} inet from ({uplink}) to <{PF_LAN_TABLE}> keep state"
                ));
                lines.push(format!(
                    "pass in quick on {uplink} inet from <{PF_LAN_TABLE}> to ({uplink}) keep state"
                ));
            } else if policy.lan_policy.allow_lan_icmp {
                lines.push(format!(
                    "pass out quick on {uplink} inet proto icmp from ({uplink}) to <{PF_LAN_TABLE}> keep state"
                ));
            }
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_protocol::{ApprovedEndpoint, LanExclusionRule, LanPolicy};
    use std::net::Ipv4Addr;

    #[test]
    fn renders_macos_pf_anchor_with_custom_lan_peers_and_dns_kill() {
        let policy = FirewallPolicy {
            tun_interface: "utun9".into(),
            dns_listen_addr: Ipv4Addr::new(127, 77, 0, 1),
            uplinks: vec!["en0".into()],
            bridges: vec![],
            approved_endpoints: vec![
                ApprovedEndpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                    port: 443,
                    proto: TransportProto::Tcp,
                },
                ApprovedEndpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    port: 8443,
                    proto: TransportProto::Udp,
                },
            ],
            dialer_identity: DialerIdentity::UnixUid {
                uid: 499,
                cgroup_path: None,
            },
            lan_policy: LanPolicy {
                mode: LanAccessMode::AllowListedPeers,
                inbound_remote_ports: vec![22, 5900, 445],
                custom_rules: vec![LanExclusionRule {
                    id: "win-pc".into(),
                    label: "Windows Workstation".into(),
                    target_cidr: "192.168.50.88/32".into(),
                    direction: LanDirection::Bidirectional,
                    proto: LanProto::Tcp,
                    ports: LanPortSpec::Ports {
                        ports: vec![3389, 445],
                    },
                    enabled: true,
                }],
                block_lan_dns: true,
                allow_lan_icmp: true,
            },
            lan_subnets: vec![("en0".into(), "192.168.50.0/24".parse().unwrap())],
            block_ipv6: true,
            deny_all_mode: false,
        };
        let pf = render_pf_anchor(&policy, "_netguard");
        assert!(pf.contains("block drop out all"));
        assert!(pf.contains("block drop out quick inet6 all"));
        assert!(
            pf.contains("block drop out quick on en0 proto { tcp, udp } to any port { 53, 853 }")
        );
        assert!(pf.contains(
            "pass out quick on en0 inet proto tcp from any to 9.9.9.9 port 443 user 499 keep state"
        ));
        assert!(pf.contains("pass in quick on en0 inet proto tcp from <netguard_lan> to (en0) port { 22, 5900, 445 } keep state"));
        assert!(pf.contains("pass out quick on en0 inet proto tcp from (en0) to 192.168.50.88/32 port { 3389, 445 } keep state"));
        let dns_pos = pf.find("to any port { 53, 853 }").unwrap();
        let lan_pos = pf.find("192.168.50.88/32").unwrap();
        assert!(dns_pos < lan_pos);
    }
}
