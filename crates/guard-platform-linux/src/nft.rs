use guard_policy::{parse_private_lan_cidr, DialerIdentity, FirewallPolicy};
use guard_protocol::{
    FirewallCounters, LanAccessMode, LanDirection, LanPortSpec, LanProto, TransportProto,
};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const NFT_TABLE: &str = "netguard";
pub const LAN_SET: &str = "lan_ipv4";

pub fn format_lan_elements(subnets: &[(String, Ipv4Net)]) -> String {
    subnets
        .iter()
        .map(|(iface, net)| format!("\"{iface}\" . {net}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn render_nft_lan_update(subnets: &[(String, Ipv4Net)]) -> String {
    let target = format!("inet {NFT_TABLE} {LAN_SET}");
    let elements = format_lan_elements(subnets);
    if elements.is_empty() {
        format!("flush set {target}\n")
    } else {
        format!("flush set {target}\nadd element {target} {{ {elements} }}\n")
    }
}

fn nft_port_expr(field: &str, spec: &LanPortSpec) -> Option<String> {
    match spec {
        LanPortSpec::Any => None,
        LanPortSpec::Ports { ports } if ports.is_empty() => None,
        LanPortSpec::Ports { ports } => {
            let joined = ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!("{field} {{ {joined} }}"))
        }
        LanPortSpec::Range { start, end } => Some(format!("{field} {start}-{end}")),
    }
}

fn nft_protos(proto: LanProto) -> &'static [&'static str] {
    match proto {
        LanProto::Tcp => &["tcp"],
        LanProto::Udp => &["udp"],
        LanProto::TcpAndUdp => &["tcp", "udp"],
    }
}

/// Compile platform-agnostic `FirewallPolicy` into a single atomic `nft -f -` batch.
/// Supports TCP & UDP dialer endpoints, multi-port LAN inbound replies, per-host/CIDR
/// LAN peer exclusions, full-subnet LAN mode, and strict router DNS (53/853) leak blocking.
pub fn render_nft_policy(policy: &FirewallPolicy) -> String {
    let mut output = vec!["oifname \"lo\" accept".to_string()];
    let mut forward = Vec::new();

    if !policy.deny_all_mode {
        let uid = match &policy.dialer_identity {
            DialerIdentity::UnixUid { uid, .. } => *uid,
            DialerIdentity::WindowsService { .. } => 0,
        };
        let uplinks = policy
            .uplinks
            .iter()
            .map(|u| format!("\"{u}\""))
            .collect::<Vec<_>>()
            .join(", ");

        let mut tcp_v4 = BTreeSet::new();
        let mut udp_v4 = BTreeSet::new();
        for ep in &policy.approved_endpoints {
            if let IpAddr::V4(v4) = ep.ip {
                match ep.proto {
                    TransportProto::Tcp => {
                        tcp_v4.insert((v4, ep.port));
                    }
                    TransportProto::Udp => {
                        udp_v4.insert((v4, ep.port));
                    }
                }
            }
        }

        if policy.block_ipv6 {
            output.push(format!(
                "oifname \"{}\" meta nfproto ipv4 accept",
                policy.tun_interface
            ));
        } else {
            output.push(format!("oifname \"{}\" accept", policy.tun_interface));
        }

        if !uplinks.is_empty() {
            // 1. Authorized proxy dialer endpoints FIRST (even if a proxy listens on 53/853).
            if !tcp_v4.is_empty() {
                let peers = tcp_v4
                    .iter()
                    .map(|(ip, port)| format!("{ip} . {port}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push(format!(
                    "oifname {{ {uplinks} }} meta skuid {uid} ip daddr . tcp dport {{ {peers} }} counter accept comment \"ng_dialer_tcp\""
                ));
            }
            if !udp_v4.is_empty() {
                let peers = udp_v4
                    .iter()
                    .map(|(ip, port)| format!("{ip} . {port}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push(format!(
                    "oifname {{ {uplinks} }} meta skuid {uid} ip daddr . udp dport {{ {peers} }} counter accept comment \"ng_dialer_udp\""
                ));
            }

            // 2. Security Invariant: block direct DNS/DoT (53/853) on physical NICs BEFORE
            //    any LAN allow rules so enabling LAN peers/subnet NEVER leaks DNS to local router!
            if policy.lan_policy.block_lan_dns {
                output.push(format!(
                    "oifname {{ {uplinks} }} udp dport {{ 53, 853 }} counter drop comment \"ng_drop_out\""
                ));
                output.push(format!(
                    "oifname {{ {uplinks} }} tcp dport {{ 53, 853 }} counter drop comment \"ng_drop_out\""
                ));
            }

            // 3. Inbound remote service reply packets on directly connected LAN (SSH, RDP, VNC, SMB, custom).
            if !policy.lan_policy.inbound_remote_ports.is_empty() {
                let ports = policy
                    .lan_policy
                    .inbound_remote_ports
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push(format!(
                    "oifname . ip saddr @{LAN_SET} oifname . ip daddr @{LAN_SET} tcp sport {{ {ports} }} ct direction reply ct state established counter accept comment \"ng_lan_reply\""
                ));
            }

            // 4. Custom LAN computer / private subnet exclusion rules (Outbound / InboundReply / Bidirectional).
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
                    let allow_in_reply = matches!(
                        rule.direction,
                        LanDirection::InboundReply | LanDirection::Bidirectional
                    );

                    for &proto in nft_protos(rule.proto) {
                        if allow_out {
                            match nft_port_expr(&format!("{proto} dport"), &rule.ports) {
                                Some(port_match) => output.push(format!(
                                    "oifname {{ {uplinks} }} ip daddr {cidr} {port_match} counter accept comment \"ng_lan_custom\""
                                )),
                                None => output.push(format!(
                                    "oifname {{ {uplinks} }} ip daddr {cidr} meta l4proto {proto} counter accept comment \"ng_lan_custom\""
                                )),
                            }
                        }
                        if allow_in_reply {
                            match nft_port_expr(&format!("{proto} sport"), &rule.ports) {
                                Some(port_match) => output.push(format!(
                                    "oifname {{ {uplinks} }} ip daddr {cidr} {port_match} ct direction reply ct state established counter accept comment \"ng_lan_reply\""
                                )),
                                None => output.push(format!(
                                    "oifname {{ {uplinks} }} ip daddr {cidr} meta l4proto {proto} ct direction reply ct state established counter accept comment \"ng_lan_reply\""
                                )),
                            }
                        }
                    }
                    if policy.lan_policy.allow_lan_icmp && allow_out {
                        output.push(format!(
                            "oifname {{ {uplinks} }} ip daddr {cidr} ip protocol icmp counter accept comment \"ng_lan_custom\""
                        ));
                    }
                }
            }

            // 5. Full directly-connected private LAN subnet mode (DNS 53/853 already blocked above).
            if policy.lan_policy.mode == LanAccessMode::AllowLocalSubnet {
                output.push(format!(
                    "oifname . ip saddr @{LAN_SET} oifname . ip daddr @{LAN_SET} counter accept comment \"ng_lan_custom\""
                ));
            } else if policy.lan_policy.allow_lan_icmp {
                output.push(format!(
                    "oifname . ip saddr @{LAN_SET} oifname . ip daddr @{LAN_SET} ip protocol icmp counter accept comment \"ng_lan_custom\""
                ));
            }

            // 6. DHCPv4 client renewal.
            output.push(format!(
                "oifname {{ {uplinks} }} meta skuid 0 ip daddr {{ 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} udp sport 68 udp dport 67 accept"
            ));
        }

        if !policy.bridges.is_empty() {
            let bridges = policy
                .bridges
                .iter()
                .map(|b| format!("\"{b}\""))
                .collect::<Vec<_>>()
                .join(", ");
            output.push(format!("oifname {{ {bridges} }} accept"));
            forward.push(format!(
                "iifname {{ {bridges} }} oifname {{ {bridges} }} accept"
            ));
            forward.push(format!(
                "iifname {{ {bridges} }} oifname \"{}\" meta nfproto ipv4 accept",
                policy.tun_interface
            ));
            forward.push(format!(
                "iifname \"{}\" oifname {{ {bridges} }} meta nfproto ipv4 ct state established,related accept",
                policy.tun_interface
            ));
        }
    }

    let mut lines = vec![
        format!("destroy table inet {NFT_TABLE}"),
        format!("table inet {NFT_TABLE} {{"),
    ];

    if !policy.deny_all_mode {
        lines.push(format!("  set {LAN_SET} {{"));
        lines.push("    type ifname . ipv4_addr; flags interval;".to_string());
        let lan_elems = format_lan_elements(&policy.lan_subnets);
        if !lan_elems.is_empty() {
            lines.push(format!("    elements = {{ {lan_elems} }};"));
        }
        lines.push("  }".to_string());
    }

    for (chain, stmts, drop_comment) in [
        ("output", output, "ng_drop_out"),
        ("forward", forward, "ng_drop_fwd"),
    ] {
        lines.push(format!("  chain {chain} {{"));
        lines.push(format!(
            "    type filter hook {chain} priority 100; policy drop;"
        ));
        for stmt in stmts {
            lines.push(format!("    {stmt}"));
        }
        lines.push(format!("    counter drop comment \"{drop_comment}\""));
        lines.push("  }".to_string());
    }
    lines.push("}".to_string());
    lines.push(String::new());
    lines.join("\n")
}

/// Extract packet counters from `nft -j list table inet netguard` output.
pub fn parse_nft_counters(json_text: &str) -> FirewallCounters {
    let mut counters = FirewallCounters::default();
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return counters;
    };
    let Some(items) = val.get("nftables").and_then(Value::as_array) else {
        return counters;
    };
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let comment = rule.get("comment").and_then(Value::as_str).unwrap_or("");
        let packets = rule
            .get("expr")
            .and_then(Value::as_array)
            .and_then(|exprs| {
                exprs.iter().find_map(|e| {
                    e.get("counter")
                        .and_then(|c| c.get("packets"))
                        .and_then(Value::as_u64)
                })
            })
            .unwrap_or(0);
        match comment {
            "ng_dialer_tcp" | "ng_dialer_udp" => counters.allowed_dialer_packets += packets,
            "ng_lan_reply" | "ng_lan_custom" => counters.allowed_lan_reply_packets += packets,
            "ng_drop_out" => counters.dropped_outbound_packets += packets,
            "ng_drop_fwd" => counters.dropped_forward_packets += packets,
            _ => {}
        }
    }
    counters
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_protocol::{ApprovedEndpoint, LanExclusionRule, LanPolicy};
    use std::net::Ipv4Addr;

    #[test]
    fn renders_tcp_udp_dialer_custom_lan_peers_and_router_dns_block() {
        let policy = FirewallPolicy {
            tun_interface: "ng0".into(),
            dns_listen_addr: Ipv4Addr::new(127, 77, 0, 1),
            uplinks: vec!["eth0".into()],
            bridges: vec!["docker0".into()],
            approved_endpoints: vec![
                ApprovedEndpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                    port: 443,
                    proto: TransportProto::Tcp,
                },
                ApprovedEndpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    port: 8443,
                    proto: TransportProto::Udp,
                },
            ],
            dialer_identity: DialerIdentity::UnixUid {
                uid: 998,
                cgroup_path: None,
            },
            lan_policy: LanPolicy {
                mode: LanAccessMode::AllowListedPeers,
                inbound_remote_ports: vec![22, 3389, 445],
                custom_rules: vec![LanExclusionRule {
                    id: "nas".into(),
                    label: "Synology NAS".into(),
                    target_cidr: "192.168.1.10/32".into(),
                    direction: LanDirection::Bidirectional,
                    proto: LanProto::Tcp,
                    ports: LanPortSpec::Ports {
                        ports: vec![445, 5001],
                    },
                    enabled: true,
                }],
                block_lan_dns: true,
                allow_lan_icmp: true,
            },
            lan_subnets: vec![("eth0".into(), "192.168.1.0/24".parse().unwrap())],
            block_ipv6: true,
            deny_all_mode: false,
        };
        let rendered = render_nft_policy(&policy);
        assert!(rendered.contains("meta skuid 998 ip daddr . tcp dport { 9.9.9.9 . 443 }"));
        assert!(rendered.contains("meta skuid 998 ip daddr . udp dport { 8.8.8.8 . 8443 }"));
        assert!(rendered.contains("udp dport { 53, 853 } counter drop"));
        assert!(rendered.contains("tcp sport { 22, 3389, 445 } ct direction reply"));
        assert!(
            rendered.contains("ip daddr 192.168.1.10/32 tcp dport { 445, 5001 } counter accept")
        );
        assert!(rendered
            .contains("ip daddr 192.168.1.10/32 tcp sport { 445, 5001 } ct direction reply"));
        // Verify DNS drop appears strictly BEFORE custom LAN allow rules!
        let dns_pos = rendered.find("udp dport { 53, 853 }").unwrap();
        let lan_pos = rendered.find("192.168.1.10/32").unwrap();
        assert!(dns_pos < lan_pos);
    }
}
