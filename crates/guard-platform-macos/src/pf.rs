use guard_policy::{parse_private_lan_cidr, DialerIdentity, FirewallPolicy};
use guard_protocol::{
    FirewallCounters, LanAccessMode, LanDirection, LanPortSpec, LanProto, TransportProto,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Hooked under macOS `/etc/pf.conf`'s built-in `anchor "com.apple/*"` wildcard at prefix `000.`
/// so PF evaluates NetGuard BEFORE `200.AirDrop/*` and `250.ApplicationFirewall/*` without
/// ever modifying `/etc/pf.conf` or flushing the system root ruleset.
pub const PF_ANCHOR_NAME: &str = "com.apple/000.netguard.isolation";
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

/// Compile platform-agnostic `FirewallPolicy` into a self-contained macOS PF private sub-anchor.
/// Never modifies `/etc/pf.conf`; loaded exclusively via
/// `pfctl -a com.apple/000.netguard.isolation -f -` paired with a persisted `pfctl -E` reference
/// token released via `pfctl -X <token>` on disable.
pub fn render_pf_anchor(policy: &FirewallPolicy, service_user: &str) -> String {
    render_pf_anchor_with_group(policy, service_user, None)
}

/// Compile PF sub-anchor rules with optional dedicated GID matching (used when a `NativeTun` core
/// runs as `uid=0, gid=<dialer_gid>` so other root system daemons still cannot bypass `utun`).
pub fn render_pf_anchor_with_group(
    policy: &FirewallPolicy,
    service_user: &str,
    dialer_gid: Option<u32>,
) -> String {
    let mut lines = vec![format!("# NetGuard private PF anchor ({PF_ANCHOR_NAME})")];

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

    // 0. Always permit local loopback (127.0.0.1, 127.77.0.1 DNS proxy, local SOCKS5, and ::1 IPv6)
    // explicitly inside the sub-anchor (`set skip on lo0` is global and unsafe inside sub-anchors).
    lines.push("pass quick on lo0 all no state".to_string());

    // 1. Hard-block non-loopback IPv6 (both inbound & outbound) immediately if requested.
    if policy.block_ipv6 {
        lines.push("block drop quick inet6 all".to_string());
    }

    if !policy.deny_all_mode {
        // Allow traffic traversing NetGuard's own isolated `utun` capture device (`no state` so
        // mid-stream non-SYN packets from pre-existing sockets reach `guard-tun` for instant 0.1ms TCP RST
        // instead of stalling on PF's implicit `flags S/SA keep state`).
        if policy.block_ipv6 {
            lines.push(format!(
                "pass quick on {} inet all no state",
                policy.tun_interface
            ));
        } else {
            lines.push(format!(
                "pass quick on {} all no state",
                policy.tun_interface
            ));
        }

        let owner_clause = match (&policy.dialer_identity, dialer_gid) {
            (DialerIdentity::UnixUid { uid, .. }, _) if *uid != 0 => format!("user {uid}"),
            (_, Some(gid)) if gid != 0 => format!("group {gid}"),
            _ => format!("user {service_user}"),
        };

        for uplink in &policy.uplinks {
            // 1. Allow ONLY the dedicated sandboxed proxy engine identity to dial approved (IP, port, proto).
            for ep in &policy.approved_endpoints {
                let proto = match ep.proto {
                    TransportProto::Tcp => "tcp",
                    TransportProto::Udp => "udp",
                };
                match ep.ip {
                    IpAddr::V4(v4) => {
                        lines.push(format!(
                            "pass out quick on {uplink} inet proto {proto} from any to {v4} port {} {owner_clause} keep state label \"ng_dialer\"",
                            ep.port
                        ));
                    }
                    IpAddr::V6(v6) if !policy.block_ipv6 => {
                        lines.push(format!(
                            "pass out quick on {uplink} inet6 proto {proto} from any to {v6} port {} {owner_clause} keep state label \"ng_dialer\"",
                            ep.port
                        ));
                    }
                    IpAddr::V6(_) => {}
                }
            }

            // 2. Hard-block direct DNS, DoT & DoQ on physical uplinks BEFORE LAN rules to stop mDNSResponder/router DNS leaks.
            if policy.lan_policy.block_lan_dns {
                lines.push(format!(
                    "block drop out quick on {uplink} proto {{ tcp, udp }} to any port {{ 53, 853 }} label \"ng_drop_dns\""
                ));
            }

            // 3. Allow DHCPv4 client renewal (both outbound request 68->67 and inbound Offer/ACK 67->68) on physical interface.
            lines.push(format!(
                "pass out quick on {uplink} inet proto udp from any port 68 to any port 67 no state"
            ));
            lines.push(format!(
                "pass in quick on {uplink} inet proto udp from any port 67 to any port 68 no state"
            ));

            // 4. Preserve macOS Screen Sharing (5900), SSH (22), SMB (445) & custom inbound ports from directly connected LAN.
            //    Explicit `flags any keep state` + outbound `flags A/SA keep state` (ACK set, SYN clear) ensure pre-existing
            //    established SSH/VNC sessions never freeze on PF's implicit `flags S/SA` default while forbidding outbound SYN initiation.
            if !policy.lan_policy.inbound_remote_ports.is_empty() {
                let ports = policy
                    .lan_policy
                    .inbound_remote_ports
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!(
                    "pass in quick on {uplink} inet proto tcp from <{PF_LAN_TABLE}> to ({uplink}) port {{ {ports} }} flags any keep state label \"ng_lan_reply\""
                ));
                lines.push(format!(
                    "pass out quick on {uplink} inet proto tcp from ({uplink}) port {{ {ports} }} to <{PF_LAN_TABLE}> flags A/SA keep state label \"ng_lan_reply\""
                ));
            }
        }

        // 5. Block direct DNS on local VM/container bridges before evaluating custom LAN rules.
        if policy.lan_policy.block_lan_dns {
            for bridge in &policy.bridges {
                lines.push(format!(
                    "block drop out quick on {bridge} proto {{ tcp, udp }} to any port {{ 53, 853 }} label \"ng_drop_dns\""
                ));
            }
        }

        // 6. Custom LAN computer / private subnet exclusions (NAS, other dev PCs, printers, local VM bridges).
        if matches!(
            policy.lan_policy.mode,
            LanAccessMode::AllowListedPeers | LanAccessMode::AllowLocalSubnet
        ) {
            for iface in policy.uplinks.iter().chain(policy.bridges.iter()) {
                for rule in &policy.lan_policy.custom_rules {
                    if !rule.enabled {
                        continue;
                    }
                    let Ok(cidr) = parse_private_lan_cidr(&rule.target_cidr) else {
                        continue;
                    };
                    let proto = pf_proto_expr(rule.proto);
                    let port_clause = pf_port_clause(&rule.ports);
                    let tcp_flags = if matches!(rule.proto, LanProto::Tcp) {
                        " flags any"
                    } else {
                        ""
                    };

                    if matches!(
                        rule.direction,
                        LanDirection::Outbound | LanDirection::Bidirectional
                    ) {
                        lines.push(format!(
                            "pass out quick on {iface} inet proto {proto} from ({iface}) to {cidr}{port_clause}{tcp_flags} keep state label \"ng_lan_reply\""
                        ));
                    }
                    if matches!(
                        rule.direction,
                        LanDirection::InboundReply | LanDirection::Bidirectional
                    ) {
                        lines.push(format!(
                            "pass in quick on {iface} inet proto {proto} from {cidr} to ({iface}){port_clause}{tcp_flags} keep state label \"ng_lan_reply\""
                        ));
                        if rule.direction == LanDirection::InboundReply
                            && matches!(rule.proto, LanProto::Tcp)
                        {
                            lines.push(format!(
                                "pass out quick on {iface} inet proto tcp from ({iface}){port_clause} to {cidr} flags A/SA keep state label \"ng_lan_reply\""
                            ));
                        }
                    }
                    if policy.lan_policy.allow_lan_icmp
                        && matches!(
                            rule.direction,
                            LanDirection::Outbound | LanDirection::Bidirectional
                        )
                    {
                        lines.push(format!(
                            "pass out quick on {iface} inet proto icmp from ({iface}) to {cidr} keep state label \"ng_lan_reply\""
                        ));
                    }
                }
            }
        }

        // 7. Optional full directly-connected LAN subnet mode (DNS 53/853 already blocked above).
        for uplink in &policy.uplinks {
            if policy.lan_policy.mode == LanAccessMode::AllowLocalSubnet {
                lines.push(format!(
                    "pass out quick on {uplink} inet from ({uplink}) to <{PF_LAN_TABLE}> flags any keep state label \"ng_lan_reply\""
                ));
                lines.push(format!(
                    "pass in quick on {uplink} inet from <{PF_LAN_TABLE}> to ({uplink}) flags any keep state label \"ng_lan_reply\""
                ));
            } else if policy.lan_policy.allow_lan_icmp {
                lines.push(format!(
                    "pass out quick on {uplink} inet proto icmp from ({uplink}) to <{PF_LAN_TABLE}> keep state label \"ng_lan_reply\""
                ));
            }
        }
    }

    // Final Fail-Closed outbound drop (`quick` ensures later `com.apple/*` sub-anchors cannot override).
    lines.push("block drop out quick all label \"ng_drop_out\"".to_string());
    lines.push(String::new());
    lines.join("\n")
}

/// Extract the reference-count token printed to stderr by `pfctl -E` (e.g. `Token : 1384920182`).
pub fn parse_pf_token(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            if lhs.trim().eq_ignore_ascii_case("token") {
                let tok = rhs.trim();
                if !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

/// Parse `pfctl -a com.apple/000.netguard.isolation -v -sr` output to extract packet counters.
pub fn parse_pf_rule_counters(output: &str) -> FirewallCounters {
    let mut counters = FirewallCounters::default();
    let mut pending_kind: Option<&str> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("label \"ng_dialer\"") {
            pending_kind = Some("dialer");
            continue;
        } else if trimmed.contains("label \"ng_lan_reply\"") {
            pending_kind = Some("lan");
            continue;
        } else if trimmed.contains("label \"ng_drop_out\"")
            || trimmed.contains("label \"ng_drop_dns\"")
            || trimmed.starts_with("block drop out")
        {
            pending_kind = Some("drop");
            continue;
        } else if trimmed.starts_with("pass ") || trimmed.starts_with("block ") {
            pending_kind = None;
            continue;
        }

        if let Some(kind) = pending_kind {
            if trimmed.starts_with('[') && trimmed.contains("Packets:") {
                if let Some(after) = trimmed.split("Packets:").nth(1) {
                    if let Some(num_str) = after.split_whitespace().next() {
                        if let Ok(pkts) = num_str.parse::<u64>() {
                            match kind {
                                "dialer" => {
                                    counters.allowed_dialer_packets =
                                        counters.allowed_dialer_packets.saturating_add(pkts);
                                }
                                "lan" => {
                                    counters.allowed_lan_reply_packets =
                                        counters.allowed_lan_reply_packets.saturating_add(pkts);
                                }
                                "drop" => {
                                    counters.dropped_outbound_packets =
                                        counters.dropped_outbound_packets.saturating_add(pkts);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                pending_kind = None;
            }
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
    fn renders_macos_pf_anchor_with_loopback_custom_lan_peers_and_dns_kill() {
        let policy = FirewallPolicy {
            tun_interface: "utun99".into(),
            dns_listen_addr: Ipv4Addr::new(127, 77, 0, 1),
            uplinks: vec!["en1".into()],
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
            lan_subnets: vec![("en1".into(), "192.168.50.0/24".parse().unwrap())],
            block_ipv6: true,
            deny_all_mode: false,
        };
        let pf = render_pf_anchor(&policy, "_netguard");
        assert!(pf.contains("pass quick on lo0 all no state"));
        assert!(pf.contains("block drop quick inet6 all"));
        assert!(pf.contains("pass quick on utun99 inet all no state"));
        assert!(pf.contains(
            "block drop out quick on en1 proto { tcp, udp } to any port { 53, 853 } label \"ng_drop_dns\""
        ));
        assert!(pf.contains(
            "pass out quick on en1 inet proto tcp from any to 9.9.9.9 port 443 user 499 keep state label \"ng_dialer\""
        ));
        assert!(pf.contains(
            "pass in quick on en1 inet proto tcp from <netguard_lan> to (en1) port { 22, 5900, 445 } flags any keep state"
        ));
        assert!(pf.contains(
            "pass out quick on en1 inet proto tcp from (en1) port { 22, 5900, 445 } to <netguard_lan> flags A/SA keep state"
        ));
        assert!(pf.contains(
            "pass in quick on en1 inet proto udp from any port 67 to any port 68 no state"
        ));
        assert!(pf.contains(
            "pass out quick on en1 inet proto tcp from (en1) to 192.168.50.88/32 port { 3389, 445 } flags any keep state"
        ));
        assert!(pf.contains("block drop out quick all label \"ng_drop_out\""));

        let lo_pos = pf.find("pass quick on lo0").unwrap();
        let v6_pos = pf.find("block drop quick inet6 all").unwrap();
        let dns_pos = pf.find("to any port { 53, 853 }").unwrap();
        let lan_pos = pf.find("192.168.50.88/32").unwrap();
        let drop_pos = pf.find("block drop out quick all").unwrap();
        assert!(lo_pos < v6_pos);
        assert!(dns_pos < lan_pos);
        assert!(lan_pos < drop_pos);
    }

    #[test]
    fn parses_pf_token_and_rule_counters() {
        let stderr = "No ALTQ support in kernel\nPF enabled\nToken : 17829304123\n";
        assert_eq!(parse_pf_token(stderr).as_deref(), Some("17829304123"));

        let sr = r#"
pass out quick on en1 inet proto tcp from any to 9.9.9.9 port = 443 user = 499 flags S/SA keep state label "ng_dialer"
  [ Evaluations: 52        Packets: 120       Bytes: 48210       States: 2     ]
block drop out quick on en1 proto udp from any to any port = 53 label "ng_drop_dns"
  [ Evaluations: 18        Packets: 9         Bytes: 612         States: 0     ]
block drop out quick all label "ng_drop_out"
  [ Evaluations: 80        Packets: 31        Bytes: 1920        States: 0     ]
"#;
        let c = parse_pf_rule_counters(sr);
        assert_eq!(c.allowed_dialer_packets, 120);
        assert_eq!(c.dropped_outbound_packets, 40);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pfctl_accepts_rendered_anchor_syntax_dry_run() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let policy = FirewallPolicy {
            tun_interface: "utun99".into(),
            dns_listen_addr: Ipv4Addr::new(127, 77, 0, 1),
            uplinks: vec!["en1".into()],
            bridges: vec!["bridge0".into()],
            approved_endpoints: vec![ApprovedEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                port: 443,
                proto: TransportProto::Tcp,
            }],
            dialer_identity: DialerIdentity::UnixUid {
                uid: 0,
                cgroup_path: None,
            },
            lan_policy: LanPolicy {
                mode: LanAccessMode::AllowListedPeers,
                inbound_remote_ports: vec![22, 5900],
                custom_rules: vec![LanExclusionRule {
                    id: "nas".into(),
                    label: "LAN NAS".into(),
                    target_cidr: "192.168.6.88/32".into(),
                    direction: LanDirection::InboundReply,
                    proto: LanProto::Tcp,
                    ports: LanPortSpec::Ports { ports: vec![445] },
                    enabled: true,
                }],
                block_lan_dns: true,
                allow_lan_icmp: true,
            },
            lan_subnets: vec![("en1".into(), "192.168.6.0/24".parse().unwrap())],
            block_ipv6: true,
            deny_all_mode: false,
        };
        for mode in [
            LanAccessMode::InboundRemoteOnly,
            LanAccessMode::AllowListedPeers,
            LanAccessMode::AllowLocalSubnet,
        ] {
            let mut p = policy.clone();
            p.lan_policy.mode = mode;
            let rendered = render_pf_anchor_with_group(&p, "_netguard", Some(20));
            let mut child = Command::new("/sbin/pfctl")
                .args(["-a", PF_ANCHOR_NAME, "-vnf", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn /sbin/pfctl");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(rendered.as_bytes())
                .unwrap();
            let out = child.wait_with_output().expect("wait /sbin/pfctl");
            assert!(
                out.status.success(),
                "pfctl -vnf rejected generated ruleset for {mode:?}: {}\n{rendered}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
