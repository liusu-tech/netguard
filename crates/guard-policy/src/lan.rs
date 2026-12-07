use crate::PolicyError;
use guard_protocol::{
    LanAccessMode, LanDirection, LanExclusionRule, LanPolicy, LanPortSpec, RemoteSessionWarning,
};
use ipnet::Ipv4Net;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

pub const MAX_CUSTOM_LAN_RULES: usize = 64;
pub const MAX_LAN_PORTS_PER_RULE: usize = 32;

const PRIVATE_RANGES: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRoute {
    pub dev: String,
    pub dst: String,
    pub is_kernel_onlink: bool,
    pub has_gateway: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSocket {
    pub peer_ip: Ipv4Addr,
    pub local_port: u16,
}

pub fn is_private_lan_subnet(net: Ipv4Net) -> bool {
    PRIVATE_RANGES.iter().any(|&(addr, prefix)| {
        let base = Ipv4Net::new(addr, prefix).expect("valid static RFC1918 prefix");
        base.contains(&net)
    })
}

/// Parse a user-supplied LAN target (bare IPv4 like `192.168.1.88` -> `192.168.1.88/32`,
/// or CIDR like `192.168.1.0/24`) and strictly verify it falls inside RFC1918 / link-local ranges.
/// Public IPs and `0.0.0.0/0` are unconditionally rejected to preserve public Fail-Closed isolation!
pub fn parse_private_lan_cidr(raw: &str) -> Result<Ipv4Net, PolicyError> {
    let trimmed = raw.trim();
    let net = if let Ok(cidr) = trimmed.parse::<Ipv4Net>() {
        cidr.trunc()
    } else if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        Ipv4Net::new(ip, 32).expect("valid /32")
    } else {
        return Err(PolicyError::InvalidConfig(format!(
            "局域网目标地址格式无效: {raw}（请输入私网 IPv4 或 CIDR，如 192.168.1.50 或 192.168.1.0/24）"
        )));
    };

    if !is_private_lan_subnet(net) {
        return Err(PolicyError::SecurityRejected(format!(
            "安全拒绝：局域网排除规则只允许 RFC1918/链路本地私网地址，禁止放行公网或全网段 ({net})"
        )));
    }
    Ok(net)
}

/// Validate and normalize a full `LanPolicy` (inbound ports + custom LAN peer/subnet rules).
pub fn validate_lan_policy(policy: &LanPolicy) -> Result<LanPolicy, PolicyError> {
    if policy.inbound_remote_ports.len() > MAX_LAN_PORTS_PER_RULE {
        return Err(PolicyError::InvalidConfig(format!(
            "入站远程端口数量超过上限 ({MAX_LAN_PORTS_PER_RULE})"
        )));
    }
    let mut ports = BTreeSet::new();
    for &p in &policy.inbound_remote_ports {
        if p == 0 {
            return Err(PolicyError::InvalidConfig("端口号不能为 0".into()));
        }
        ports.insert(p);
    }

    if policy.custom_rules.len() > MAX_CUSTOM_LAN_RULES {
        return Err(PolicyError::InvalidConfig(format!(
            "自定义局域网排除规则超过上限 ({MAX_CUSTOM_LAN_RULES})"
        )));
    }

    let mut normalized_rules = Vec::with_capacity(policy.custom_rules.len());
    for rule in &policy.custom_rules {
        let id = rule.id.trim();
        let label = rule.label.trim();
        if id.is_empty() || id.len() > 64 {
            return Err(PolicyError::InvalidConfig("局域网规则 ID 无效".into()));
        }
        if label.is_empty() || label.len() > 80 {
            return Err(PolicyError::InvalidConfig("局域网规则名称无效".into()));
        }
        let cidr = parse_private_lan_cidr(&rule.target_cidr)?;
        let clean_ports = match &rule.ports {
            LanPortSpec::Any => LanPortSpec::Any,
            LanPortSpec::Ports { ports } => {
                if ports.is_empty() || ports.len() > MAX_LAN_PORTS_PER_RULE {
                    return Err(PolicyError::InvalidConfig(format!(
                        "规则 {label} 端口列表长度非法（1–{MAX_LAN_PORTS_PER_RULE}）"
                    )));
                }
                let mut set = BTreeSet::new();
                for &p in ports {
                    if p == 0 {
                        return Err(PolicyError::InvalidConfig("端口号不能为 0".into()));
                    }
                    set.insert(p);
                }
                LanPortSpec::Ports {
                    ports: set.into_iter().collect(),
                }
            }
            LanPortSpec::Range { start, end } => {
                if *start == 0 || *start > *end {
                    return Err(PolicyError::InvalidConfig(format!(
                        "规则 {label} 端口范围无效 ({start}-{end})"
                    )));
                }
                LanPortSpec::Range {
                    start: *start,
                    end: *end,
                }
            }
        };

        normalized_rules.push(LanExclusionRule {
            id: id.to_string(),
            label: label.to_string(),
            target_cidr: cidr.to_string(),
            direction: rule.direction,
            proto: rule.proto,
            ports: clean_ports,
            enabled: rule.enabled,
        });
    }

    Ok(LanPolicy {
        mode: policy.mode,
        inbound_remote_ports: ports.into_iter().collect(),
        custom_rules: normalized_rules,
        block_lan_dns: policy.block_lan_dns,
        allow_lan_icmp: policy.allow_lan_icmp,
    })
}

/// Compute strictly directly-connected private IPv4 subnets on approved physical uplinks,
/// matching and generalizing `debian-proxy-guard/policy.py::lan_elements`.
pub fn compute_lan_subnets(uplinks: &[String], routes: &[KernelRoute]) -> Vec<(String, Ipv4Net)> {
    let allowed: BTreeSet<&str> = uplinks.iter().map(String::as_str).collect();
    let mut grouped: BTreeMap<String, Vec<Ipv4Net>> = BTreeMap::new();

    for route in routes {
        if !allowed.contains(route.dev.as_str()) || !route.is_kernel_onlink || route.has_gateway {
            continue;
        }
        let Ok(net) = route.dst.parse::<Ipv4Net>() else {
            continue;
        };
        if is_private_lan_subnet(net) {
            grouped.entry(route.dev.clone()).or_default().push(net);
        }
    }

    let mut out = Vec::new();
    for (iface, nets) in grouped {
        for collapsed in Ipv4Net::aggregate(&nets) {
            out.push((iface.clone(), collapsed));
        }
    }
    out
}

fn port_matches_spec(port: u16, spec: &LanPortSpec) -> bool {
    match spec {
        LanPortSpec::Any => true,
        LanPortSpec::Ports { ports } => ports.contains(&port),
        LanPortSpec::Range { start, end } => (*start..=*end).contains(&port),
    }
}

/// Pre-arm remote session lockout check across BOTH directly connected LAN subnets
/// AND enabled custom LAN peer/subnet rules.
pub fn evaluate_remote_sessions(
    active_sessions: &[RemoteSocket],
    lan_subnets: &[(String, Ipv4Net)],
    lan_policy: &LanPolicy,
) -> Vec<RemoteSessionWarning> {
    let port_set: BTreeSet<u16> = lan_policy.inbound_remote_ports.iter().copied().collect();
    active_sessions
        .iter()
        .map(|s| {
            let in_onlink_lan = lan_subnets.iter().any(|(_, net)| net.contains(&s.peer_ip));
            let covered_by_mode = match lan_policy.mode {
                LanAccessMode::AllowLocalSubnet => in_onlink_lan,
                LanAccessMode::InboundRemoteOnly | LanAccessMode::AllowListedPeers => {
                    in_onlink_lan && port_set.contains(&s.local_port)
                }
            };
            let covered_by_custom = lan_policy.custom_rules.iter().any(|rule| {
                rule.enabled
                    && matches!(
                        rule.direction,
                        LanDirection::InboundReply | LanDirection::Bidirectional
                    )
                    && port_matches_spec(s.local_port, &rule.ports)
                    && parse_private_lan_cidr(&rule.target_cidr)
                        .is_ok_and(|net| net.contains(&s.peer_ip))
            });

            RemoteSessionWarning {
                peer_ip: s.peer_ip.to_string(),
                local_port: s.local_port,
                covered_by_lan_allowlist: covered_by_mode || covered_by_custom,
            }
        })
        .collect()
}
