use guard_policy::{is_private_lan_subnet, RemoteSocket};
use ipnet::Ipv4Net;
use std::collections::HashSet;
use std::net::Ipv4Addr;

/// 判断某个 IPv4 是否属于常见代理/VPN 虚拟隧道专用网段（Clash/Mihomo 198.18/16、NetGuard 198.19/16、Sing-Box/Hiddify/NekoBox 172.19/16、Tailscale/CGNAT 100.64/10）。
pub fn is_virtual_tunnel_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_link_local()
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 172 && o[1] == 19)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// 检测 `route print -4` 活动路由表中是否存在由其他外部代理 / VPN 软件（如 FlClash、Clash Verge、Mihomo Party、
/// v2rayN TUN、Sing-Box、NekoBox、Hiddify、OpenVPN、WireGuard 等）创建的全局 `/0`、`/1` 或 `/2` 虚拟接管路由。
pub fn has_active_external_tunnel_routes(output: &str, physical_gw: Ipv4Addr) -> bool {
    let ng_nexthop = Ipv4Addr::new(198, 19, 247, 2);
    let m0 = Ipv4Addr::new(0, 0, 0, 0);
    let m1 = Ipv4Addr::new(128, 0, 0, 0);
    let m2 = Ipv4Addr::new(192, 0, 0, 0);

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let Ok(dst) = parts[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(mask) = parts[1].parse::<Ipv4Addr>() else {
            continue;
        };
        let is_global_split = (mask == m0 && dst == Ipv4Addr::UNSPECIFIED)
            || (mask == m1 && (dst == Ipv4Addr::UNSPECIFIED || dst == Ipv4Addr::new(128, 0, 0, 0)))
            || (mask == m2
                && matches!(
                    dst.octets(),
                    [0, 0, 0, 0] | [64, 0, 0, 0] | [128, 0, 0, 0] | [192, 0, 0, 0]
                ));
        if !is_global_split {
            continue;
        }
        if let Ok(gw) = parts[2].parse::<Ipv4Addr>() {
            if gw != physical_gw && gw != ng_nexthop {
                return true;
            }
        } else if let Ok(iface_ip) = parts[parts.len() - 2].parse::<Ipv4Addr>() {
            // 兼容 On-link 点对点虚拟隧道（如 WireGuard / Wintun 无网关直连默认路由）
            if is_virtual_tunnel_ipv4(iface_ip) && iface_ip != Ipv4Addr::new(198, 19, 247, 1) {
                return true;
            }
        }
    }
    false
}

/// 从 `netsh interface ipv4 show route` 输出中语言无关地提取最优物理默认网关 `(gateway_ip, if_index)`。
/// 行尾固定三列为 `<prefix> <if_idx> <gateway_or_iface>`，不受中英文系统本地化影响。
pub fn parse_netsh_physical_gateway(output: &str) -> Option<(Ipv4Addr, u32)> {
    let mut best: Option<(u32, Ipv4Addr, u32)> = None;
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let gw_str = cols[cols.len() - 1];
        let idx_str = cols[cols.len() - 2];
        let prefix_str = cols[cols.len() - 3];
        if prefix_str != "0.0.0.0/0" {
            continue;
        }
        let Ok(gw) = gw_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if is_virtual_tunnel_ipv4(gw) {
            continue;
        }
        let Ok(if_idx) = idx_str.parse::<u32>() else {
            continue;
        };
        let metric = cols[cols.len() - 4].parse::<u32>().unwrap_or(1000);
        if best.is_none_or(|(m, _, _)| metric < m) {
            best = Some((metric, gw, if_idx));
        }
    }
    best.map(|(_, gw, idx)| (gw, idx))
}

/// Parse `netstat -ano -p tcp` output into active `ESTABLISHED` remote inbound IPv4 sockets
/// so RDP (3389), SSH (22), SMB (445), etc. are never locked out during arm/activate.
/// Filters out local ephemeral outbound client ports (`49152..=65535`) and virtual tunnel Fake-IPs.
pub fn parse_windows_netstat_sessions(output: &str) -> Vec<RemoteSocket> {
    let mut listening_ports = HashSet::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4
            && parts[0].eq_ignore_ascii_case("TCP")
            && parts[3].eq_ignore_ascii_case("LISTENING")
        {
            if let Some((_, p_str)) = parts[1].rsplit_once(':') {
                if let Ok(p) = p_str.parse::<u16>() {
                    listening_ports.insert(p);
                }
            }
        }
    }

    let mut out = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        if !parts[3].eq_ignore_ascii_case("ESTABLISHED") {
            continue;
        }
        let Some((_, local_port_str)) = parts[1].rsplit_once(':') else {
            continue;
        };
        let Some((remote_ip_str, _)) = parts[2].rsplit_once(':') else {
            continue;
        };
        let Ok(local_port) = local_port_str.parse::<u16>() else {
            continue;
        };
        let Ok(remote_ip) = remote_ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if is_virtual_tunnel_ipv4(remote_ip) {
            continue;
        }
        if !listening_ports.contains(&local_port) && local_port >= 49152 {
            continue;
        }
        out.push(RemoteSocket {
            local_port,
            peer_ip: remote_ip,
        });
    }
    out
}

/// Parse Windows `route print -4` active routes into:
/// - primary physical IPv4 default gateway (ignoring Clash `198.18.*`, NetGuard `198.19.*`, Sing-Box `172.19.0.*`, etc.)
/// - directly connected private RFC1918/link-local LAN subnets.
pub fn parse_windows_route_print(output: &str) -> (Option<Ipv4Addr>, Vec<(String, Ipv4Net)>) {
    let mut best_gw: Option<(u32, Ipv4Addr)> = None;
    let mut subnets = Vec::new();
    let mut seen_nets = HashSet::new();

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let Ok(dst) = parts[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(mask) = parts[1].parse::<Ipv4Addr>() else {
            continue;
        };
        let metric = parts[parts.len() - 1].parse::<u32>().unwrap_or(u32::MAX);

        if dst == Ipv4Addr::UNSPECIFIED && mask == Ipv4Addr::UNSPECIFIED {
            if let Ok(gw) = parts[2].parse::<Ipv4Addr>() {
                if !is_virtual_tunnel_ipv4(gw) && best_gw.is_none_or(|(m, _)| metric < m) {
                    best_gw = Some((metric, gw));
                }
            }
            continue;
        }

        // On-link routes have "On-link" (or localized text like "在链路上") in gateway column,
        // and the local interface IPv4 in parts[parts.len() - 2].
        if parts[2].parse::<Ipv4Addr>().is_err() {
            if let Ok(iface_ip) = parts[parts.len() - 2].parse::<Ipv4Addr>() {
                if is_virtual_tunnel_ipv4(iface_ip) {
                    continue;
                }
                let prefix = u32::from(mask).count_ones() as u8;
                if (8..=30).contains(&prefix) {
                    if let Ok(net) = Ipv4Net::new(dst, prefix) {
                        let trunc = net.trunc();
                        if is_private_lan_subnet(trunc) && seen_nets.insert(trunc) {
                            let label = format!("win-{iface_ip}");
                            subnets.push((label, trunc));
                        }
                    }
                }
            }
        }
    }

    (best_gw.map(|(_, gw)| gw), subnets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_netstat_rdp_and_ssh_sessions() {
        let sample = r#"
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1120
  TCP    192.168.1.50:3389      192.168.1.88:54321     ESTABLISHED     1120
  TCP    192.168.1.50:22        192.168.1.42:60120     ESTABLISHED     884
  TCP    127.0.0.1:7897         127.0.0.1:52110        ESTABLISHED     4420
"#;
        let sessions = parse_windows_netstat_sessions(sample);
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].local_port, 3389);
        assert_eq!(sessions[0].peer_ip, Ipv4Addr::new(192, 168, 1, 88));
        assert_eq!(sessions[1].local_port, 22);
    }

    #[test]
    fn parses_route_print_gateway_and_private_lan_subnets_ignoring_flclash_and_ng0() {
        let sample = r#"
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1   192.168.1.100     25
          0.0.0.0          0.0.0.0       198.18.0.2      198.18.0.1      0
          0.0.0.0          0.0.0.0     198.19.247.2    198.19.247.1      1
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      192.168.1.0    255.255.255.0         On-link    192.168.1.100    281
       198.18.0.0  255.255.255.252         On-link        198.18.0.1    256
     198.19.247.0  255.255.255.252         On-link      198.19.247.1    256
"#;
        let (gw, subnets) = parse_windows_route_print(sample);
        assert_eq!(gw, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(subnets.len(), 1);
        assert_eq!(subnets[0].1.to_string(), "192.168.1.0/24");
    }

    #[test]
    fn parses_netsh_physical_gateway_and_if_index_when_flclash_tun_active() {
        let netsh_sample = r#"
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  12  192.168.1.1
No       Manual    0    0.0.0.0/0                   4  198.18.0.2
No       System    256  192.168.1.0/24             12  以太网
"#;
        let (gw, idx) = parse_netsh_physical_gateway(netsh_sample).unwrap();
        assert_eq!(gw, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(idx, 12);
    }

    #[test]
    fn detects_external_tunnel_routes_across_flclash_singbox_and_openvpn() {
        let phys_gw = Ipv4Addr::new(192, 168, 1, 1);
        let pure_lan = r#"
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1   192.168.1.100     25
      192.168.1.0    255.255.255.0         On-link    192.168.1.100    281
"#;
        assert!(!has_active_external_tunnel_routes(pure_lan, phys_gw));

        let with_flclash = r#"
Active Routes:
          0.0.0.0          0.0.0.0      192.168.1.1   192.168.1.100     25
          0.0.0.0          0.0.0.0       198.18.0.2      198.18.0.1      0
"#;
        assert!(has_active_external_tunnel_routes(with_flclash, phys_gw));

        let with_openvpn_split = r#"
Active Routes:
          0.0.0.0          0.0.0.0      192.168.1.1   192.168.1.100     25
          0.0.0.0        128.0.0.0         10.8.0.1        10.8.0.6      5
        128.0.0.0        128.0.0.0         10.8.0.1        10.8.0.6      5
"#;
        assert!(has_active_external_tunnel_routes(
            with_openvpn_split,
            phys_gw
        ));
    }
}
