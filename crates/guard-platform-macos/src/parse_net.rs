use guard_policy::{KernelRoute, RemoteSocket};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacInterfaceInfo {
    pub name: String,
    pub is_up: bool,
    pub is_running: bool,
    pub is_loopback: bool,
    pub is_point_to_point: bool,
    pub has_ether: bool,
    pub status_inactive: bool,
    pub ipv4_cidrs: Vec<Ipv4Net>,
    pub ipv4_addrs: Vec<Ipv4Addr>,
}

impl MacInterfaceInfo {
    pub fn is_active_physical_uplink(&self) -> bool {
        let is_phys_family = self.name.starts_with("en")
            || self.name.starts_with("bond")
            || self.name.starts_with("vlan");
        is_phys_family
            && self.has_ether
            && self.is_up
            && self.is_running
            && !self.is_loopback
            && !self.is_point_to_point
            && !self.status_inactive
            && !self.ipv4_addrs.is_empty()
    }

    pub fn is_active_ipv4_tunnel(&self, own_tun: Option<&str>) -> bool {
        if own_tun.is_some_and(|own| own == self.name) {
            return false;
        }
        let is_tun_family = self.name.starts_with("utun")
            || self.name.starts_with("ppp")
            || self.name.starts_with("ipsec")
            || self.name.starts_with("tun")
            || self.name.starts_with("tap")
            || self.is_point_to_point;
        is_tun_family && self.is_up && !self.ipv4_addrs.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacProxyState {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
}

/// Parse `/sbin/route -n get default` output to extract `(interface, gateway_ipv4)`.
pub fn parse_route_get_default(output: &str) -> Option<(String, Option<Ipv4Addr>)> {
    let mut iface: Option<String> = None;
    let mut gateway: Option<Ipv4Addr> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let v = rest.trim();
            if !v.is_empty() {
                iface = Some(v.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                gateway = Some(ip);
            }
        }
    }
    iface.map(|i| (i, gateway))
}

fn parse_hex_netmask_prefix(token: &str) -> Option<u8> {
    let hex_str = token.trim().strip_prefix("0x")?;
    let mask = u32::from_str_radix(hex_str, 16).ok()?;
    let ones = mask.leading_ones() as u8;
    if mask.wrapping_shl(u32::from(ones)) != 0 && ones < 32 {
        return None;
    }
    Some(ones)
}

/// Parse `/sbin/ifconfig` output into structured macOS interface descriptors.
pub fn parse_ifconfig_interfaces(output: &str) -> Vec<MacInterfaceInfo> {
    let mut list = Vec::new();
    let mut current: Option<MacInterfaceInfo> = None;

    for line in output.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            if let Some((name, rest)) = line.split_once(':') {
                if let Some(prev) = current.take() {
                    list.push(prev);
                }
                let flags_part = rest
                    .split_once('<')
                    .and_then(|(_, r)| r.split_once('>'))
                    .map(|(f, _)| f)
                    .unwrap_or("");
                let flags: Vec<&str> = flags_part.split(',').collect();
                current = Some(MacInterfaceInfo {
                    name: name.trim().to_string(),
                    is_up: flags.contains(&"UP"),
                    is_running: flags.contains(&"RUNNING"),
                    is_loopback: flags.contains(&"LOOPBACK"),
                    is_point_to_point: flags.contains(&"POINTOPOINT"),
                    has_ether: false,
                    status_inactive: false,
                    ipv4_cidrs: Vec::new(),
                    ipv4_addrs: Vec::new(),
                });
            }
            continue;
        }

        let Some(ref mut iface) = current else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.starts_with("ether ") {
            iface.has_ether = true;
        } else if let Some(st) = trimmed.strip_prefix("status:") {
            if st.trim().eq_ignore_ascii_case("inactive") {
                iface.status_inactive = true;
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if let Some(first) = tokens.first() {
                if let Ok(ip) = first.parse::<Ipv4Addr>() {
                    iface.ipv4_addrs.push(ip);
                    let mut prefix = 32u8;
                    for win in tokens.windows(2) {
                        if win[0] == "netmask" {
                            if let Some(p) = parse_hex_netmask_prefix(win[1]) {
                                prefix = p;
                            } else if let Ok(mask_ip) = win[1].parse::<Ipv4Addr>() {
                                prefix = u32::from(mask_ip).leading_ones() as u8;
                            }
                        }
                    }
                    if let Ok(net) = Ipv4Net::new(ip, prefix) {
                        let trunc = net.trunc();
                        if !iface.ipv4_cidrs.contains(&trunc) {
                            iface.ipv4_cidrs.push(trunc);
                        }
                    }
                }
            }
        }
    }
    if let Some(last) = current {
        list.push(last);
    }
    list
}

/// Parse `/usr/sbin/networksetup -listnetworkserviceorder` into `(Service Name, Device)` pairs,
/// skipping disabled `(*)` services.
pub fn parse_network_service_order(output: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut pending_service: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('(') && !trimmed.starts_with("(Hardware Port:") {
            if let Some((_, rhs)) = trimmed.split_once(')') {
                let svc = rhs.trim();
                if trimmed.starts_with("(*)") || svc.starts_with('*') || svc.is_empty() {
                    pending_service = None;
                } else {
                    pending_service = Some(svc.to_string());
                }
            }
        } else if trimmed.starts_with("(Hardware Port:") {
            if let Some(svc) = pending_service.take() {
                if let Some(dev_part) = trimmed.split("Device:").nth(1) {
                    let dev = dev_part.trim().trim_end_matches(')').trim();
                    if !dev.is_empty() {
                        pairs.push((svc, dev.to_string()));
                    }
                }
            }
        }
    }
    pairs
}

/// Expand macOS `netstat -rn -f inet` shorthand CIDR destinations such as:
/// `default` -> `0.0.0.0/0`, `1` -> `1.0.0.0/8`, `2/7` -> `2.0.0.0/7`,
/// `128.0/1` -> `128.0.0.0/1`, `192.168.6` -> `192.168.6.0/24`, `192.168.6.1/32` -> `/32`.
pub fn parse_macos_route_destination(dest: &str) -> Option<Ipv4Net> {
    let trimmed = dest.trim();
    if trimmed.eq_ignore_ascii_case("default") {
        return Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).ok();
    }

    let (addr_part, explicit_prefix) = match trimmed.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (trimmed, None),
    };

    let octets_raw: Vec<&str> = addr_part.split('.').collect();
    if octets_raw.is_empty() || octets_raw.len() > 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, part) in octets_raw.iter().enumerate() {
        octets[i] = part.parse::<u8>().ok()?;
    }
    let prefix = explicit_prefix.unwrap_or((octets_raw.len() as u8) * 8);
    if prefix > 32 {
        return None;
    }
    Ipv4Net::new(Ipv4Addr::from(octets), prefix)
        .ok()
        .map(|n| n.trunc())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacIpv4RouteRow {
    pub destination: Ipv4Net,
    pub gateway: String,
    pub flags: String,
    pub interface: String,
}

pub fn parse_netstat_routes_ipv4(output: &str) -> Vec<MacIpv4RouteRow> {
    let mut rows = Vec::new();
    let mut in_ipv4 = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "Internet:" {
            in_ipv4 = true;
            continue;
        }
        if trimmed == "Internet6:" {
            break;
        }
        if !in_ipv4 && !trimmed.starts_with("Destination") {
            // Allow snippets that start directly at Destination or rows
        }
        if trimmed.starts_with("Destination") || trimmed.starts_with("Routing tables") {
            in_ipv4 = true;
            continue;
        }
        if !in_ipv4 {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some(destination) = parse_macos_route_destination(cols[0]) else {
            continue;
        };
        rows.push(MacIpv4RouteRow {
            destination,
            gateway: cols[1].to_string(),
            flags: cols[2].to_string(),
            interface: cols[3].to_string(),
        });
    }
    rows
}

/// Build `KernelRoute` records for `guard_policy::compute_lan_subnets` from `ifconfig` + `netstat -rn`.
pub fn extract_onlink_kernel_routes(
    interfaces: &[MacInterfaceInfo],
    routes: &[MacIpv4RouteRow],
) -> Vec<KernelRoute> {
    let mut out = Vec::new();
    for iface in interfaces {
        if iface.is_loopback || !iface.is_up {
            continue;
        }
        for cidr in &iface.ipv4_cidrs {
            if cidr.prefix_len() < 32 {
                out.push(KernelRoute {
                    dev: iface.name.clone(),
                    dst: cidr.to_string(),
                    has_gateway: false,
                    is_kernel_onlink: true,
                });
            }
        }
    }
    for r in routes {
        let is_link_gw = r.gateway.starts_with("link#");
        let has_gw_flag = r.flags.contains('G');
        if is_link_gw && !has_gw_flag && r.destination.prefix_len() < 32 {
            let cand = KernelRoute {
                dev: r.interface.clone(),
                dst: r.destination.to_string(),
                has_gateway: false,
                is_kernel_onlink: true,
            };
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

pub fn is_virtual_tunnel_interface_name(name: &str) -> bool {
    let n = name.trim();
    n.starts_with("utun")
        || n.starts_with("ppp")
        || n.starts_with("ipsec")
        || n.starts_with("tun")
        || n.starts_with("tap")
        || n.starts_with("gif")
        || n.starts_with("stf")
        || n.starts_with("lo")
}

/// Returns true if `ip` belongs to a loopback, link-local, CGNAT overlay (Tailscale/WireGuard `100.64/10`),
/// or proxy Fake-IP / TUN range (`198.18.0.0/15`, `172.19.0.0/16`) that can never be a physical LAN gateway.
pub fn is_virtual_tunnel_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        || (oct[0] == 172 && oct[1] == 19)
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
}

/// Returns true if a DNS server string from `networksetup -getdnsservers` is NetGuard's own listener
/// (`127.77.0.1`), loopback (`127.0.0.0/8`, `::1`), or an external proxy's Fake-IP TUN resolver
/// (`198.18.0.0/15`, `172.19.0.0/16`) that must never be persisted as a "normal network" DNS server.
pub fn is_synthetic_or_loopback_dns_server(raw: &str) -> bool {
    let Ok(addr) = raw.trim().parse::<IpAddr>() else {
        return true;
    };
    match addr {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
                || (oct[0] == 172 && oct[1] == 19)
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

/// Extract the genuine physical `(interface, gateway_ipv4)` from `netstat -rn -f inet` rows
/// (including macOS `IFSCOPE` physical default routes `UGScIg` when an external `utun*` VPN hijacks `default`).
pub fn extract_physical_gateway_from_routes(
    routes: &[MacIpv4RouteRow],
) -> Option<(String, Ipv4Addr)> {
    let mut fallback_scoped: Option<(String, Ipv4Addr)> = None;
    for r in routes {
        if r.destination.prefix_len() != 0 || is_virtual_tunnel_interface_name(&r.interface) {
            continue;
        }
        let Ok(gw) = r.gateway.parse::<Ipv4Addr>() else {
            continue;
        };
        if is_virtual_tunnel_ipv4(gw) {
            continue;
        }
        if !r.flags.contains('I') {
            return Some((r.interface.clone(), gw));
        }
        if fallback_scoped.is_none() {
            fallback_scoped = Some((r.interface.clone(), gw));
        }
    }
    fallback_scoped
}

/// Detect whether any external VPN/proxy tunnel holds default or split routes (`/0..=/8`) on macOS.
pub fn detect_conflicting_tunnel_route(
    routes: &[MacIpv4RouteRow],
    own_tun: Option<&str>,
) -> Option<String> {
    for r in routes {
        if own_tun.is_some_and(|own| r.interface == own) {
            continue;
        }
        let is_tun_iface = r.interface.starts_with("utun")
            || r.interface.starts_with("ppp")
            || r.interface.starts_with("ipsec")
            || r.interface.starts_with("tun");
        if is_tun_iface && r.destination.prefix_len() <= 8 {
            return Some(format!("{} ({})", r.interface, r.destination));
        }
    }
    None
}

fn parse_macos_netstat_endpoint(raw: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_part, port_part) = raw.rsplit_once('.')?;
    let port: u16 = port_part.parse().ok()?;
    let ip: Ipv4Addr = ip_part.parse().ok()?;
    Some((ip, port))
}

/// Parse macOS `netstat -an -p tcp -f inet` rows (dot-separated `ip.port`), returning ONLY
/// inbound remote sessions connected to local listening server ports (SSH 22, Screen Sharing 5900, SMB 445, etc.)
/// while excluding loopback IPC sockets, virtual TUN peers, and outbound browser/client connections.
pub fn parse_netstat_established_tcp(output: &str) -> Vec<RemoteSocket> {
    let mut listening_ports = std::collections::BTreeSet::from([22u16, 445, 3389, 5900]);
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("tcp4") && !trimmed.starts_with("tcp ") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 6 && cols[5] == "LISTEN" {
            if let Some((_, port)) = cols[3]
                .strip_prefix("*.")
                .and_then(|p| {
                    p.parse::<u16>()
                        .ok()
                        .map(|port| (Ipv4Addr::UNSPECIFIED, port))
                })
                .or_else(|| parse_macos_netstat_endpoint(cols[3]))
            {
                listening_ports.insert(port);
            }
        }
    }

    let mut sockets = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("tcp4") && !trimmed.starts_with("tcp ") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 || cols[5] != "ESTABLISHED" {
            continue;
        }
        let Some((local_ip, local_port)) = parse_macos_netstat_endpoint(cols[3]) else {
            continue;
        };
        let Some((remote_ip, _)) = parse_macos_netstat_endpoint(cols[4]) else {
            continue;
        };
        if local_ip.is_loopback()
            || is_virtual_tunnel_ipv4(local_ip)
            || is_virtual_tunnel_ipv4(remote_ip)
            || !listening_ports.contains(&local_port)
        {
            continue;
        }
        sockets.push(RemoteSocket {
            peer_ip: remote_ip,
            local_port,
        });
    }
    sockets
}

pub fn parse_networksetup_dns_servers(output: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("aren't any DNS Servers") {
            continue;
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            servers.push(trimmed.to_string());
        }
    }
    servers
}

pub fn parse_networksetup_proxy_state(output: &str) -> MacProxyState {
    let mut enabled = false;
    let mut server = String::new();
    let mut port = 0u16;

    for line in output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Enabled") {
            enabled = val.eq_ignore_ascii_case("Yes") || val == "1";
        } else if key.eq_ignore_ascii_case("Server") {
            server = val.to_string();
        } else if key.eq_ignore_ascii_case("Port") {
            port = val.parse().unwrap_or(0);
        }
    }
    MacProxyState {
        enabled,
        server,
        port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_macos_route_ifconfig_and_netstat_outputs() {
        let route_default = "   route to: default\ndestination: default\n    gateway: 192.168.6.1\n  interface: en1\n";
        assert_eq!(
            parse_route_get_default(route_default),
            Some(("en1".to_string(), Some(Ipv4Addr::new(192, 168, 6, 1))))
        );

        let ifcfg = r#"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether c8:80:6d:54:09:43
	status: inactive
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether c8:80:6d:54:09:44
	inet 192.168.6.219 netmask 0xffffff00 broadcast 192.168.6.255
	status: active
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
	inet6 fe80::1%utun0 prefixlen 64 scopeid 0x10
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000
	inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
"#;
        let ifaces = parse_ifconfig_interfaces(ifcfg);
        let uplinks: Vec<_> = ifaces
            .iter()
            .filter(|i| i.is_active_physical_uplink())
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(uplinks, vec!["en1"]);

        // System utun0 (IPv6 link-local only) must NOT trigger conflict; Clash utun4 (IPv4) MUST!
        let tuns: Vec<_> = ifaces
            .iter()
            .filter(|i| i.is_active_ipv4_tunnel(Some("utun99")))
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(tuns, vec!["utun4"]);

        let rn = r#"Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.6.1        UGScg                 en1
1                  198.18.0.1         UGSc                utun4
2/7                198.18.0.1         UGSc                utun4
64/2               198.18.0.1         UGSc                utun4
128.0/1            198.18.0.1         UGSc                utun4
192.168.6          link#17            UCS                   en1      !
"#;
        let routes = parse_netstat_routes_ipv4(rn);
        assert_eq!(
            detect_conflicting_tunnel_route(&routes, Some("utun99")).as_deref(),
            Some("utun4 (1.0.0.0/8)")
        );
        let onlink = extract_onlink_kernel_routes(&ifaces, &routes);
        assert!(onlink
            .iter()
            .any(|k| k.dev == "en1" && k.dst == "192.168.6.0/24"));

        let tcp = "\
tcp4  0  0  *.22                  *.*                   LISTEN
tcp4  0  0  127.0.0.1.9097        127.0.0.1.55110       ESTABLISHED
tcp4  0  0  192.168.6.219.55123   142.250.189.14.443    ESTABLISHED
tcp4  0  0  192.168.6.219.22      192.168.6.88.55120    ESTABLISHED
";
        let est = parse_netstat_established_tcp(tcp);
        assert_eq!(est.len(), 1);
        assert_eq!(est[0].local_port, 22);
        assert_eq!(est[0].peer_ip, Ipv4Addr::new(192, 168, 6, 88));
    }

    #[test]
    fn resolves_physical_ifscope_gateway_under_external_vpn_and_filters_synthetic_dns() {
        let hijacked_rn = r#"Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            198.18.0.1         UGSc                utun4
default            192.168.6.1        UGScIg                en1
1                  198.18.0.1         UGSc                utun4
"#;
        let routes = parse_netstat_routes_ipv4(hijacked_rn);
        assert_eq!(
            extract_physical_gateway_from_routes(&routes),
            Some(("en1".to_string(), Ipv4Addr::new(192, 168, 6, 1)))
        );

        assert!(is_synthetic_or_loopback_dns_server("127.77.0.1"));
        assert!(is_synthetic_or_loopback_dns_server("127.0.0.1"));
        assert!(is_synthetic_or_loopback_dns_server("198.18.0.2"));
        assert!(is_synthetic_or_loopback_dns_server("172.19.0.2"));
        assert!(!is_synthetic_or_loopback_dns_server("1.1.1.1"));
        assert!(!is_synthetic_or_loopback_dns_server("192.168.6.1"));
    }

    #[test]
    fn parses_networksetup_service_order_dns_and_proxy() {
        let order = r#"An asterisk (*) denotes that a network service is disabled.
(1) Ethernet
(Hardware Port: Ethernet, Device: en0)

(*) Disabled VPN
(Hardware Port: VPN, Device: ppp0)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en1)
"#;
        assert_eq!(
            parse_network_service_order(order),
            vec![
                ("Ethernet".to_string(), "en0".to_string()),
                ("Wi-Fi".to_string(), "en1".to_string()),
            ]
        );

        assert!(
            parse_networksetup_dns_servers("There aren't any DNS Servers set on Wi-Fi.").is_empty()
        );
        assert_eq!(
            parse_networksetup_dns_servers("1.1.1.1\n8.8.8.8\n"),
            vec!["1.1.1.1", "8.8.8.8"]
        );

        let proxy = parse_networksetup_proxy_state("Enabled: Yes\nServer: 127.0.0.1\nPort: 7897\n");
        assert!(proxy.enabled);
        assert_eq!(proxy.server, "127.0.0.1");
        assert_eq!(proxy.port, 7897);
    }
}
