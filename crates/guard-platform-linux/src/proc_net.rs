use guard_policy::RemoteSocket;
use std::net::Ipv4Addr;

/// Parse Linux `/proc/net/tcp` established inbound connections matching `remote_ports`
/// so `prepare` can warn users before locking out an active SSH/RDP remote session!
pub fn parse_proc_net_tcp_remote_sessions(
    content: &str,
    remote_ports: &[u16],
) -> Vec<RemoteSocket> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        // State 01 = TCP_ESTABLISHED
        if parts[3] != "01" {
            continue;
        }
        let Some((_local_ip, local_port)) = parse_hex_endpoint(parts[1]) else {
            continue;
        };
        if !remote_ports.contains(&local_port) {
            continue;
        }
        let Some((peer_ip, _peer_port)) = parse_hex_endpoint(parts[2]) else {
            continue;
        };
        if !peer_ip.is_loopback() && !peer_ip.is_unspecified() {
            out.push(RemoteSocket {
                peer_ip,
                local_port,
            });
        }
    }
    out
}

fn parse_hex_endpoint(field: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let ip_le = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // /proc/net/tcp encodes IPv4 in host byte order (little-endian on x86_64/arm64).
    let octets = ip_le.to_le_bytes();
    Some((Ipv4Addr::from(octets), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_established_ssh_session_from_proc_net_tcp() {
        // 192.168.1.42 in little-endian hex = 2A01A8C0; port 22 = 0016
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0A01A8C0:0016 2A01A8C0:C123 01 00000000:00000000 00:00000000 00000000     0        0 1234
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1235
";
        let sessions = parse_proc_net_tcp_remote_sessions(sample, &[22, 3389]);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].peer_ip, Ipv4Addr::new(192, 168, 1, 42));
        assert_eq!(sessions[0].local_port, 22);
    }
}
