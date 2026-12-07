use crate::DiscoveryError;
use guard_policy::node::validate_public_ipv4;
use guard_tun::dns::{forward_dns_over_socks5, parse_dns_a_answers};
use guard_tun::socks5::Socks5Config;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

fn encode_dns_a_query(domain: &str) -> Result<Vec<u8>, DiscoveryError> {
    let mut pkt = vec![
        0x42, 0x24, // TxID
        0x01, 0x00, // RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(DiscoveryError::Resolve(format!("域名格式无效: {domain}")));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Ok(pkt)
}

/// Resolve a domain via two independent upstream DNS servers over the local SOCKS5 proxy
/// (either the existing Clash/v2rayN bootstrap proxy or our active isolated proxy) and require
/// strict intersection of valid public IPv4 answers to prevent DNS poisoning!
pub async fn resolve_domain_consensus_via_socks5(
    socks: &Socks5Config,
    domain: &str,
    resolver_a: (Ipv4Addr, u16),
    resolver_b: (Ipv4Addr, u16),
) -> Result<Ipv4Addr, DiscoveryError> {
    let query = encode_dns_a_query(domain)?;

    let resp_a = forward_dns_over_socks5(socks, resolver_a, &query, None)
        .await
        .map_err(|e| DiscoveryError::Resolve(format!("上游解析器 A 失败: {e}")))?;
    let resp_b = forward_dns_over_socks5(socks, resolver_b, &query, None)
        .await
        .map_err(|e| DiscoveryError::Resolve(format!("上游解析器 B 失败: {e}")))?;

    let set_a: BTreeSet<Ipv4Addr> = parse_dns_a_answers(&resp_a)
        .map(|(_, ips)| ips)
        .unwrap_or_default()
        .into_iter()
        .filter(|ip| validate_public_ipv4(*ip).is_ok())
        .collect();
    let set_b: BTreeSet<Ipv4Addr> = parse_dns_a_answers(&resp_b)
        .map(|(_, ips)| ips)
        .unwrap_or_default()
        .into_iter()
        .filter(|ip| validate_public_ipv4(*ip).is_ok())
        .collect();

    set_a.intersection(&set_b).next().copied().ok_or_else(|| {
        DiscoveryError::Resolve(format!(
            "两家独立 DNS 对 {domain} 未返回一致的公网 IPv4，请手动核验并固定拨号 IP"
        ))
    })
}
