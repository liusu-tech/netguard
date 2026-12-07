use crate::node::validate_public_ipv4;
use crate::PolicyError;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub fn parse_doh_json_ipv4(body: &str) -> Result<BTreeSet<Ipv4Addr>, PolicyError> {
    let parsed: Value = serde_json::from_str(body)
        .map_err(|_| PolicyError::DohFailed("DoH 返回非有效 JSON".into()))?;
    let mut addrs = BTreeSet::new();
    if let Some(answers) = parsed.get("Answer").and_then(Value::as_array) {
        for rec in answers {
            if rec.get("type").and_then(Value::as_u64) != Some(1) {
                continue;
            }
            if let Some(data) = rec.get("data").and_then(Value::as_str) {
                if let Ok(ip) = data.parse::<Ipv4Addr>() {
                    if validate_public_ipv4(ip).is_ok() {
                        addrs.insert(ip);
                    }
                }
            }
        }
    }
    Ok(addrs)
}

/// Require strict intersection between two independent DoH resolvers (e.g. Cloudflare & Google).
pub fn intersect_doh_answers(
    first: &BTreeSet<Ipv4Addr>,
    second: &BTreeSet<Ipv4Addr>,
) -> Result<Ipv4Addr, PolicyError> {
    first.intersection(second).next().copied().ok_or_else(|| {
        PolicyError::DohFailed(
            "两家独立 HTTPS DNS 未返回一致的公网 IPv4，请手动核验并固定拨号 IP".into(),
        )
    })
}
