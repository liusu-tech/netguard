use crate::score::{compute_composite_score, is_claude_supported_country, ScoreInput};
use guard_protocol::{
    DnsLeakReport, ExitProbe, HomeDiagnosticsReport, IpAttributes, IpSecurityFlags, IpTypeKind,
    Ipv6CheckReport, ServiceCheckItem, WebRtcUdpReport,
};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

const META_MARKER: &str = "\n__NG_META__:";
const INTEL_CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Clone)]
struct CachedIntel {
    fetched_at: Instant,
    attributes: IpAttributes,
    flags: IpSecurityFlags,
}

static INTEL_CACHE: OnceLock<Mutex<HashMap<String, CachedIntel>>> = OnceLock::new();

fn intel_cache() -> &'static Mutex<HashMap<String, CachedIntel>> {
    INTEL_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticsContext {
    pub isolation_active: bool,
    pub guard_confirmed: bool,
    pub physical_dns_blocked: bool,
    pub dropped_outbound_packets: u64,
    pub kernel_ipv6_blocked: bool,
    pub client_timezone: Option<String>,
    pub client_language: Option<String>,
}

struct CurlResponse {
    body: String,
    http_code: Option<u16>,
    latency_ms: Option<u64>,
    ok: bool,
}

/// 从 curl 阶段计时（秒）提取已建连加密隧道上的单次真实往返 RTT（毫秒）：
/// 在 TUN（gVisor / smoltcp）与多跳链式住宅代理架构下，`time_appconnect` 包含了冷启动子进程及多跳级联建连 + TLS 握手耗时，
/// 而 `time_starttransfer - time_appconnect` 精确对应已建立长连接上发出 HTTP 请求至收到远端首字节的 1-RTT 真实网络往返延迟。
fn compute_effective_rtt_ms(
    connect_s: f64,
    appconnect_s: f64,
    starttransfer_s: f64,
    total_s: f64,
) -> Option<u64> {
    let rtt_s = if appconnect_s > 0.0 && starttransfer_s > appconnect_s + 0.002 {
        starttransfer_s - appconnect_s
    } else if connect_s > 0.0 && starttransfer_s > connect_s + 0.002 {
        starttransfer_s - connect_s
    } else if total_s > 0.0 {
        total_s
    } else {
        return None;
    };
    Some((rtt_s * 1000.0).round().max(1.0) as u64)
}

async fn run_curl(
    url: &str,
    ipv6: bool,
    head_only: bool,
    follow_redirects: bool,
    timeout_secs: u64,
) -> CurlResponse {
    let curl_bin = if cfg!(windows) {
        "curl.exe"
    } else if cfg!(target_os = "macos") {
        "/usr/bin/curl"
    } else {
        "curl"
    };
    let mut cmd = Command::new(curl_bin);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: avoid flashing console windows in GUI mode
    cmd.arg("--silent")
        .arg("--show-error")
        .arg("--noproxy")
        .arg("*")
        .arg("--connect-timeout")
        .arg(timeout_secs.min(3).to_string())
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg(if ipv6 { "-6" } else { "-4" });
    if follow_redirects {
        cmd.arg("-L").arg("--max-redirs").arg("3");
    }
    if head_only {
        cmd.arg("-I");
    }
    cmd.arg("-w")
        .arg(format!(
            "{META_MARKER}%{{http_code}}:%{{time_connect}}:%{{time_appconnect}}:%{{time_starttransfer}}:%{{time_total}}"
        ))
        .arg(url);

    let out = match cmd.output().await {
        Ok(o) => o,
        Err(_) => {
            return CurlResponse {
                body: String::new(),
                http_code: None,
                latency_ms: None,
                ok: false,
            };
        }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let (body, meta) = stdout.rsplit_once(META_MARKER).unwrap_or((&stdout, ""));
    let mut parts = meta.trim().split(':');
    let http_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&c| c > 0);
    let t_conn = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let t_app = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let t_ttfb = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let t_total = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let latency_ms = compute_effective_rtt_ms(t_conn, t_app, t_ttfb, t_total);

    CurlResponse {
        body: body.to_string(),
        http_code,
        latency_ms,
        ok: out.status.success() && http_code.is_some(),
    }
}

fn parse_cf_trace(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

async fn probe_cf_trace_exit(label: &str, url: &str) -> ExitProbe {
    let resp = run_curl(url, false, false, false, 4).await;
    if !resp.ok {
        return ExitProbe {
            label: label.into(),
            ip: None,
            location: None,
            latency_ms: resp.latency_ms,
            reachable: false,
            matches_primary: false,
            note: "探测超时或网络不可达".into(),
        };
    }
    let trace = parse_cf_trace(&resp.body);
    let ip = trace
        .get("ip")
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .cloned();
    let loc = match (trace.get("loc"), trace.get("colo")) {
        (Some(l), Some(c)) => Some(format!("{l} · {c}")),
        (Some(l), None) => Some(l.clone()),
        _ => None,
    };
    let reachable = ip.is_some();
    ExitProbe {
        label: label.into(),
        ip,
        location: loc,
        latency_ms: resp.latency_ms,
        reachable,
        matches_primary: true,
        note: if reachable {
            "经由边缘节点正常回显".into()
        } else {
            "响应未包含有效出口 IP".into()
        },
    }
}

async fn probe_cn_direct_exit() -> ExitProbe {
    // Public domestic/direct-check endpoint to verify whether split-tunneling leaks a CN broadband IP.
    let resp = run_curl("https://myip.ipip.net/json", false, false, true, 4).await;
    if resp.ok {
        if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
            let ip = v
                .pointer("/data/ip")
                .and_then(Value::as_str)
                .filter(|s| s.parse::<IpAddr>().is_ok())
                .map(ToString::to_string);
            let loc = v
                .pointer("/data/location")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" · ")
                })
                .filter(|s| !s.is_empty());
            if ip.is_some() {
                return ExitProbe {
                    label: "中国 / 直连对照出口".into(),
                    ip,
                    location: loc,
                    latency_ms: resp.latency_ms,
                    reachable: true,
                    matches_primary: false,
                    note: "用于检测国内分流是否暴露真实宽带 IP".into(),
                };
            }
        }
    }

    // Fallback to ip.sb IPv4 echo
    let fb = run_curl("https://api-ipv4.ip.sb/ip", false, false, false, 4).await;
    let ip = fb.body.trim().parse::<IpAddr>().ok().map(|a| a.to_string());
    ExitProbe {
        label: "中国 / 直连对照出口".into(),
        ip: ip.clone(),
        location: None,
        latency_ms: fb.latency_ms,
        reachable: ip.is_some(),
        matches_primary: false,
        note: if ip.is_some() {
            "备用 IPv4 回显接口".into()
        } else {
            "物理直连探测超时或已隔离".into()
        },
    }
}

async fn probe_ipv6(kernel_ipv6_blocked: bool) -> Ipv6CheckReport {
    let resp = run_curl(
        "https://www.cloudflare.com/cdn-cgi/trace",
        true,
        false,
        false,
        2,
    )
    .await;
    if resp.ok {
        let trace = parse_cf_trace(&resp.body);
        if let Some(ip) = trace.get("ip").filter(|s| s.contains(':')) {
            return Ipv6CheckReport {
                exposed: true,
                ipv6_address: Some(ip.clone()),
                kernel_ipv6_blocked,
                warning: Some(
                    "检测到公网 IPv6 出口暴露，不建议使用 IPv6 访问 Claude/AI，建议开启内核 IPv6 阻断。"
                        .into(),
                ),
            };
        }
    }
    Ipv6CheckReport {
        exposed: false,
        ipv6_address: None,
        kernel_ipv6_blocked,
        warning: None,
    }
}

async fn lookup_ip_intel(ip_str: &str) -> (IpAttributes, IpSecurityFlags) {
    let Ok(parsed_ip) = ip_str.parse::<IpAddr>() else {
        return (IpAttributes::default(), IpSecurityFlags::default());
    };
    let clean_ip = parsed_ip.to_string();

    if let Ok(cache) = intel_cache().lock() {
        if let Some(hit) = cache.get(&clean_ip) {
            if hit.fetched_at.elapsed() < INTEL_CACHE_TTL {
                return (hit.attributes.clone(), hit.flags.clone());
            }
        }
    }

    // Primary free HTTPS read-only source: api.ipquery.io (returns residential/datacenter/vpn/proxy/tor/mobile/risk_score).
    let url = format!("https://api.ipquery.io/{clean_ip}");
    let resp = run_curl(&url, false, false, false, 5).await;
    if resp.ok {
        if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
            let cc = v
                .pointer("/location/country_code")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cc.is_some() {
                let is_dc = v.pointer("/risk/is_datacenter").and_then(Value::as_bool);
                let is_mobile = v.pointer("/risk/is_mobile").and_then(Value::as_bool);
                let risk_score = v
                    .pointer("/risk/risk_score")
                    .and_then(Value::as_u64)
                    .map(|n| n.min(100) as u8);
                let ip_type = if is_mobile == Some(true) {
                    IpTypeKind::Mobile
                } else if is_dc == Some(true) {
                    IpTypeKind::Datacenter
                } else if is_dc == Some(false) {
                    IpTypeKind::Residential
                } else {
                    IpTypeKind::Unknown
                };

                let attrs = IpAttributes {
                    ip: Some(clean_ip.clone()),
                    claude_supported_region: cc.as_deref().map(is_claude_supported_country),
                    country_code: cc,
                    country_name: v
                        .pointer("/location/country")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    city: v
                        .pointer("/location/city")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    timezone: v
                        .pointer("/location/timezone")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    ip_type,
                    asn: v
                        .pointer("/isp/asn")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    isp: v
                        .pointer("/isp/isp")
                        .or_else(|| v.pointer("/isp/org"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    source_provider: "ipquery.io".into(),
                };
                let flags = IpSecurityFlags {
                    is_vpn: v.pointer("/risk/is_vpn").and_then(Value::as_bool),
                    is_proxy: v.pointer("/risk/is_proxy").and_then(Value::as_bool),
                    is_tor: v.pointer("/risk/is_tor").and_then(Value::as_bool),
                    is_crawler: Some(false),
                    is_abuser: risk_score.map(|s| s >= 50),
                    abuse_score: risk_score,
                };

                if let Ok(mut cache) = intel_cache().lock() {
                    cache.insert(
                        clean_ip,
                        CachedIntel {
                            fetched_at: Instant::now(),
                            attributes: attrs.clone(),
                            flags: flags.clone(),
                        },
                    );
                }
                return (attrs, flags);
            }
        }
    }

    // Fallback free read-only source: ipwho.is
    let fb_url = format!("https://ipwho.is/{clean_ip}");
    let fb = run_curl(&fb_url, false, false, false, 5).await;
    if fb.ok {
        if let Ok(v) = serde_json::from_str::<Value>(&fb.body) {
            if v.get("success").and_then(Value::as_bool) == Some(true) {
                let cc = v
                    .get("country_code")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let attrs = IpAttributes {
                    ip: Some(clean_ip),
                    claude_supported_region: cc.as_deref().map(is_claude_supported_country),
                    country_code: cc,
                    country_name: v
                        .get("country")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    city: v
                        .get("city")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    timezone: v
                        .pointer("/timezone/id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    ip_type: IpTypeKind::Unknown,
                    asn: v
                        .pointer("/connection/asn")
                        .and_then(Value::as_u64)
                        .map(|n| format!("AS{n}")),
                    isp: v
                        .pointer("/connection/isp")
                        .or_else(|| v.pointer("/connection/org"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    source_provider: "ipwho.is".into(),
                };
                return (attrs, IpSecurityFlags::default());
            }
        }
    }

    (
        IpAttributes {
            ip: Some(clean_ip),
            source_provider: "offline-fallback".into(),
            ..IpAttributes::default()
        },
        IpSecurityFlags::default(),
    )
}

async fn probe_dns_leak(ctx: &DiagnosticsContext, primary_country: Option<&str>) -> DnsLeakReport {
    // Follow edns.ip-api.com 302 redirect to a unique random subdomain to reveal the exact upstream recursive DNS IP!
    let resp = run_curl("https://edns.ip-api.com/json", false, false, true, 5).await;
    let mut dns_ip = None;
    let mut dns_isp = None;
    let mut dns_country = None;

    if resp.ok {
        if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
            dns_ip = v
                .pointer("/dns/ip")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let geo = v.pointer("/dns/geo").and_then(Value::as_str).unwrap_or("");
            if !geo.is_empty() {
                let mut parts = geo.splitn(2, " - ");
                dns_country = parts.next().map(ToString::to_string);
                dns_isp = parts.next().map(ToString::to_string);
            }
        }
    }

    let dns_is_cn = dns_country
        .as_deref()
        .is_some_and(|c| c.contains("China") || c.eq_ignore_ascii_case("CN"));
    let primary_is_non_cn = primary_country.is_some_and(|c| !c.eq_ignore_ascii_case("CN"));

    let (status, summary) = if dns_is_cn && primary_is_non_cn {
        (
            "Leaked".to_string(),
            "警告：DNS 出口位于国内宽带，与海外代理出口不一致，存在 DNS 泄漏！".to_string(),
        )
    } else if ctx.physical_dns_blocked {
        (
            "Safe".to_string(),
            "物理口 53/853 已强阻断，全部域名解析收口至代理隧道 DNS。".to_string(),
        )
    } else if dns_ip.is_some() {
        (
            "Warning".to_string(),
            "当前未开启内核隔离，物理口 DNS 未强制锁闭。".to_string(),
        )
    } else {
        (
            "Unknown".to_string(),
            "DNS 出口回显接口暂不可达。".to_string(),
        )
    };

    DnsLeakReport {
        status,
        physical_dns_blocked: ctx.physical_dns_blocked,
        dropped_dns_packets: ctx.dropped_outbound_packets,
        dns_exit_ip: dns_ip,
        dns_exit_isp: dns_isp,
        dns_exit_country: dns_country,
        summary,
    }
}

async fn probe_service(name: &str, url: &str) -> ServiceCheckItem {
    let resp = run_curl(url, false, true, false, 4).await;
    let verdict = match resp.http_code {
        Some(200..=399) => "可直达",
        Some(401 | 405) => "API 可直达",
        Some(403) => "CF 质询 / 风控拦截",
        Some(451) => "地区受限 (451)",
        Some(429) => "请求限流 (429)",
        Some(code) => {
            return ServiceCheckItem {
                name: name.into(),
                url: url.into(),
                reachable: code < 500,
                status_code: Some(code),
                latency_ms: resp.latency_ms,
                verdict: format!("HTTP {code}"),
            };
        }
        None => "不可达 / 超时",
    };
    ServiceCheckItem {
        name: name.into(),
        url: url.into(),
        reachable: resp
            .http_code
            .is_some_and(|c| (200..450).contains(&c) && c != 403),
        status_code: resp.http_code,
        latency_ms: resp.latency_ms,
        verdict: verdict.into(),
    }
}

/// 当命令行 `curl.exe`（Windows Schannel 非浏览器 TLS 指纹）收到 `claude.ai` 的 `HTTP 403` 防脚本拦截时，
/// 交叉核验 `claude.ai` 边缘回显、`api.anthropic.com` 直达状态及原生住宅 0 风险属性，区分「仅防命令行爬虫（真实浏览器可用）」与「机房/脏 IP 风控拦截」。
fn reconcile_claude_web_bot_guard(
    mut svc_claude: ServiceCheckItem,
    claude_trace_ok: bool,
    anthropic_api_ok: bool,
    attrs: &IpAttributes,
    flags: &IpSecurityFlags,
) -> ServiceCheckItem {
    let clean_residential = attrs.claude_supported_region == Some(true)
        && matches!(attrs.ip_type, IpTypeKind::Residential | IpTypeKind::Mobile)
        && flags.is_vpn != Some(true)
        && flags.is_proxy != Some(true)
        && flags.is_tor != Some(true)
        && flags.is_abuser != Some(true);

    if svc_claude.status_code == Some(403)
        && claude_trace_ok
        && anthropic_api_ok
        && clean_residential
    {
        svc_claude.reachable = true;
        svc_claude.verdict = "浏览器可直达".into();
    }
    svc_claude
}

/// Run the full ip.net.coffee/claude-equivalent diagnostic suite strictly from Rust.
pub async fn run_home_diagnostics(ctx: DiagnosticsContext) -> HomeDiagnosticsReport {
    let (
        mut direct_cn_exit,
        mut cloudflare_exit,
        mut claude_exit,
        ipv6,
        raw_svc_claude,
        svc_anthropic,
        svc_chatgpt,
        svc_github,
        svc_cf,
    ) = tokio::join!(
        probe_cn_direct_exit(),
        probe_cf_trace_exit(
            "Cloudflare 出口 IP",
            "https://www.cloudflare.com/cdn-cgi/trace"
        ),
        probe_cf_trace_exit("Claude AI 出口 IP", "https://claude.ai/cdn-cgi/trace"),
        probe_ipv6(ctx.kernel_ipv6_blocked),
        probe_service("claude.ai", "https://claude.ai/"),
        probe_service("api.anthropic.com", "https://api.anthropic.com/v1/messages"),
        probe_service("chatgpt.com", "https://chatgpt.com/"),
        probe_service("github.com", "https://github.com/"),
        probe_service("cloudflare.com", "https://www.cloudflare.com/"),
    );

    let primary_ip = claude_exit
        .ip
        .clone()
        .or_else(|| cloudflare_exit.ip.clone())
        .or_else(|| direct_cn_exit.ip.clone());

    if let Some(ref p_ip) = primary_ip {
        claude_exit.matches_primary = claude_exit.ip.as_deref() == Some(p_ip.as_str());
        cloudflare_exit.matches_primary = cloudflare_exit.ip.as_deref() == Some(p_ip.as_str());
        direct_cn_exit.matches_primary = direct_cn_exit.ip.as_deref() == Some(p_ip.as_str());
    }

    let (ip_attributes, security_flags) = match primary_ip.as_deref() {
        Some(ip) => lookup_ip_intel(ip).await,
        None => (IpAttributes::default(), IpSecurityFlags::default()),
    };

    let svc_claude = reconcile_claude_web_bot_guard(
        raw_svc_claude,
        claude_exit.reachable,
        svc_anthropic.reachable,
        &ip_attributes,
        &security_flags,
    );

    // Detect split-routing leak: domestic/direct check returned a different IP from Claude/CF exit!
    let split_leak_detected = match (&direct_cn_exit.ip, &primary_ip) {
        (Some(cn_ip), Some(p_ip)) => cn_ip != p_ip,
        _ => false,
    };
    if split_leak_detected {
        direct_cn_exit.note = "告警：该出口与海外代理出口不一致，存在分流直连风险！".into();
    } else if direct_cn_exit.ip.is_some() {
        direct_cn_exit.note = "与代理出口完全一致，无国内直连分流泄漏".into();
    }

    let dns_leak = probe_dns_leak(&ctx, ip_attributes.country_code.as_deref()).await;
    let webrtc_udp = WebRtcUdpReport {
        status: if ctx.isolation_active && ctx.guard_confirmed {
            "Safe".into()
        } else {
            "Warning".into()
        },
        kernel_udp_blocked: ctx.isolation_active && ctx.guard_confirmed,
        udp_exit_ip: None,
        summary: if ctx.isolation_active && ctx.guard_confirmed {
            "内核防火墙与隔离 TUN 隧道已对非代理 UDP 强制 Fail-Closed 阻断，防 WebRTC 真实 IP 泄漏。".into()
        } else {
            "当前未处于严格隔离态，浏览器 WebRTC UDP 可能暴露本地网卡候选地址。".into()
        },
    };

    let services = vec![svc_claude, svc_anthropic, svc_chatgpt, svc_github, svc_cf];
    let score = compute_composite_score(&ScoreInput {
        isolation_active: ctx.isolation_active,
        guard_confirmed: ctx.guard_confirmed,
        split_leak_detected,
        ipv6: &ipv6,
        ip_attributes: &ip_attributes,
        security_flags: &security_flags,
        dns_leak: &dns_leak,
        webrtc_udp: &webrtc_udp,
        services: &services,
        client_timezone: ctx.client_timezone.as_deref(),
        client_language: ctx.client_language.as_deref(),
    });

    let checked_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    HomeDiagnosticsReport {
        checked_at_unix,
        isolation_active: ctx.isolation_active,
        ipv6,
        direct_cn_exit,
        cloudflare_exit,
        claude_exit,
        split_leak_detected,
        ip_attributes,
        security_flags,
        services,
        dns_leak,
        webrtc_udp,
        score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_single_trip_application_rtt_excluding_cold_multihop_tls_handshake() {
        // 模拟本地 TUN TCP 1ms，双跳住宅建连 + TLS 握手 680ms，HTTP 请求至首字节 914ms -> 真实 1-RTT = 234ms
        let rtt = compute_effective_rtt_ms(0.001, 0.680, 0.914, 0.915);
        assert_eq!(rtt, Some(234));

        // 兜底无 TLS 明文探测
        let plain = compute_effective_rtt_ms(0.050, 0.0, 0.210, 0.215);
        assert_eq!(plain, Some(160));
    }

    #[test]
    fn distinguishes_curl_tls_bot_guard_on_clean_residential_from_datacenter_risk() {
        let base_item = ServiceCheckItem {
            name: "claude.ai".into(),
            url: "https://claude.ai/".into(),
            reachable: false,
            status_code: Some(403),
            latency_ms: Some(185),
            verdict: "CF 质询 / 风控拦截".into(),
        };
        let clean_attrs = IpAttributes {
            ip: Some("198.51.100.56".into()),
            country_code: Some("US".into()),
            claude_supported_region: Some(true),
            ip_type: IpTypeKind::Residential,
            ..IpAttributes::default()
        };
        let clean_flags = IpSecurityFlags {
            is_vpn: Some(false),
            is_proxy: Some(false),
            is_tor: Some(false),
            is_abuser: Some(false),
            abuse_score: Some(0),
            ..IpSecurityFlags::default()
        };

        let reconciled = reconcile_claude_web_bot_guard(
            base_item.clone(),
            true,
            true,
            &clean_attrs,
            &clean_flags,
        );
        assert!(reconciled.reachable);
        assert_eq!(reconciled.verdict, "浏览器可直达");

        // 机房 IP 收到 403 时必须继续保留风控告警，不予豁免
        let dc_attrs = IpAttributes {
            ip_type: IpTypeKind::Datacenter,
            ..clean_attrs
        };
        let dc_res = reconcile_claude_web_bot_guard(base_item, true, true, &dc_attrs, &clean_flags);
        assert!(!dc_res.reachable);
        assert_eq!(dc_res.verdict, "CF 质询 / 风控拦截");
    }
}
