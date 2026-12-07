use guard_protocol::{
    CompositeScore, DnsLeakReport, IpAttributes, IpSecurityFlags, IpTypeKind, Ipv6CheckReport,
    ScoreDimension, ServiceCheckItem, WebRtcUdpReport,
};

/// Official Anthropic Claude unsupported/restricted ISO-3166-1 alpha-2 country codes.
const CLAUDE_UNSUPPORTED_COUNTRIES: &[&str] = &[
    "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "AF", "SD", "SS", "VE", "YE", "MM",
];

pub fn is_claude_supported_country(code: &str) -> bool {
    let upper = code.trim().to_ascii_uppercase();
    if upper.len() != 2 {
        return false;
    }
    !CLAUDE_UNSUPPORTED_COUNTRIES.contains(&upper.as_str())
}

pub struct ScoreInput<'a> {
    pub isolation_active: bool,
    pub guard_confirmed: bool,
    pub split_leak_detected: bool,
    pub ipv6: &'a Ipv6CheckReport,
    pub ip_attributes: &'a IpAttributes,
    pub security_flags: &'a IpSecurityFlags,
    pub dns_leak: &'a DnsLeakReport,
    pub webrtc_udp: &'a WebRtcUdpReport,
    pub services: &'a [ServiceCheckItem],
    pub client_timezone: Option<&'a str>,
    pub client_language: Option<&'a str>,
}

fn lang_matches_country(lang: &str, country_code: &str) -> bool {
    let l = lang.trim().to_ascii_lowercase();
    let cc = country_code.trim().to_ascii_uppercase();
    if cc == "CN" || cc == "HK" || cc == "MO" || cc == "TW" {
        return l.starts_with("zh");
    }
    if matches!(cc.as_str(), "US" | "GB" | "CA" | "AU" | "NZ" | "IE" | "SG") {
        return l.starts_with("en");
    }
    if cc == "JP" {
        return l.starts_with("ja") || l.starts_with("en");
    }
    if cc == "KR" {
        return l.starts_with("ko") || l.starts_with("en");
    }
    if matches!(cc.as_str(), "DE" | "AT" | "CH") {
        return l.starts_with("de") || l.starts_with("en");
    }
    if cc == "FR" {
        return l.starts_with("fr") || l.starts_with("en");
    }
    // English is broadly acceptable across non-CN international regions.
    l.starts_with("en")
}

/// Deterministic, transparent 0–100 composite environment & privacy score.
pub fn compute_composite_score(input: &ScoreInput<'_>) -> CompositeScore {
    let mut recommendations = Vec::new();

    // 1. Kernel Isolation & Zero-Leak (25 pts)
    let d1_score: u8 = if !input.isolation_active {
        recommendations
            .push("当前尚未开启内核严格隔离，建议点击「启动严格隔离」堵死物理直连口。".into());
        0
    } else {
        let mut pts = 0u8;
        if input.guard_confirmed {
            pts += 10;
        }
        if !input.split_leak_detected {
            pts += 8;
        } else {
            recommendations.push(
                "检测到物理直连分流泄漏（国内/直连出口与代理出口不一致），请检查路由表并重启隔离。"
                    .into(),
            );
        }
        if !input.ipv6.exposed {
            pts += 7;
        } else {
            recommendations.push(
                "检测到公网 IPv6 暴露，建议保持内核 IPv6 阻断开启，避免 Claude/AI 触发风控。"
                    .into(),
            );
        }
        pts
    };
    let d1 = ScoreDimension {
        key: "isolation".into(),
        label: "内核隔离与零泄漏".into(),
        score: d1_score,
        max_score: 25,
        status: if d1_score >= 22 {
            "good"
        } else if d1_score >= 12 {
            "warn"
        } else {
            "bad"
        }
        .into(),
        detail: if !input.isolation_active {
            "正常网络模式（未启用内核隔离）".into()
        } else if input.split_leak_detected {
            "发现多出口分流泄漏！".into()
        } else if input.ipv6.exposed {
            "防火墙已激活，但存在 IPv6 暴露".into()
        } else {
            "Fail-Closed 防火墙已确认，多出口收敛且无 IPv6 泄漏".into()
        },
    };

    // 2. Exit IP Purity & Type (25 pts)
    let base_ip_pts: i16 = match input.ip_attributes.ip_type {
        IpTypeKind::Residential => 25,
        IpTypeKind::Mobile => 23,
        IpTypeKind::Business => 16,
        IpTypeKind::Datacenter => {
            recommendations.push("当前出口为机房 IDC IP，AI 平台风控较严，建议切换至住宅 ISP 节点（支持 2 跳链式）。".into());
            8
        }
        IpTypeKind::Unknown => 12,
    };
    let mut penalty: i16 = 0;
    if input.security_flags.is_vpn == Some(true) || input.security_flags.is_proxy == Some(true) {
        penalty += 6;
    }
    if input.security_flags.is_crawler == Some(true) {
        penalty += 4;
    }
    if input.security_flags.is_abuser == Some(true)
        || input.security_flags.abuse_score.unwrap_or(0) >= 40
    {
        penalty += 10;
        recommendations
            .push("出口 IP 存在历史滥用记录，极易触发验证或封号，建议更换更纯净节点。".into());
    }
    if input.security_flags.is_tor == Some(true) {
        penalty += 15;
        recommendations.push("当前出口被识别为 Tor 节点，Claude/AI 基本不可用。".into());
    }
    let d2_score = (base_ip_pts - penalty).clamp(0, 25) as u8;
    let ip_type_label = match input.ip_attributes.ip_type {
        IpTypeKind::Residential => "原生住宅 ISP",
        IpTypeKind::Mobile => "移动蜂窝 IP",
        IpTypeKind::Business => "商业宽带",
        IpTypeKind::Datacenter => "机房 IDC",
        IpTypeKind::Unknown => "属性待确认",
    };
    let d2 = ScoreDimension {
        key: "ip_purity".into(),
        label: "出口 IP 纯净度".into(),
        score: d2_score,
        max_score: 25,
        status: if d2_score >= 20 {
            "good"
        } else if d2_score >= 12 {
            "warn"
        } else {
            "bad"
        }
        .into(),
        detail: if penalty == 0 {
            format!("{ip_type_label} · 5 项风控标记全绿")
        } else {
            format!("{ip_type_label} · 风险扣减 {penalty} 分")
        },
    };

    // 3. DNS & WebRTC/UDP Zero-Leak (20 pts)
    let dns_pts: u8 = match input.dns_leak.status.as_str() {
        "Safe" => 12,
        "Warning" | "Unknown" => {
            if input.dns_leak.physical_dns_blocked {
                9
            } else {
                5
            }
        }
        _ => {
            recommendations
                .push("检测到 DNS 出口疑似回落本地宽带，请确认物理口 53/853 强阻断已生效。".into());
            0
        }
    };
    let udp_pts: u8 = match input.webrtc_udp.status.as_str() {
        "Safe" => 8,
        "Warning" => 4,
        _ => {
            recommendations
                .push("检测到 UDP / WebRTC 暴露风险，建议开启严格隔离阻断非代理 UDP。".into());
            0
        }
    };
    let d3_score = dns_pts + udp_pts;
    let d3 = ScoreDimension {
        key: "dns_webrtc".into(),
        label: "DNS 与 WebRTC 防泄漏".into(),
        score: d3_score,
        max_score: 20,
        status: if d3_score >= 17 {
            "good"
        } else if d3_score >= 10 {
            "warn"
        } else {
            "bad"
        }
        .into(),
        detail: format!(
            "DNS: {} · UDP/WebRTC: {}",
            input.dns_leak.status, input.webrtc_udp.status
        ),
    };

    // 4. AI Region Support & Target Availability (15 pts)
    let region_pts: u8 = match input.ip_attributes.claude_supported_region {
        Some(true) => 8,
        Some(false) => {
            recommendations.push(
                "当前出口地区不在 Claude 官方支持列表内，请切换美/日/欧/新等支持地区节点。".into(),
            );
            0
        }
        None => 4,
    };
    let claude_ok = input
        .services
        .iter()
        .filter(|s| s.name.contains("claude") || s.name.contains("anthropic"))
        .all(|s| s.reachable && s.status_code != Some(451));
    let any_claude = input
        .services
        .iter()
        .any(|s| s.name.contains("claude") || s.name.contains("anthropic"));
    let svc_pts: u8 = if any_claude && claude_ok {
        7
    } else if input.services.iter().any(|s| s.reachable) {
        3
    } else {
        0
    };
    let d4_score = region_pts + svc_pts;
    let d4 = ScoreDimension {
        key: "ai_availability".into(),
        label: "AI 地区与服务可用性".into(),
        score: d4_score,
        max_score: 15,
        status: if d4_score >= 13 {
            "good"
        } else if d4_score >= 8 {
            "warn"
        } else {
            "bad"
        }
        .into(),
        detail: match input.ip_attributes.claude_supported_region {
            Some(true) if claude_ok => "支持地区 · Claude/Anthropic 可达".into(),
            Some(true) => "支持地区 · 目标探测部分受限".into(),
            Some(false) => "非 Claude 支持地区".into(),
            None => "地区属性待核验".into(),
        },
    };

    // 5. Environment Consistency: Timezone & Language (10 pts)
    let tz_match = match (
        input.client_timezone,
        input.ip_attributes.timezone.as_deref(),
    ) {
        (Some(local_tz), Some(ip_tz)) => local_tz.eq_ignore_ascii_case(ip_tz),
        _ => false,
    };
    let tz_pts: u8 = if input.ip_attributes.timezone.is_none() || input.client_timezone.is_none() {
        5
    } else if tz_match {
        7
    } else {
        if let (Some(l), Some(r)) = (
            input.client_timezone,
            input.ip_attributes.timezone.as_deref(),
        ) {
            recommendations.push(format!(
                "本机时区 ({l}) 与出口 IP 时区 ({r}) 不一致，高风控场景建议对齐浏览器/系统时区。"
            ));
        }
        2
    };
    let lang_pts: u8 = match (
        input.client_language,
        input.ip_attributes.country_code.as_deref(),
    ) {
        (Some(lang), Some(cc)) if lang_matches_country(lang, cc) => 3,
        (Some(_), Some(_)) => 1,
        _ => 2,
    };
    let d5_score = tz_pts + lang_pts;
    let d5 = ScoreDimension {
        key: "env_consistency".into(),
        label: "时区与语言一致性".into(),
        score: d5_score,
        max_score: 10,
        status: if d5_score >= 8 {
            "good"
        } else if d5_score >= 5 {
            "warn"
        } else {
            "bad"
        }
        .into(),
        detail: match (
            input.client_timezone,
            input.ip_attributes.timezone.as_deref(),
        ) {
            (Some(l), Some(r)) if l.eq_ignore_ascii_case(r) => format!("时区一致 ({r})"),
            (Some(l), Some(r)) => format!("时区偏差：本机 {l} ≠ 出口 {r}"),
            _ => "等待前端上报本地时区".into(),
        },
    };

    // 6. Link Latency & Stability (5 pts)
    let rtts: Vec<u64> = input.services.iter().filter_map(|s| s.latency_ms).collect();
    let avg_rtt = if rtts.is_empty() {
        None
    } else {
        Some(rtts.iter().sum::<u64>() / rtts.len() as u64)
    };
    let d6_score: u8 = match avg_rtt {
        Some(ms) if ms <= 320 => 5,
        Some(ms) if ms <= 500 => 4,
        Some(ms) if ms <= 750 => 3,
        Some(ms) if ms <= 1100 => 2,
        Some(_) => 1,
        None => 0,
    };
    let d6 = ScoreDimension {
        key: "latency".into(),
        label: "链路延迟稳定性".into(),
        score: d6_score,
        max_score: 5,
        status: if d6_score >= 4 {
            "good"
        } else if d6_score >= 2 {
            "warn"
        } else {
            "bad"
        }
        .into(),
        detail: avg_rtt
            .map(|ms| format!("平均目标 RTT {ms} ms"))
            .unwrap_or_else(|| "暂无可用延迟样本".into()),
    };

    let raw_total = d1_score + d2_score + d3_score + d4_score + d5_score + d6_score;
    let mut capped_reason = None;
    let total = if input.isolation_active
        && (input.split_leak_detected || input.dns_leak.status == "Leaked")
    {
        capped_reason =
            Some("熔断警戒：隔离态检测到分流直连或 DNS 泄漏，评分强制封顶 45 分".into());
        raw_total.min(45)
    } else {
        raw_total.min(100)
    };

    let (grade, tier) = if total >= 90 {
        ("极佳 · 可信住宅隔离", "excellent")
    } else if total >= 75 {
        ("良好 · 可稳定使用", "good")
    } else if total >= 50 {
        ("一般 · 存在风控隐患", "fair")
    } else {
        ("高危 · 存在泄漏或高风控", "danger")
    };

    CompositeScore {
        total,
        grade: grade.into(),
        tier: tier.into(),
        capped_reason,
        dimensions: vec![d1, d2, d3, d4, d5, d6],
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_clean_inputs() -> (
        Ipv6CheckReport,
        IpAttributes,
        IpSecurityFlags,
        DnsLeakReport,
        WebRtcUdpReport,
        Vec<ServiceCheckItem>,
    ) {
        (
            Ipv6CheckReport {
                exposed: false,
                ipv6_address: None,
                kernel_ipv6_blocked: true,
                warning: None,
            },
            IpAttributes {
                ip: Some("198.51.100.56".into()),
                country_code: Some("US".into()),
                country_name: Some("United States".into()),
                city: Some("Los Angeles".into()),
                timezone: Some("America/Los_Angeles".into()),
                ip_type: IpTypeKind::Residential,
                asn: Some("AS7922".into()),
                isp: Some("Comcast Cable Communications".into()),
                claude_supported_region: Some(true),
                source_provider: "ipapi.is".into(),
            },
            IpSecurityFlags {
                is_vpn: Some(false),
                is_proxy: Some(false),
                is_tor: Some(false),
                is_crawler: Some(false),
                is_abuser: Some(false),
                abuse_score: Some(0),
            },
            DnsLeakReport {
                status: "Safe".into(),
                physical_dns_blocked: true,
                dropped_dns_packets: 12,
                dns_exit_ip: Some("172.71.94.12".into()),
                dns_exit_isp: Some("Cloudflare".into()),
                dns_exit_country: Some("US".into()),
                summary: "隧道 DNS 收口，无泄漏".into(),
            },
            WebRtcUdpReport {
                status: "Safe".into(),
                kernel_udp_blocked: true,
                udp_exit_ip: None,
                summary: "非代理 UDP 已阻断".into(),
            },
            vec![
                ServiceCheckItem {
                    name: "claude.ai".into(),
                    url: "https://claude.ai/login".into(),
                    reachable: true,
                    status_code: Some(200),
                    latency_ms: Some(182),
                    verdict: "可直达".into(),
                },
                ServiceCheckItem {
                    name: "anthropic.com".into(),
                    url: "https://www.anthropic.com/".into(),
                    reachable: true,
                    status_code: Some(200),
                    latency_ms: Some(168),
                    verdict: "可直达".into(),
                },
            ],
        )
    }

    #[test]
    fn clean_residential_isolated_environment_scores_100() {
        let (ipv6, attrs, flags, dns, udp, svcs) = sample_clean_inputs();
        let score = compute_composite_score(&ScoreInput {
            isolation_active: true,
            guard_confirmed: true,
            split_leak_detected: false,
            ipv6: &ipv6,
            ip_attributes: &attrs,
            security_flags: &flags,
            dns_leak: &dns,
            webrtc_udp: &udp,
            services: &svcs,
            client_timezone: Some("America/Los_Angeles"),
            client_language: Some("en-US"),
        });
        assert_eq!(score.total, 100);
        assert_eq!(score.tier, "excellent");
        assert!(score.capped_reason.is_none());
    }

    #[test]
    fn active_split_leak_triggers_45_point_circuit_breaker_cap() {
        let (ipv6, attrs, flags, dns, udp, svcs) = sample_clean_inputs();
        let score = compute_composite_score(&ScoreInput {
            isolation_active: true,
            guard_confirmed: true,
            split_leak_detected: true,
            ipv6: &ipv6,
            ip_attributes: &attrs,
            security_flags: &flags,
            dns_leak: &dns,
            webrtc_udp: &udp,
            services: &svcs,
            client_timezone: Some("America/Los_Angeles"),
            client_language: Some("en-US"),
        });
        assert!(score.total <= 45);
        assert_eq!(score.tier, "danger");
        assert!(score.capped_reason.is_some());
    }

    #[test]
    fn claude_region_support_excludes_restricted_codes() {
        assert!(is_claude_supported_country("US"));
        assert!(is_claude_supported_country("JP"));
        assert!(is_claude_supported_country("SG"));
        assert!(!is_claude_supported_country("CN"));
        assert!(!is_claude_supported_country("HK"));
        assert!(!is_claude_supported_country("RU"));
    }
}
