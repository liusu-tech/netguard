//! Strongly-typed IPC protocol shared across UI host, CLI, daemon, and engine.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const DEFAULT_TUN_NAME: &str = "ng0";
pub const DEFAULT_MACOS_TUN_NAME: &str = "utun99";
pub const DEFAULT_DNS_LISTEN_IPV4: &str = "127.77.0.1";
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Normal,
    Prepared,
    Armed,
    Activating,
    Active,
    Rotating,
    Disabling,
    Faulted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardState {
    Inactive,
    Confirmed,
    Unconfirmed,
    Tampered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureState {
    Stopped,
    Starting,
    TunReady,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CaptureMode {
    /// NetGuard owns TUN + DNS and forwards to local authenticated SOCKS5.
    #[default]
    UnifiedTunSocks5,
    /// Proxy engine (e.g. Mihomo/sing-box) owns its native TUN interface.
    NativeTun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EngineKind {
    Xray,
    V2Ray,
    Mihomo,
    SingBox,
    CustomBinary,
}

impl EngineKind {
    pub fn access_tier(self) -> AccessTier {
        match self {
            Self::Xray | Self::V2Ray | Self::Mihomo | Self::SingBox => AccessTier::Level1Managed,
            Self::CustomBinary => AccessTier::Level2CustomSandbox,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::V2Ray => "v2ray",
            Self::Mihomo => "mihomo",
            Self::SingBox => "sing-box",
            Self::CustomBinary => "custom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessTier {
    Level1Managed,
    Level2CustomSandbox,
    Level3ExternalCompat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilitySupport {
    Verified,
    BestEffort,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityMatrix {
    pub platform: String,
    pub runtime_block: CapabilitySupport,
    pub crash_fail_closed: CapabilitySupport,
    pub boot_pre_login: CapabilitySupport,
    pub lan_remote_preserve: CapabilitySupport,
    pub hot_engine_switch: CapabilitySupport,
    pub container_isolation: CapabilitySupport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidInput,
    VersionConflict,
    InvalidTransition,
    PlanExpired,
    ConflictDetected,
    CoreValidationFailed,
    BinaryIntegrityFailed,
    FirewallApplyFailed,
    RouteApplyFailed,
    DnsApplyFailed,
    CoreStartFailed,
    ProxyUnreachable,
    RestoreFailed,
    TamperDetected,
    Unauthorized,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedEndpoint {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: TransportProto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedNodeSummary {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub transport: String,
    pub pinned_ip: String,
    pub port: u16,
    pub sni: String,
    pub tls_verified: bool,
    #[serde(default = "default_hop_count")]
    pub hop_count: u8,
    #[serde(default)]
    pub chain_entry_ip: Option<String>,
    #[serde(default)]
    pub chain_entry_name: Option<String>,
}

fn default_hop_count() -> u8 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalClientKind {
    ClashVergeRev,
    MihomoParty,
    ClashNyanpasu,
    FlClash,
    ClashXMeta,
    V2RayN,
    Nekoray,
    Hiddify,
}

impl ExternalClientKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClashVergeRev => "Clash Verge Rev",
            Self::MihomoParty => "Mihomo Party",
            Self::ClashNyanpasu => "Clash Nyanpasu",
            Self::FlClash => "FlClash",
            Self::ClashXMeta => "ClashX Meta",
            Self::V2RayN => "v2rayN",
            Self::Nekoray => "Nekoray / Nekobox",
            Self::Hiddify => "Hiddify",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalHandoverSpec {
    pub client_kind: ExternalClientKind,
    /// Must strictly be a loopback socket address (e.g. `127.0.0.1:9097`).
    #[serde(default)]
    pub controller_addr: Option<String>,
    #[serde(default)]
    pub controller_secret: Option<String>,
    #[serde(default = "default_true")]
    pub restore_on_disable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredNodeItem {
    pub index: usize,
    pub name: String,
    pub protocol: String,
    pub is_active: bool,
    pub latency_ms: Option<u32>,
    pub hop_count: u8,
    pub supported: bool,
    pub reject_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredClient {
    pub client_id: String,
    pub client_kind: ExternalClientKind,
    pub display_name: String,
    pub config_path: String,
    pub local_socks_port: Option<u16>,
    pub tun_currently_enabled: bool,
    pub can_auto_handover: bool,
    pub active_node_name: Option<String>,
    pub nodes: Vec<DiscoveredNodeItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineInfo {
    pub kind: EngineKind,
    pub tier: AccessTier,
    pub binary_path: String,
    pub version: String,
    pub available: bool,
    pub capture_mode: CaptureMode,
    pub sha256_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyProbeResult {
    pub state: ProbeState,
    pub latency_ms: Option<u32>,
    pub active_node_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeState {
    Unknown,
    Reachable,
    Unreachable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallCounters {
    pub allowed_dialer_packets: u64,
    pub allowed_lan_reply_packets: u64,
    pub dropped_outbound_packets: u64,
    pub dropped_forward_packets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LanAccessMode {
    /// Strictest: only inbound established reply packets on configured remote ports from on-link LAN.
    #[default]
    InboundRemoteOnly,
    /// Inbound remote ports + explicit allowlist of other LAN hosts/CIDRs & ports (NAS, dev PCs, etc.).
    AllowListedPeers,
    /// Allow full directly-connected RFC1918 LAN subnet communication while keeping router DNS (53/853) blocked.
    AllowLocalSubnet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LanDirection {
    InboundReply,
    Outbound,
    Bidirectional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LanProto {
    #[default]
    Tcp,
    Udp,
    TcpAndUdp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LanPortSpec {
    #[default]
    Any,
    Ports {
        ports: Vec<u16>,
    },
    Range {
        start: u16,
        end: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LanExclusionRule {
    pub id: String,
    pub label: String,
    /// Single private IPv4 (e.g. `192.168.1.88` or `192.168.1.88/32`) or private RFC1918 CIDR.
    pub target_cidr: String,
    pub direction: LanDirection,
    #[serde(default)]
    pub proto: LanProto,
    #[serde(default)]
    pub ports: LanPortSpec,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LanPolicy {
    #[serde(default)]
    pub mode: LanAccessMode,
    #[serde(default)]
    pub inbound_remote_ports: Vec<u16>,
    #[serde(default)]
    pub custom_rules: Vec<LanExclusionRule>,
    /// Keep UDP/TCP 53 & TCP 853 blocked on physical uplinks even for allowed LAN peers (prevents router DNS leaks).
    #[serde(default = "default_true")]
    pub block_lan_dns: bool,
    /// Allow ICMP echo ping to allowed LAN hosts/subnets.
    #[serde(default)]
    pub allow_lan_icmp: bool,
}

impl Default for LanPolicy {
    fn default() -> Self {
        Self {
            mode: LanAccessMode::AllowListedPeers,
            inbound_remote_ports: if cfg!(target_os = "windows") {
                vec![3389, 22]
            } else if cfg!(target_os = "macos") {
                vec![22, 5900]
            } else {
                vec![22, 3389, 3390]
            },
            custom_rules: Vec::new(),
            block_lan_dns: true,
            allow_lan_icmp: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSessionWarning {
    pub peer_ip: String,
    pub local_port: u16,
    pub covered_by_lan_allowlist: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub phase: Phase,
    pub guard_state: GuardState,
    pub capture_state: CaptureState,
    pub capture_mode: CaptureMode,
    pub active_engine: EngineKind,
    pub access_tier: AccessTier,
    pub proxy_probe: ProxyProbeResult,
    pub uptime_seconds: Option<u64>,
    pub policy_version: u64,
    pub active_operation_id: Option<String>,
    pub lan_remote_cidrs: Vec<String>,
    pub lan_policy: LanPolicy,
    pub remote_session_warnings: Vec<RemoteSessionWarning>,
    pub firewall_counters: FirewallCounters,
    pub capabilities: CapabilityMatrix,
    pub error_code: Option<ErrorCode>,
    pub message: Option<String>,
    #[serde(default)]
    pub daemon_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBinarySpec {
    pub binary_path: String,
    pub sha256: String,
    pub config_path: Option<String>,
    pub args: Vec<String>,
    pub local_socks_port: u16,
    pub approved_endpoints: Vec<ApprovedEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum UplinkMode {
    AutoPhysical,
    Pinned { interfaces: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionAction {
    Proxied,
    LanDirect,
    DnsTunnel,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Active,
    Closed,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConnection {
    pub id: String,
    pub host: String,
    pub process: String,
    pub pid: Option<u32>,
    pub protocol: String,
    pub rule: String,
    pub outbound: String,
    pub outbound_kind: ConnectionAction,
    pub state: ConnectionState,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub started_at_unix: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSnapshot {
    pub total_download_bps: u64,
    pub total_upload_bps: u64,
    pub active_count: usize,
    pub closed_count: usize,
    pub blocked_count: usize,
    pub connections: Vec<LiveConnection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IpTypeKind {
    Residential,
    Business,
    Mobile,
    Datacenter,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitProbe {
    pub label: String,
    pub ip: Option<String>,
    pub location: Option<String>,
    pub latency_ms: Option<u64>,
    pub reachable: bool,
    pub matches_primary: bool,
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpAttributes {
    pub ip: Option<String>,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub ip_type: IpTypeKind,
    pub asn: Option<String>,
    pub isp: Option<String>,
    pub claude_supported_region: Option<bool>,
    pub source_provider: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpSecurityFlags {
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_crawler: Option<bool>,
    pub is_abuser: Option<bool>,
    pub abuse_score: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCheckItem {
    pub name: String,
    pub url: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub verdict: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsLeakReport {
    pub status: String,
    pub physical_dns_blocked: bool,
    pub dropped_dns_packets: u64,
    pub dns_exit_ip: Option<String>,
    pub dns_exit_isp: Option<String>,
    pub dns_exit_country: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebRtcUdpReport {
    pub status: String,
    pub kernel_udp_blocked: bool,
    pub udp_exit_ip: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6CheckReport {
    pub exposed: bool,
    pub ipv6_address: Option<String>,
    pub kernel_ipv6_blocked: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreDimension {
    pub key: String,
    pub label: String,
    pub score: u8,
    pub max_score: u8,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompositeScore {
    pub total: u8,
    pub grade: String,
    pub tier: String,
    pub capped_reason: Option<String>,
    pub dimensions: Vec<ScoreDimension>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpHistoryEntry {
    pub id: String,
    pub checked_at_unix: u64,
    pub checked_at_label: String,
    pub phase: Phase,
    pub engine: EngineKind,
    pub node_name: Option<String>,
    pub exit_ip: String,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub ip_type: IpTypeKind,
    pub score: u8,
    pub tier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeDiagnosticsReport {
    pub checked_at_unix: u64,
    pub isolation_active: bool,
    pub ipv6: Ipv6CheckReport,
    pub direct_cn_exit: ExitProbe,
    pub cloudflare_exit: ExitProbe,
    pub claude_exit: ExitProbe,
    pub split_leak_detected: bool,
    pub ip_attributes: IpAttributes,
    pub security_flags: IpSecurityFlags,
    pub services: Vec<ServiceCheckItem>,
    pub dns_leak: DnsLeakReport,
    pub webrtc_udp: WebRtcUdpReport,
    pub score: CompositeScore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonRequest {
    Status {},
    ListEngines {},
    DiscoverClients {},
    ListConnections {},
    CloseConnection {
        id: String,
    },
    CloseAllConnections {},
    Prepare {
        operation_id: String,
        engine: EngineKind,
        capture_mode: CaptureMode,
        uplink_mode: UplinkMode,
        #[serde(default)]
        lan_remote_ports: Option<Vec<u16>>,
        #[serde(default)]
        lan_policy: Option<LanPolicy>,
        #[serde(default)]
        handover: Option<ExternalHandoverSpec>,
        /// Structured sanitized config JSON handled by guard-policy on daemon side.
        profile_json: String,
    },
    UpdateLanPolicy {
        operation_id: String,
        expected_version: u64,
        lan_policy: LanPolicy,
    },
    Arm {
        operation_id: String,
        plan_id: String,
        expected_version: u64,
    },
    Activate {
        operation_id: String,
        plan_id: String,
        expected_version: u64,
    },
    RotateOrSwitch {
        operation_id: String,
        expected_version: u64,
        engine: EngineKind,
        capture_mode: CaptureMode,
        profile_json: String,
    },
    BeginDisable {
        operation_id: String,
        expected_version: u64,
    },
    FinishDisable {
        operation_id: String,
        expected_version: u64,
    },
    EmergencyDisable {
        operation_id: String,
    },
    RefreshLan {},
    HealthCheck {},
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonResponse {
    Prepared {
        plan_id: String,
        policy_version: u64,
        expires_in_seconds: u64,
        remote_session_warnings: Vec<RemoteSessionWarning>,
        sanitized_nodes: Vec<SanitizedNodeSummary>,
    },
    Status(StatusSnapshot),
    /// 注意：`#[serde(tag = "kind")]` 内联标签枚举要求所有变体均序列化为 JSON Object，
    /// 绝不可使用 `Engines(Vec<...>)` / `Clients(Vec<...>)` 元组变体（否则 serde_json 必然报错）。
    Engines {
        engines: Vec<EngineInfo>,
    },
    Clients {
        clients: Vec<DiscoveredClient>,
    },
    Connections(ConnectionsSnapshot),
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_in_requests_are_rejected() {
        let raw = r#"{"op":"status","injected":"boom"}"#;
        let parsed: Result<DaemonRequest, _> = serde_json::from_str(raw);
        assert!(parsed.is_err());
    }

    #[test]
    fn roundtrip_status_request() {
        let req = DaemonRequest::Arm {
            operation_id: "op-1".into(),
            plan_id: "plan-1".into(),
            expected_version: 2,
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: DaemonRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn roundtrip_all_daemon_response_variants() {
        let samples = vec![
            DaemonResponse::Engines {
                engines: vec![EngineInfo {
                    kind: EngineKind::Xray,
                    tier: AccessTier::Level1Managed,
                    binary_path: r"C:\Program Files\NetGuard\engines\xray.exe".into(),
                    version: "Xray 1.8.0".into(),
                    available: true,
                    capture_mode: CaptureMode::UnifiedTunSocks5,
                    sha256_prefix: Some("abcdef123456".into()),
                }],
            },
            DaemonResponse::Clients {
                clients: vec![DiscoveredClient {
                    client_id: "clash:1".into(),
                    client_kind: ExternalClientKind::ClashVergeRev,
                    display_name: "Clash Verge Rev".into(),
                    config_path: r"C:\Users\Alice\AppData\Roaming\clash-verge.yaml".into(),
                    local_socks_port: Some(7897),
                    tun_currently_enabled: false,
                    can_auto_handover: true,
                    active_node_name: Some("US-1".into()),
                    nodes: vec![],
                }],
            },
            DaemonResponse::Connections(ConnectionsSnapshot::default()),
            DaemonResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "测试错误".into(),
            },
        ];
        for resp in samples {
            let encoded =
                serde_json::to_string(&resp).expect("所有 DaemonResponse 变体必须可序列化为 JSON");
            let decoded: DaemonResponse =
                serde_json::from_str(&encoded).expect("必须可无损反序列化");
            assert_eq!(resp, decoded);
        }
    }
}
