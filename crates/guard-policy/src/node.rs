use crate::PolicyError;
use guard_protocol::{
    ApprovedEndpoint, CustomBinarySpec, SanitizedNodeSummary, TransportProto, UplinkMode,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use uuid::Uuid;

pub const MAX_NODES: usize = 8;
pub const MAX_INTERFACES: usize = 64;
pub const MAX_CHAIN_HOPS: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Vless,
    Trojan,
    Vmess,
    Shadowsocks,
    Hysteria2,
}

impl ProxyProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
        }
    }

    pub fn transport_proto(self) -> TransportProto {
        match self {
            Self::Hysteria2 => TransportProto::Udp,
            Self::Vless | Self::Trojan | Self::Vmess | Self::Shadowsocks => TransportProto::Tcp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NodeTransport {
    #[default]
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
    Udp,
}

impl NodeTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::HttpUpgrade => "httpupgrade",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
}

impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConfig")
            .field("public_key", &"<redacted>")
            .field("short_id_len", &self.short_id.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub server_name: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsOpts {
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcOpts {
    pub service_name: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum NodeAuth {
    Vless {
        uuid: String,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        encryption: Option<String>,
    },
    Trojan {
        password: String,
    },
    Vmess {
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default)]
        security: Option<String>,
    },
    Shadowsocks {
        cipher: String,
        password: String,
    },
    Hysteria2 {
        password: String,
    },
}

/// Redact all secrets in Debug formatting so logs never leak credentials.
impl fmt::Debug for NodeAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vless { flow, .. } => f
                .debug_struct("Vless")
                .field("uuid", &"<redacted>")
                .field("flow", flow)
                .finish(),
            Self::Trojan { .. } => f
                .debug_struct("Trojan")
                .field("password", &"<redacted>")
                .finish(),
            Self::Vmess {
                alter_id, security, ..
            } => f
                .debug_struct("Vmess")
                .field("uuid", &"<redacted>")
                .field("alter_id", alter_id)
                .field("security", security)
                .finish(),
            Self::Shadowsocks { cipher, .. } => f
                .debug_struct("Shadowsocks")
                .field("cipher", cipher)
                .field("password", &"<redacted>")
                .finish(),
            Self::Hysteria2 { .. } => f
                .debug_struct("Hysteria2")
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSpec {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    /// Verified public dialer IP (resolved via dual-DoH or explicitly pinned).
    pub pinned_ip: IpAddr,
    pub port: u16,
    #[serde(default)]
    pub transport: NodeTransport,
    pub tls: Option<TlsConfig>,
    pub auth: NodeAuth,
    #[serde(default)]
    pub ws_opts: Option<WsOpts>,
    #[serde(default)]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(default = "default_true")]
    pub udp: bool,
    /// Optional upstream entry hop for safe chained proxies (e.g. transit -> residential ISP landing).
    /// Only the outermost physical entry hop is ever whitelisted on the OS firewall!
    #[serde(default)]
    pub dialer_proxy: Option<Box<NodeSpec>>,
}

fn default_true() -> bool {
    true
}

impl NodeSpec {
    /// Returns the outermost physical entry hop that dials out the physical NIC.
    pub fn entry_hop(&self) -> &NodeSpec {
        let mut current = self;
        let mut steps = 0u8;
        while let Some(next) = current.dialer_proxy.as_deref() {
            current = next;
            steps += 1;
            if steps >= MAX_CHAIN_HOPS {
                break;
            }
        }
        current
    }

    pub fn hop_count(&self) -> u8 {
        let mut count = 1u8;
        let mut current = self;
        while let Some(next) = current.dialer_proxy.as_deref() {
            count = count.saturating_add(1);
            current = next;
            if count > MAX_CHAIN_HOPS + 1 {
                break;
            }
        }
        count
    }

    pub fn sanitized(&self) -> SanitizedNodeSummary {
        let hops = self.hop_count();
        let entry = self.entry_hop();
        SanitizedNodeSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            protocol: self.protocol.as_str().to_string(),
            transport: self.transport.as_str().to_string(),
            pinned_ip: self.pinned_ip.to_string(),
            port: self.port,
            sni: self
                .tls
                .as_ref()
                .map(|t| t.server_name.clone())
                .unwrap_or_default(),
            tls_verified: self.tls.is_some(),
            hop_count: hops,
            chain_entry_ip: (hops > 1).then(|| entry.pinned_ip.to_string()),
            chain_entry_name: (hops > 1).then(|| entry.name.clone()),
        }
    }

    /// Physical firewall endpoint allowlist: strictly returns ONLY the outermost entry hop!
    /// Downstream chained landing nodes traverse inside the entry hop's encrypted tunnel.
    pub fn approved_endpoint(&self) -> ApprovedEndpoint {
        let entry = self.entry_hop();
        ApprovedEndpoint {
            ip: entry.pinned_ip,
            port: entry.port,
            proto: entry.protocol.transport_proto(),
        }
    }

    pub fn validate(&self, allow_non_global_for_test: bool) -> Result<(), PolicyError> {
        self.validate_depth(allow_non_global_for_test, 1)
    }

    fn validate_depth(
        &self,
        allow_non_global_for_test: bool,
        depth: u8,
    ) -> Result<(), PolicyError> {
        if depth > MAX_CHAIN_HOPS {
            return Err(PolicyError::SecurityRejected(format!(
                "链式代理跳数超过安全上限 ({MAX_CHAIN_HOPS} 跳)"
            )));
        }
        if let Some(upstream) = &self.dialer_proxy {
            upstream.validate_depth(allow_non_global_for_test, depth + 1)?;
        }
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err(PolicyError::InvalidConfig("节点 ID 无效".into()));
        }
        if self.name.trim().is_empty() || self.name.len() > 150 {
            return Err(PolicyError::InvalidConfig("节点名称无效".into()));
        }
        if self.port == 0 {
            return Err(PolicyError::InvalidConfig("节点端口不能为 0".into()));
        }
        if !allow_non_global_for_test {
            validate_public_ip(self.pinned_ip)?;
        }

        match self.protocol {
            ProxyProtocol::Vless | ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 => {
                let tls = self.tls.as_ref().ok_or_else(|| {
                    PolicyError::SecurityRejected(format!(
                        "节点 {} 必须启用 TLS 并校验服务器证书",
                        self.id
                    ))
                })?;
                validate_hostname(&tls.server_name)?;
                if let Some(reality) = &tls.reality {
                    if reality.public_key.is_empty() || reality.public_key.len() > 128 {
                        return Err(PolicyError::InvalidConfig("Reality public_key 无效".into()));
                    }
                    if reality.short_id.len() > 64 {
                        return Err(PolicyError::InvalidConfig("Reality short_id 过长".into()));
                    }
                }
            }
            ProxyProtocol::Vmess => {
                if let Some(tls) = &self.tls {
                    validate_hostname(&tls.server_name)?;
                }
            }
            ProxyProtocol::Shadowsocks => {}
        }

        match (&self.protocol, &self.auth) {
            (ProxyProtocol::Vless, NodeAuth::Vless { uuid, flow, .. }) => {
                Uuid::parse_str(uuid)
                    .map_err(|_| PolicyError::InvalidConfig("VLESS UUID 格式无效".into()))?;
                if let Some(flow) = flow {
                    if flow.len() > 64 {
                        return Err(PolicyError::InvalidConfig("VLESS flow 字段过长".into()));
                    }
                }
            }
            (ProxyProtocol::Trojan, NodeAuth::Trojan { password }) => {
                if password.is_empty() || password.len() > 256 {
                    return Err(PolicyError::InvalidConfig("Trojan 密码无效".into()));
                }
            }
            (ProxyProtocol::Vmess, NodeAuth::Vmess { uuid, .. }) => {
                Uuid::parse_str(uuid)
                    .map_err(|_| PolicyError::InvalidConfig("VMess UUID 格式无效".into()))?;
            }
            (ProxyProtocol::Shadowsocks, NodeAuth::Shadowsocks { cipher, password }) => {
                let allowed_ciphers = [
                    "aes-128-gcm",
                    "aes-256-gcm",
                    "chacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm",
                    "2022-blake3-aes-256-gcm",
                    "2022-blake3-chacha20-poly1305",
                ];
                if !allowed_ciphers.contains(&cipher.as_str()) {
                    return Err(PolicyError::SecurityRejected(format!(
                        "不允许不安全的 Shadowsocks 加密套件: {cipher}"
                    )));
                }
                if password.is_empty() || password.len() > 256 {
                    return Err(PolicyError::InvalidConfig("Shadowsocks 密码无效".into()));
                }
            }
            (ProxyProtocol::Hysteria2, NodeAuth::Hysteria2 { password }) => {
                if password.is_empty() || password.len() > 256 {
                    return Err(PolicyError::InvalidConfig("Hysteria2 密码无效".into()));
                }
            }
            _ => {
                return Err(PolicyError::InvalidConfig(
                    "节点协议与认证凭证类型不匹配".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationProfile {
    #[serde(default)]
    pub nodes: Vec<NodeSpec>,
    #[serde(default)]
    pub custom_binary: Option<CustomBinarySpec>,
    #[serde(default = "default_uplink_mode")]
    pub uplink_mode: UplinkMode,
    #[serde(default)]
    pub bridges: Vec<String>,
    #[serde(default = "default_true")]
    pub block_ipv6: bool,
    #[serde(default)]
    pub allow_non_global_test_endpoints: bool,
}

fn default_uplink_mode() -> UplinkMode {
    UplinkMode::AutoPhysical
}

impl IsolationProfile {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.custom_binary.is_none() {
            if self.nodes.is_empty() || self.nodes.len() > MAX_NODES {
                return Err(PolicyError::InvalidConfig(format!(
                    "请选择 1–{MAX_NODES} 个代理节点"
                )));
            }
            for node in &self.nodes {
                node.validate(self.allow_non_global_test_endpoints)?;
            }
        } else if let Some(custom) = &self.custom_binary {
            if custom.approved_endpoints.is_empty() || custom.approved_endpoints.len() > 16 {
                return Err(PolicyError::InvalidConfig(
                    "自定义引擎须提供 1–16 个已核验的出站端点".into(),
                ));
            }
            if custom.local_socks_port == 0 {
                return Err(PolicyError::InvalidConfig(
                    "自定义引擎的本地 SOCKS5 端口不能为 0".into(),
                ));
            }
            if !self.allow_non_global_test_endpoints {
                for ep in &custom.approved_endpoints {
                    validate_public_ip(ep.ip)?;
                }
            }
        }

        if let UplinkMode::Pinned { interfaces } = &self.uplink_mode {
            validate_interface_list(interfaces, "物理网卡", true)?;
            let uplink_set: BTreeSet<&str> = interfaces.iter().map(String::as_str).collect();
            for br in &self.bridges {
                if uplink_set.contains(br.as_str()) {
                    return Err(PolicyError::InvalidConfig(
                        "物理网卡与容器网桥名称不可重叠".into(),
                    ));
                }
            }
        }
        validate_interface_list(&self.bridges, "容器网桥", false)?;
        Ok(())
    }

    pub fn approved_endpoints(&self) -> Vec<ApprovedEndpoint> {
        let mut set = BTreeSet::new();
        for node in &self.nodes {
            let ep = node.approved_endpoint();
            let entry = node.entry_hop();
            // Shadowsocks 开启 UDP 转发时，外层到同一已核验节点 IP:Port 同时使用 TCP 与 UDP。
            if entry.protocol == ProxyProtocol::Shadowsocks && entry.udp {
                set.insert(ApprovedEndpoint {
                    ip: ep.ip,
                    port: ep.port,
                    proto: TransportProto::Udp,
                });
            }
            set.insert(ep);
        }
        if let Some(custom) = &self.custom_binary {
            for ep in &custom.approved_endpoints {
                set.insert(ep.clone());
            }
        }
        set.into_iter().collect()
    }
}

pub fn validate_public_ipv4(ip: Ipv4Addr) -> Result<Ipv4Addr, PolicyError> {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmark_or_fake_ip = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_doc = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
    let is_reserved = octets[0] >= 240 || octets[0] == 0;

    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_cgnat
        || is_benchmark_or_fake_ip
        || is_doc
        || is_reserved
    {
        return Err(PolicyError::SecurityRejected(format!(
            "拨号地址 {ip} 必须是公网 IPv4（已排除私网、回环、保留段与 fake-IP）"
        )));
    }
    Ok(ip)
}

pub fn validate_public_ip(ip: IpAddr) -> Result<IpAddr, PolicyError> {
    match ip {
        IpAddr::V4(v4) => validate_public_ipv4(v4).map(IpAddr::V4),
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
            {
                return Err(PolicyError::SecurityRejected(format!(
                    "拨号地址 {v6} 必须是公网 IPv6"
                )));
            }
            Ok(IpAddr::V6(v6))
        }
    }
}

pub fn validate_hostname(host: &str) -> Result<(), PolicyError> {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return Err(PolicyError::InvalidConfig(format!(
            "TLS 主机名无效: {host}"
        )));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(PolicyError::InvalidConfig(format!(
                "TLS 主机名格式无效: {host}"
            )));
        }
    }
    Ok(())
}

pub fn validate_interface_name(name: &str) -> Result<(), PolicyError> {
    if name.is_empty()
        || name.len() > 15
        || name == "lo"
        || name == "lo0"
        || name == guard_protocol::DEFAULT_TUN_NAME
        || name == guard_protocol::DEFAULT_MACOS_TUN_NAME
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(PolicyError::InvalidConfig(format!(
            "网卡名称不合法: {name}"
        )));
    }
    Ok(())
}

fn validate_interface_list(
    list: &[String],
    label: &str,
    required: bool,
) -> Result<(), PolicyError> {
    if list.len() > MAX_INTERFACES || (required && list.is_empty()) {
        return Err(PolicyError::InvalidConfig(format!("{label}列表不合法")));
    }
    for name in list {
        validate_interface_name(name)?;
    }
    Ok(())
}
