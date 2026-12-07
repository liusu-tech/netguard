//! Core-agnostic Canonical Node IR, strict security validation, multi-format importers
//! (Clash YAML, V2RayN URI/Base64, Xray/V2Ray JSON, sing-box JSON), dual-DoH quorum,
//! LAN remote-access subnet computation, and platform-agnostic Firewall Intent IR.

pub mod doh;
pub mod firewall;
pub mod import;
pub mod lan;
pub mod node;
pub mod path_guard;

pub use doh::{intersect_doh_answers, parse_doh_json_ipv4};
pub use firewall::{DialerIdentity, FirewallPolicy};
pub use import::{
    audit_raw_xray_json, import_clash_yaml, import_singbox_json, import_uri_lines,
    import_xray_json, RawConfigAudit,
};
pub use lan::{
    compute_lan_subnets, evaluate_remote_sessions, is_private_lan_subnet, parse_private_lan_cidr,
    validate_lan_policy, KernelRoute, RemoteSocket,
};
pub use node::{
    GrpcOpts, IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol, RealityConfig,
    TlsConfig, WsOpts,
};
pub use path_guard::{sanitize_confined_path, sha256_file};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("无效配置: {0}")]
    InvalidConfig(String),
    #[error("不安全的配置或策略被拒绝: {0}")]
    SecurityRejected(String),
    #[error("节点导入失败: {0}")]
    ImportFailed(String),
    #[error("DoH 共识解析失败: {0}")]
    DohFailed(String),
    #[error("路径越界或文件校验失败: {0}")]
    PathError(String),
}
