//! Pluggable proxy core drivers (Level 1 Managed: Xray, V2Ray, Mihomo, sing-box;
//! Level 2 Custom Binary Sandbox) plus installed-engine discovery.

pub mod custom;
pub mod mihomo;
pub mod singbox;
pub mod v2ray;
pub mod xray;

use guard_policy::{sha256_file, IsolationProfile};
use guard_protocol::{CaptureMode, EngineInfo, EngineKind};
use rand::RngCore;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DriverError {
    #[error("不支持的引擎或模式: {0}")]
    Unsupported(String),
    #[error("配置编译失败: {0}")]
    CompileError(String),
    #[error("核心二进制缺失或校验失败: {0}")]
    BinaryError(String),
}

#[derive(Debug, Clone)]
pub struct RenderContext {
    pub local_socks_port: u16,
    pub socks_username: String,
    pub socks_password: String,
    pub capture_mode: CaptureMode,
    pub tun_interface: String,
    pub dns_listen_addr: String,
    pub binary_override: Option<PathBuf>,
    pub controller_port: Option<u16>,
    pub controller_secret: Option<String>,
}

impl RenderContext {
    pub fn random_credentials() -> (String, String) {
        let mut a = [0u8; 12];
        let mut b = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut a);
        rand::thread_rng().fill_bytes(&mut b);
        (format!("ng_{}", hex::encode(a)), hex::encode(b))
    }
}

#[derive(Debug, Clone)]
pub struct CoreLaunchSpec {
    pub engine: EngineKind,
    pub binary_path: PathBuf,
    pub expected_sha256: Option<String>,
    pub args: Vec<String>,
    pub validate_args: Option<Vec<String>>,
    pub rendered_config: Option<String>,
    pub config_path: Option<PathBuf>,
    pub local_socks_port: u16,
    pub socks_auth: Option<(String, String)>,
    pub controller_port: Option<u16>,
    pub controller_secret: Option<String>,
    pub capture_mode: CaptureMode,
    /// False in Mode A (zero-privilege proxy engine!), true only for Mode B native TUN.
    pub needs_tun_privilege: bool,
}

pub trait CoreDriver: Send + Sync {
    fn kind(&self) -> EngineKind;
    fn supports_capture_mode(&self, mode: CaptureMode) -> bool;
    fn render_launch_spec(
        &self,
        profile: &IsolationProfile,
        ctx: &RenderContext,
        runtime_config_path: &Path,
        runtime_home_dir: &Path,
    ) -> Result<CoreLaunchSpec, DriverError>;
}

pub fn driver_for(kind: EngineKind) -> Box<dyn CoreDriver> {
    match kind {
        EngineKind::Xray => Box::new(xray::XrayDriver),
        EngineKind::V2Ray => Box::new(v2ray::V2RayDriver),
        EngineKind::Mihomo => Box::new(mihomo::MihomoDriver),
        EngineKind::SingBox => Box::new(singbox::SingBoxDriver),
        EngineKind::CustomBinary => Box::new(custom::CustomBinaryDriver),
    }
}

pub fn default_binary_candidates(kind: EngineKind) -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        match kind {
            EngineKind::Xray => &[
                r"C:\Program Files\NetGuard\engines\xray.exe",
                r"C:\Program Files\NetGuard\xray.exe",
                r"C:\ProgramData\NetGuard\engines\xray.exe",
            ],
            EngineKind::V2Ray => &[
                r"C:\Program Files\NetGuard\engines\v2ray.exe",
                r"C:\Program Files\NetGuard\v2ray.exe",
                r"C:\ProgramData\NetGuard\engines\v2ray.exe",
            ],
            EngineKind::Mihomo => &[
                r"C:\Program Files\NetGuard\engines\mihomo.exe",
                r"C:\Program Files\NetGuard\verge-mihomo.exe",
                r"C:\Program Files\Clash Verge\verge-mihomo.exe",
                r"C:\Program Files\Clash Verge\resources\verge-mihomo.exe",
                r"C:\ProgramData\NetGuard\engines\mihomo.exe",
            ],
            EngineKind::SingBox => &[
                r"C:\Program Files\NetGuard\engines\sing-box.exe",
                r"C:\Program Files\NetGuard\sing-box.exe",
                r"C:\ProgramData\NetGuard\engines\sing-box.exe",
            ],
            EngineKind::CustomBinary => &[],
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        match kind {
            EngineKind::Xray => &[
                "/usr/local/lib/netguard/xray",
                "/usr/bin/xray",
                "/usr/local/bin/xray",
            ],
            EngineKind::V2Ray => &[
                "/usr/local/lib/netguard/v2ray",
                "/usr/bin/v2ray",
                "/usr/local/bin/v2ray",
            ],
            EngineKind::Mihomo => &[
                "/usr/local/lib/netguard/mihomo",
                "/usr/bin/mihomo",
                "/usr/bin/verge-mihomo",
                "/usr/local/bin/mihomo",
            ],
            EngineKind::SingBox => &[
                "/usr/local/lib/netguard/sing-box",
                "/usr/bin/sing-box",
                "/usr/local/bin/sing-box",
            ],
            EngineKind::CustomBinary => &[],
        }
    }
}

/// 检查路径是否位于不受信任的临时目录或普通用户可写目录（AppData / Temp / Downloads / Public）下，
/// 防止特权服务跨权限边界加载或执行不受控二进制。
pub fn is_untrusted_engine_dir(dir: &Path) -> bool {
    let lower = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if lower.contains("\\appdata\\")
        || lower.ends_with("\\appdata")
        || lower.contains("\\temp\\")
        || lower.ends_with("\\temp")
        || lower.contains("\\tmp\\")
        || lower.ends_with("\\tmp")
        || lower.contains("\\downloads\\")
        || lower.ends_with("\\downloads")
        || lower.contains("\\users\\public\\")
        || lower.ends_with("\\users\\public")
    {
        return true;
    }
    for env_key in ["TEMP", "TMP", "LOCALAPPDATA", "APPDATA"] {
        if let Some(val) = std::env::var_os(env_key) {
            let env_lower = val
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !env_lower.is_empty() && lower.starts_with(&env_lower) {
                return true;
            }
        }
    }
    false
}

pub fn resolve_engine_binary(
    kind: EngineKind,
    override_path: Option<&Path>,
) -> Result<PathBuf, DriverError> {
    if let Some(p) = override_path {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(DriverError::BinaryError(format!(
            "指定的引擎二进制不存在: {}",
            p.display()
        )));
    }
    let names: &[&str] = match kind {
        EngineKind::Xray => &["xray.exe", "xray"],
        EngineKind::V2Ray => &["v2ray.exe", "v2ray"],
        EngineKind::Mihomo => &["mihomo.exe", "verge-mihomo.exe", "mihomo"],
        EngineKind::SingBox => &["sing-box.exe", "sing-box"],
        EngineKind::CustomBinary => &[],
    };
    // 仅允许受控目录（当前守护进程/安装器同级目录，排除临时目录与用户 AppData，以及固定系统级受控目录）。
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if !is_untrusted_engine_dir(dir) {
                for name in names {
                    for cand in [dir.join("engines").join(name), dir.join(name)] {
                        if cand.is_file() {
                            return Ok(cand);
                        }
                    }
                }
            }
        }
    }
    for candidate in default_binary_candidates(kind) {
        let p = Path::new(candidate);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    Err(DriverError::BinaryError(format!(
        "未在系统受控路径找到 {} 核心（请前往「代理与节点」点击「一键下载」安装至受保护目录，或由管理员放入 C:\\ProgramData\\NetGuard\\engines 目录）",
        kind.as_str()
    )))
}

/// 纯只读文件元数据构造说明（严格禁止在枚举路径上执行任何外部二进制子进程！）。
fn format_verified_metadata(path: &Path) -> String {
    let size_kb = std::fs::metadata(path).map(|m| m.len() / 1024).unwrap_or(0);
    format!("受控核心已就绪 ({size_kb} KB)")
}

pub fn discover_engines() -> Vec<EngineInfo> {
    let mut infos = Vec::new();
    for kind in [
        EngineKind::Mihomo,
        EngineKind::Xray,
        EngineKind::V2Ray,
        EngineKind::SingBox,
    ] {
        let default_mode = if cfg!(target_os = "windows") && kind == EngineKind::Mihomo {
            CaptureMode::NativeTun
        } else {
            CaptureMode::UnifiedTunSocks5
        };
        match resolve_engine_binary(kind, None) {
            Ok(path) => {
                let sha = sha256_file(&path).ok().map(|h| h[..12].to_string());
                let version = format_verified_metadata(&path);
                infos.push(EngineInfo {
                    kind,
                    tier: kind.access_tier(),
                    binary_path: path.display().to_string(),
                    version,
                    available: true,
                    capture_mode: default_mode,
                    sha256_prefix: sha,
                });
            }
            Err(_) => {
                infos.push(EngineInfo {
                    kind,
                    tier: kind.access_tier(),
                    binary_path: String::new(),
                    version: "未安装".into(),
                    available: false,
                    capture_mode: default_mode,
                    sha256_prefix: None,
                });
            }
        }
    }
    infos.push(EngineInfo {
        kind: EngineKind::CustomBinary,
        tier: EngineKind::CustomBinary.access_tier(),
        binary_path: String::new(),
        version: "任意代理二进制 + 原生配置内核兜底".into(),
        available: true,
        capture_mode: CaptureMode::UnifiedTunSocks5,
        sha256_prefix: None,
    });
    infos
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_untrusted_user_appdata_and_temp_engine_dirs() {
        assert!(is_untrusted_engine_dir(Path::new(
            r"C:\Users\Alice\AppData\Local\NetGuard\engines"
        )));
        assert!(is_untrusted_engine_dir(Path::new(
            r"C:\Users\Alice\AppData\Roaming\Temp"
        )));
        assert!(is_untrusted_engine_dir(Path::new(r"C:\Windows\Temp")));
        assert!(!is_untrusted_engine_dir(Path::new(
            r"C:\ProgramData\NetGuard\engines"
        )));
        assert!(!is_untrusted_engine_dir(Path::new(
            r"D:\Program Files\NetGuard\engines"
        )));
    }
}
