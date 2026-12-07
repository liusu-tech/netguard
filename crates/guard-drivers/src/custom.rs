use crate::{CoreDriver, CoreLaunchSpec, DriverError, RenderContext};
use guard_policy::{sha256_file, IsolationProfile};
use guard_protocol::{CaptureMode, EngineKind};
use std::path::{Path, PathBuf};

/// Level-2 Custom Binary / Raw Config Sandbox Driver.
/// Allows ANY proxy binary (custom Xray, Hysteria2, NaiveProxy, Brook, Shadowsocks, SSH, etc.)
/// to run unprivileged behind `guard-tun` while the OS kernel firewall strictly confines physical
/// egress to the approved `(IP, Port, Proto)` endpoints.
pub struct CustomBinaryDriver;

impl CoreDriver for CustomBinaryDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::CustomBinary
    }

    fn supports_capture_mode(&self, mode: CaptureMode) -> bool {
        matches!(mode, CaptureMode::UnifiedTunSocks5)
    }

    fn render_launch_spec(
        &self,
        profile: &IsolationProfile,
        ctx: &RenderContext,
        _runtime_config_path: &Path,
        _runtime_home_dir: &Path,
    ) -> Result<CoreLaunchSpec, DriverError> {
        if !self.supports_capture_mode(ctx.capture_mode) {
            return Err(DriverError::Unsupported(
                "自定义二进制沙箱强制使用统一内建 TUN (UnifiedTunSocks5) 模式".into(),
            ));
        }
        let custom = profile
            .custom_binary
            .as_ref()
            .ok_or_else(|| DriverError::CompileError("缺少 custom_binary 配置描述".into()))?;

        let binary_path = PathBuf::from(&custom.binary_path);
        if !binary_path.is_absolute() || !binary_path.is_file() {
            return Err(DriverError::BinaryError(
                "自定义核心必须提供存在的绝对路径".into(),
            ));
        }

        // Enforce SHA-256 integrity pin when provided (required in production policies).
        if !custom.sha256.is_empty() {
            let actual =
                sha256_file(&binary_path).map_err(|e| DriverError::BinaryError(e.to_string()))?;
            if !actual.eq_ignore_ascii_case(&custom.sha256) {
                return Err(DriverError::BinaryError(
                    "自定义核心二进制 SHA-256 校验不匹配，拒绝启动".into(),
                ));
            }
        }

        // Reject shell control characters in argv elements as defense-in-depth.
        for arg in &custom.args {
            if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
                return Err(DriverError::CompileError(
                    "自定义核心启动参数包含非法控制字符".into(),
                ));
            }
        }

        Ok(CoreLaunchSpec {
            engine: EngineKind::CustomBinary,
            binary_path,
            expected_sha256: (!custom.sha256.is_empty()).then(|| custom.sha256.clone()),
            args: custom.args.clone(),
            validate_args: None,
            rendered_config: None,
            config_path: None,
            local_socks_port: custom.local_socks_port,
            socks_auth: None,
            controller_port: None,
            controller_secret: None,
            capture_mode: CaptureMode::UnifiedTunSocks5,
            needs_tun_privilege: false,
        })
    }
}
