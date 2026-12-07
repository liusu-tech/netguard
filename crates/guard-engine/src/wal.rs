use crate::platform::NetworkSnapshot;
use crate::EngineError;
use guard_policy::{FirewallPolicy, IsolationProfile};
use guard_protocol::{CaptureMode, EngineKind, ErrorCode, ExternalHandoverSpec, LanPolicy, Phase};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalState {
    pub phase: Phase,
    pub policy_version: u64,
    pub desired_isolated: bool,
    pub active_engine: EngineKind,
    pub capture_mode: CaptureMode,
    /// 节点凭据仅驻留进程内存，严禁写入磁盘明文 WAL；保留反序列化兼容以平滑清理历史版本遗留字段。
    #[serde(skip_serializing, default)]
    pub profile: Option<IsolationProfile>,
    pub network_snapshot: Option<NetworkSnapshot>,
    pub last_firewall_policy: Option<FirewallPolicy>,
    pub last_operation_id: Option<String>,
    #[serde(default)]
    pub lan_policy: LanPolicy,
    #[serde(default)]
    pub handover: Option<ExternalHandoverSpec>,
}

impl Default for WalState {
    fn default() -> Self {
        Self {
            phase: Phase::Normal,
            policy_version: 0,
            desired_isolated: false,
            active_engine: EngineKind::Xray,
            capture_mode: CaptureMode::UnifiedTunSocks5,
            profile: None,
            network_snapshot: None,
            last_firewall_policy: None,
            last_operation_id: None,
            lan_policy: LanPolicy::default(),
            handover: None,
        }
    }
}

impl WalState {
    /// 返回剥离全部敏感凭据（节点密码/UUID 与外部控制器密钥）后的可落盘副本。
    pub fn redacted_for_disk(&self) -> Self {
        let mut clean = self.clone();
        clean.profile = None;
        if let Some(ref mut h) = clean.handover {
            h.controller_secret = None;
        }
        clean
    }
}

/// 在 Windows 上为敏感状态目录/文件施加 `SE_DACL_PROTECTED` 严格访问控制：
/// 阻断从 `C:\ProgramData` 继承普通用户组 (`Users` / `Everyone`) 读取权限，仅授权 `SYSTEM`、`Administrators` 与当前进程令牌 SID。
#[cfg(windows)]
pub fn apply_strict_private_dacl(path: &Path) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn current_process_sid_sddl() -> Option<String> {
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                || token.is_null()
            {
                return None;
            }
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                let _ = CloseHandle(token);
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            );
            let _ = CloseHandle(token);
            if ok == 0 {
                return None;
            }
            let tu = &*(buf.as_ptr().cast::<TOKEN_USER>());
            let mut sid_str_ptr: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(tu.User.Sid, &mut sid_str_ptr) == 0 || sid_str_ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
            let _ = LocalFree(sid_str_ptr.cast());
            Some(sid)
        }
    }

    let owner_ace = match current_process_sid_sddl() {
        Some(sid) if sid != "S-1-5-18" && sid != "S-1-5-32-544" => {
            format!("(A;OICI;FA;;;{sid})")
        }
        _ => String::new(),
    };
    let sddl = format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){owner_ace}");
    let sddl_w: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
    let mut name_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let mut sd_size = 0u32;
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_size,
        ) == 0
            || sd.is_null()
        {
            return Err("构建受保护 SDDL 安全描述符失败".into());
        }
        let mut dacl_present = 0i32;
        let mut dacl_defaulted = 0i32;
        let mut dacl: *mut ACL = ptr::null_mut();
        let ok = GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);
        if ok == 0 {
            let _ = LocalFree(sd);
            return Err("提取 DACL 指针失败".into());
        }
        let rc = SetNamedSecurityInfoW(
            name_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        );
        let _ = LocalFree(sd);
        if rc != ERROR_SUCCESS {
            return Err(format!("设置私有受保护 DACL 失败 (code {rc})"));
        }
    }
    Ok(())
}

pub struct WalStore {
    path: PathBuf,
}

impl WalStore {
    pub fn new(state_dir: &Path) -> Result<Self, EngineError> {
        fs::create_dir_all(state_dir).map_err(|e| {
            EngineError::new(
                ErrorCode::InternalError,
                format!("无法创建状态目录 {}: {e}", state_dir.display()),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        {
            let _ = apply_strict_private_dacl(state_dir);
        }
        Ok(Self {
            path: state_dir.join("wal_state.json"),
        })
    }

    pub fn load(&self) -> Result<WalState, EngineError> {
        if !self.path.exists() {
            return Ok(WalState::default());
        }
        let raw = fs::read_to_string(&self.path).map_err(|e| {
            EngineError::new(ErrorCode::InternalError, format!("读取 WAL 状态失败: {e}"))
        })?;
        let had_legacy_secrets = raw.contains("\"profile\"") && !raw.contains("\"profile\": null")
            || raw.contains("\"controllerSecret\"") && !raw.contains("\"controllerSecret\": null");
        let mut parsed: WalState = serde_json::from_str(&raw).map_err(|e| {
            EngineError::new(ErrorCode::InternalError, format!("解析 WAL 状态失败: {e}"))
        })?;
        parsed.profile = None;
        if let Some(ref mut h) = parsed.handover {
            h.controller_secret = None;
        }
        // 自动擦除旧版本遗留在磁盘上的明文节点凭据并收紧文件 DACL。
        if had_legacy_secrets {
            let _ = self.save(&parsed);
        } else {
            #[cfg(windows)]
            {
                let _ = apply_strict_private_dacl(&self.path);
            }
        }
        Ok(parsed)
    }

    /// Atomic write with `0600` / protected DACL mode, `fsync`, rename, and parent directory sync.
    pub fn save(&self, state: &WalState) -> Result<(), EngineError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let clean_state = state.redacted_for_disk();
        let serialized = serde_json::to_string_pretty(&clean_state).map_err(|e| {
            EngineError::new(ErrorCode::InternalError, format!("序列化 WAL 失败: {e}"))
        })?;

        let mut tmp = NamedTempFile::new_in(parent).map_err(|e| {
            EngineError::new(
                ErrorCode::InternalError,
                format!("创建 WAL 临时文件失败: {e}"),
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }

        tmp.write_all(serialized.as_bytes())
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|e| {
                EngineError::new(ErrorCode::InternalError, format!("写入 WAL 刷盘失败: {e}"))
            })?;

        tmp.persist(&self.path).map_err(|e| {
            EngineError::new(ErrorCode::InternalError, format!("提交 WAL 状态失败: {e}"))
        })?;

        #[cfg(windows)]
        {
            let _ = apply_strict_private_dacl(&self.path);
        }

        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}
