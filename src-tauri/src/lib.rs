#[cfg(any(windows, target_os = "macos"))]
mod cdp_shield;
#[cfg(target_os = "macos")]
mod macos_os_bridge;

use guard_discovery::resolve::resolve_domain_consensus_via_socks5;
use guard_policy::{
    import_clash_yaml, import_singbox_json, import_uri_lines, import_xray_json, IsolationProfile,
    NodeSpec, PolicyError,
};
use guard_protocol::{
    CaptureMode, ConnectionsSnapshot, DaemonRequest, DaemonResponse, DiscoveredClient, EngineInfo,
    EngineKind, ExternalClientKind, ExternalHandoverSpec, GuardState, HomeDiagnosticsReport,
    IpHistoryEntry, LanPolicy, Phase, SanitizedNodeSummary, StatusSnapshot, UplinkMode,
};
use guard_tun::socks5::Socks5Config;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
#[cfg(not(target_os = "macos"))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
use tauri::{Manager, State, WindowEvent};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

static ALLOW_APP_EXIT: AtomicBool = AtomicBool::new(false);

/// Secrets (UUIDs, passwords, controller bearer tokens) live strictly inside Rust process memory
/// (and encrypted at rest via OS user-bound DPAPI on Windows); WebView only receives redacted summaries.
#[derive(Default, Clone, Serialize, Deserialize)]
struct VaultState {
    nodes: Vec<NodeSpec>,
    handover: Option<ExternalHandoverSpec>,
    lan_policy: Option<LanPolicy>,
}

#[cfg(windows)]
mod win_os_bridge {
    use super::VaultState;
    use std::ffi::OsStr;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
        ERROR_SUCCESS, HANDLE, HLOCAL, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid, TokenElevation, TokenUser,
        WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, GetCurrentProcess, GetExitCodeProcess, OpenProcess,
        OpenProcessToken, QueryFullProcessImageNameW, SetEvent, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, SW_HIDE, WM_SETTINGCHANGE,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn netguard_user_data_dir() -> Option<PathBuf> {
        let la = std::env::var_os("LOCALAPPDATA")?;
        let dir = PathBuf::from(la).join("NetGuard");
        let _ = std::fs::create_dir_all(&dir);
        let _ = apply_private_user_admin_dacl(&dir);
        Some(dir)
    }

    pub struct SingleInstanceGuard {
        mutex: HANDLE,
        show_event: HANDLE,
    }

    // SAFETY: Win32 内核互斥体与事件句柄支持跨线程持有并在退出时关闭。
    unsafe impl Send for SingleInstanceGuard {}
    unsafe impl Sync for SingleInstanceGuard {}

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.show_event.is_null() {
                    let _ = CloseHandle(self.show_event);
                }
                if !self.mutex.is_null() {
                    let _ = CloseHandle(self.mutex);
                }
            }
        }
    }

    /// 确保同一登录会话仅运行一个 NetGuard 桌面实例：
    /// 若已有实例隐藏在系统托盘中，自动触发命名事件唤醒其主窗口置顶显示，随后当前新进程静默退出。
    pub fn acquire_single_instance_or_signal_existing() -> Option<SingleInstanceGuard> {
        unsafe {
            let ev_name = to_wide("Local\\NetGuardDesktopShowEvent");
            let mtx_name = to_wide("Local\\NetGuardDesktopSingleMutex");
            let show_event = CreateEventW(ptr::null(), 0, 0, ev_name.as_ptr());
            let mutex = CreateMutexW(ptr::null(), 0, mtx_name.as_ptr());
            if !mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
                if !show_event.is_null() {
                    let _ = SetEvent(show_event);
                    let _ = CloseHandle(show_event);
                }
                let _ = CloseHandle(mutex);
                return None;
            }
            Some(SingleInstanceGuard { mutex, show_event })
        }
    }

    pub fn spawn_show_window_listener<F>(guard: &SingleInstanceGuard, on_show: F)
    where
        F: Fn() + Send + 'static,
    {
        if guard.show_event.is_null() {
            return;
        }
        let raw_ev = guard.show_event as usize;
        let _ = std::thread::Builder::new()
            .name("netguard-single-instance".into())
            .spawn(move || unsafe {
                let ev = raw_ev as HANDLE;
                while WaitForSingleObject(ev, INFINITE) == WAIT_OBJECT_0 {
                    on_show();
                }
            });
    }

    fn vault_dpapi_path() -> Option<PathBuf> {
        Some(netguard_user_data_dir()?.join("vault.dpapi"))
    }

    fn sysproxy_flag_path() -> Option<PathBuf> {
        Some(netguard_user_data_dir()?.join("sysproxy_suspended.flag"))
    }

    fn current_process_user_sid_string() -> Option<String> {
        unsafe {
            let mut token = ptr::null_mut();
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
            let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_w: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_w) == 0 || sid_w.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *sid_w.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, len));
            let _ = LocalFree(sid_w as HLOCAL);
            Some(s)
        }
    }

    /// 为敏感目录或临时通道文件设置受保护的最小权限 DACL（阻断继承，仅授权 SYSTEM、Administrators 与当前用户自身 SID）。
    pub fn apply_private_user_admin_dacl(path: &Path) -> Result<(), String> {
        let sddl = match current_process_user_sid_string() {
            Some(ref sid) if sid != "S-1-5-18" && sid != "S-1-5-32-544" => {
                format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})")
            }
            _ => "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string(),
        };
        let sddl_w = to_wide(&sddl);
        let mut path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err("构造私有安全描述符失败".to_string());
            }
            let mut dacl_present = 0i32;
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut dacl_defaulted = 0i32;
            if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) == 0
                || dacl_present == 0
            {
                let _ = LocalFree(sd as HLOCAL);
                return Err("提取私有 DACL 失败".to_string());
            }
            let rc = SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            );
            let _ = LocalFree(sd as HLOCAL);
            if rc != ERROR_SUCCESS {
                return Err(format!("应用受保护私有 DACL 失败 (win32={rc})"));
            }
        }
        Ok(())
    }

    /// 专用受保护 UAC 请求交换目录（替代全局共享 `%TEMP%`，阻断其他本地用户枚举或窥探）。
    pub fn private_ipc_channel_dir() -> Result<PathBuf, String> {
        let base = netguard_user_data_dir()
            .ok_or_else(|| "无法定位当前用户数据目录 (%LOCALAPPDATA%)".to_string())?;
        let dir = base.join("ipc-channel");
        std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建受保护 IPC 通道目录: {e}"))?;
        apply_private_user_admin_dacl(&dir)?;
        Ok(dir)
    }

    /// RAII 覆零清理临时文件守卫：无论成功、拒绝 UAC、超时或提前返回，析构时必定先用 0 覆写再删除。
    pub struct ZeroizingTempFile {
        path: PathBuf,
        min_zero_len: usize,
    }

    impl ZeroizingTempFile {
        pub fn create_protected(path: PathBuf, content: &[u8]) -> Result<Self, String> {
            {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| format!("创建受保护临时通道文件失败: {e}"))?;
                if let Err(err) = apply_private_user_admin_dacl(&path) {
                    drop(f);
                    let _ = std::fs::remove_file(&path);
                    return Err(err);
                }
                if !content.is_empty() {
                    if let Err(e) = f.write_all(content).and_then(|_| f.sync_all()) {
                        drop(f);
                        let _ = std::fs::remove_file(&path);
                        return Err(format!("写入受保护临时通道文件失败: {e}"));
                    }
                }
            }
            Ok(Self {
                path,
                min_zero_len: content.len().max(64),
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ZeroizingTempFile {
        fn drop(&mut self) {
            if let Ok(meta) = std::fs::metadata(&self.path) {
                if meta.is_file() {
                    let disk_len = usize::try_from(meta.len().min(4 * 1024 * 1024)).unwrap_or(0);
                    let wipe_len = disk_len.max(self.min_zero_len);
                    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
                        let _ = f.write_all(&vec![0u8; wipe_len]);
                        let _ = f.sync_all();
                    }
                }
            }
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// 直接通过 Win32 `ShellExecuteExW(runas)` 启动固定受控二进制（零临时 `.ps1` 脚本、零 `powershell.exe` 中转）。
    pub async fn run_elevated_executable(
        exe_path: &Path,
        args: &str,
        timeout: std::time::Duration,
    ) -> Result<u32, String> {
        if !exe_path.is_file() {
            return Err(format!("提权助手不存在: {}", exe_path.display()));
        }
        let exe_owned = exe_path.to_path_buf();
        let args_owned = args.to_string();
        let timeout_ms = u32::try_from(timeout.as_millis().min(120_000)).unwrap_or(60_000);

        tokio::task::spawn_blocking(move || unsafe {
            let verb_w = to_wide("runas");
            let exe_w: Vec<u16> = exe_owned.as_os_str().encode_wide().chain(Some(0)).collect();
            let args_w = to_wide(&args_owned);
            let dir_w: Vec<u16> = exe_owned
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();

            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = exe_w.as_ptr();
            sei.lpParameters = args_w.as_ptr();
            sei.lpDirectory = dir_w.as_ptr();
            sei.nShow = SW_HIDE;

            if ShellExecuteExW(&mut sei) == 0 {
                return Err("已取消 Windows UAC 管理员授权。".to_string());
            }
            if sei.hProcess.is_null() {
                return Ok(0);
            }
            let wait_rc = WaitForSingleObject(sei.hProcess, timeout_ms);
            let mut exit_code: u32 = 1;
            if wait_rc == WAIT_OBJECT_0 {
                let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
                let _ = CloseHandle(sei.hProcess);
                Ok(exit_code)
            } else {
                let _ = CloseHandle(sei.hProcess);
                Err("等待 UAC 提权助手执行完成超时。".to_string())
            }
        })
        .await
        .map_err(|e| format!("等待提权线程失败: {e}"))?
    }

    /// 进程内原生 WinHTTP 请求（自动继承系统代理并严格校验 HTTPS 证书），使订阅 Token URL 100% 留在进程内存，绝不进入子进程命令行。
    pub async fn winhttp_fetch_bytes(
        url_str: &str,
        extra_accept: Option<&str>,
        max_bytes: usize,
        timeout_secs: u32,
    ) -> Result<Vec<u8>, String> {
        let parsed = url::Url::parse(url_str).map_err(|_| "URL 格式无效".to_string())?;
        let is_https = match parsed.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err("仅支持 https:// 或 http:// 协议".to_string()),
        };
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "URL 缺少有效主机名".to_string())?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if is_https { 443 } else { 80 });
        let mut path_and_query = parsed.path().to_string();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        let accept_owned = extra_accept.map(ToString::to_string);

        tokio::task::spawn_blocking(move || unsafe {
            struct WinHttpGuard(*mut std::ffi::c_void);
            impl Drop for WinHttpGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe {
                            let _ = WinHttpCloseHandle(self.0);
                        }
                    }
                }
            }

            let ua_w = to_wide("ClashMeta/1.19 NetGuard/0.1");
            let session = WinHttpOpen(
                ua_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            );
            if session.is_null() {
                return Err("初始化系统 WinHTTP 会话失败".to_string());
            }
            let _session_guard = WinHttpGuard(session);

            let timeout_ms = (timeout_secs.clamp(5, 180) * 1000) as i32;
            let _ = WinHttpSetTimeouts(session, 10_000, 12_000, timeout_ms, timeout_ms);

            let host_w = to_wide(&host);
            let conn = WinHttpConnect(session, host_w.as_ptr(), port, 0);
            if conn.is_null() {
                return Err("无法建立到目标服务器的连接会话".to_string());
            }
            let _conn_guard = WinHttpGuard(conn);

            let verb_w = to_wide("GET");
            let path_w = to_wide(&path_and_query);
            let flags = if is_https { WINHTTP_FLAG_SECURE } else { 0 };
            let req = WinHttpOpenRequest(
                conn,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                flags,
            );
            if req.is_null() {
                return Err("创建 WinHTTP 请求失败".to_string());
            }
            let _req_guard = WinHttpGuard(req);

            if let Some(ref accept) = accept_owned {
                let hdr_w = to_wide(&format!("Accept: {accept}\r\n"));
                let _ = WinHttpAddRequestHeaders(
                    req,
                    hdr_w.as_ptr(),
                    u32::MAX,
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                );
            }

            if WinHttpSendRequest(req, ptr::null(), 0, ptr::null(), 0, 0, 0) == 0 {
                return Err("网络请求发送失败或 TLS 证书校验未通过".to_string());
            }
            if WinHttpReceiveResponse(req, ptr::null_mut()) == 0 {
                return Err("等待远端服务器响应超时或连接中断".to_string());
            }

            let mut status_code: u32 = 0;
            let mut status_len = std::mem::size_of::<u32>() as u32;
            if WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&mut status_code as *mut u32).cast(),
                &mut status_len,
                ptr::null_mut(),
            ) == 0
                || !(200..300).contains(&status_code)
            {
                return Err(format!("远端服务器返回非成功状态码 (HTTP {status_code})"));
            }

            let mut out = Vec::new();
            let mut chunk = vec![0u8; 32 * 1024];
            loop {
                let mut read_bytes: u32 = 0;
                if WinHttpReadData(
                    req,
                    chunk.as_mut_ptr().cast(),
                    chunk.len() as u32,
                    &mut read_bytes,
                ) == 0
                {
                    return Err("读取网络响应正文中断".to_string());
                }
                if read_bytes == 0 {
                    break;
                }
                if out.len() + (read_bytes as usize) > max_bytes {
                    out.fill(0);
                    return Err(format!(
                        "响应体积超过安全上限 ({} MiB)",
                        max_bytes / (1024 * 1024)
                    ));
                }
                out.extend_from_slice(&chunk[..read_bytes as usize]);
            }
            chunk.fill(0);
            if out.is_empty() {
                return Err("远端服务器返回了空响应".to_string());
            }
            Ok(out)
        })
        .await
        .map_err(|e| format!("网络请求任务异常: {e}"))?
    }

    /// 原生直接读取 Windows 剪贴板 Unicode 文本（凭据无需经过前端 WebView JS 状态）。
    pub fn read_clipboard_unicode_text() -> Result<String, String> {
        const CF_UNICODETEXT: u32 = 13;
        unsafe {
            if OpenClipboard(ptr::null_mut()) == 0 {
                return Err("无法访问系统剪贴板，请稍后重试。".to_string());
            }
            let hdata = GetClipboardData(CF_UNICODETEXT);
            if hdata.is_null() {
                let _ = CloseClipboard();
                return Err("剪贴板中没有文本内容，请先复制订阅链接或节点分享链接。".to_string());
            }
            let max_bytes = GlobalSize(hdata).min(8 * 1024 * 1024);
            let max_u16 = max_bytes / 2;
            let locked = GlobalLock(hdata) as *const u16;
            if locked.is_null() || max_u16 == 0 {
                let _ = CloseClipboard();
                return Err("读取剪贴板内存失败。".to_string());
            }
            let mut len = 0usize;
            while len < max_u16 && *locked.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(locked, len));
            let _ = GlobalUnlock(hdata);
            let _ = CloseClipboard();
            if text.trim().is_empty() {
                return Err("剪贴板文本为空，请先复制订阅链接或节点配置。".to_string());
            }
            Ok(text)
        }
    }

    /// 客户端侧校验命名管道对端进程必须具备 SYSTEM 或管理员特权，防止低权限进程伪造管道。
    pub fn verify_named_pipe_server(
        client: &tokio::net::windows::named_pipe::NamedPipeClient,
    ) -> Result<(), std::io::Error> {
        unsafe {
            let mut server_pid: u32 = 0;
            if GetNamedPipeServerProcessId(client.as_raw_handle(), &mut server_pid) == 0
                || server_pid == 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "无法核验命名管道服务端 PID",
                ));
            }
            let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid);
            if hproc.is_null() {
                let err = GetLastError();
                if err == ERROR_ACCESS_DENIED {
                    return Ok(());
                }
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            let mut htok = ptr::null_mut();
            if OpenProcessToken(hproc, TOKEN_QUERY, &mut htok) == 0 || htok.is_null() {
                let err = GetLastError();
                let _ = CloseHandle(hproc);
                if err == ERROR_ACCESS_DENIED {
                    return Ok(());
                }
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            let mut trusted = false;
            let mut user_buf = [0u8; 128];
            let mut ret_len = 0u32;
            if GetTokenInformation(
                htok,
                TokenUser,
                user_buf.as_mut_ptr().cast(),
                user_buf.len() as u32,
                &mut ret_len,
            ) != 0
            {
                let tu = &*(user_buf.as_ptr() as *const TOKEN_USER);
                if IsWellKnownSid(tu.User.Sid, WinLocalSystemSid) != 0 {
                    trusted = true;
                }
            }
            if !trusted {
                let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
                if GetTokenInformation(
                    htok,
                    TokenElevation,
                    (&mut elev as *mut TOKEN_ELEVATION).cast(),
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret_len,
                ) != 0
                    && elev.TokenIsElevated != 0
                {
                    trusted = true;
                }
            }
            let _ = CloseHandle(htok);
            let _ = CloseHandle(hproc);
            if !trusted {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "安全拦截：命名管道服务端未具备管理员或 SYSTEM 特权",
                ));
            }
            Ok(())
        }
    }

    pub fn dpapi_encrypt(plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_buf = plain.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: in_buf.len() as u32,
            pbData: in_buf.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let descr = to_wide("NetGuardVault");
        // SAFETY: Standard Win32 CryptProtectData bound to current logged-in Windows user credentials.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                descr.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        in_buf.fill(0);
        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Windows DPAPI 加密节点保险库失败".to_string());
        }
        let encrypted =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        unsafe {
            let _ = LocalFree(out_blob.pbData.cast());
        }
        Ok(encrypted)
    }

    pub fn dpapi_decrypt(cipher: &[u8]) -> Result<Vec<u8>, String> {
        if cipher.is_empty() {
            return Err("密文为空".to_string());
        }
        let mut in_buf = cipher.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: in_buf.len() as u32,
            pbData: in_buf.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: Standard Win32 CryptUnprotectData call; output buffer freed via LocalFree.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Windows DPAPI 解密节点保险库失败".to_string());
        }
        let plain =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        unsafe {
            ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(out_blob.pbData.cast());
        }
        Ok(plain)
    }

    pub fn save_vault_encrypted_with<F>(
        path: &Path,
        vault: &VaultState,
        encrypt_fn: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    {
        let mut json_bytes =
            serde_json::to_vec(vault).map_err(|e| format!("序列化节点保险库失败: {e}"))?;
        let cipher_res = encrypt_fn(&json_bytes);
        json_bytes.fill(0);
        let cipher = cipher_res?;

        let parent = path
            .parent()
            .ok_or_else(|| "无效的节点保险库存储路径".to_string())?;
        if !parent.is_dir() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("无法创建保险库目录 {}: {e}", parent.display()))?;
        }
        let tmp = path.with_extension(format!("dpapi.{}.tmp", uuid::Uuid::new_v4()));
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("无法写入保险库临时文件: {e}"))?;
            let _ = apply_private_user_admin_dacl(&tmp);
            if let Err(e) = file.write_all(&cipher).and_then(|_| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("刷写加密节点保险库失败: {e}"));
            }
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("原子提交加密节点保险库失败: {e}"));
        }
        let _ = apply_private_user_admin_dacl(path);
        Ok(())
    }

    pub fn save_vault_encrypted(vault: &VaultState) -> Result<(), String> {
        let path = vault_dpapi_path()
            .ok_or_else(|| "无法定位本地加密保险库路径 (%LOCALAPPDATA%)".to_string())?;
        save_vault_encrypted_with(&path, vault, dpapi_encrypt)
    }

    pub fn load_vault_encrypted() -> VaultState {
        let Some(path) = vault_dpapi_path() else {
            return VaultState::default();
        };
        let Ok(cipher) = std::fs::read(&path) else {
            return VaultState::default();
        };
        let Ok(mut plain) = dpapi_decrypt(&cipher) else {
            return VaultState::default();
        };
        let parsed = serde_json::from_slice::<VaultState>(&plain).unwrap_or_default();
        plain.fill(0);
        parsed
    }

    const INTERNET_SETTINGS_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    /// 从 Windows 注册表 `ProxyServer` 字符串（如 `127.0.0.1:7890`、`localhost:10808`、`http=127.0.0.1:7890;https=127.0.0.1:7890`）
    /// 中提取首个指向本机回环的代理端口地址，用于恢复系统代理前校验原外部代理程序是否仍在运行。
    pub fn extract_local_proxy_addr(raw: &str) -> Option<std::net::SocketAddr> {
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let after_eq = trimmed
                .split_once('=')
                .map(|(_, v)| v.trim())
                .unwrap_or(trimmed);
            let stripped = after_eq
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .trim_start_matches("socks5://")
                .trim_start_matches("socks://")
                .trim_end_matches('/');
            if let Some(port_str) = stripped.strip_prefix("localhost:") {
                if let Ok(port) = port_str.parse::<u16>() {
                    if port > 0 {
                        return Some(std::net::SocketAddr::from((
                            std::net::Ipv4Addr::LOCALHOST,
                            port,
                        )));
                    }
                }
            } else if let Ok(addr) = stripped.parse::<std::net::SocketAddr>() {
                if addr.ip().is_loopback() && addr.port() > 0 {
                    return Some(addr);
                }
            }
        }
        None
    }

    fn read_reg_proxy_server(hkey: HKEY) -> Option<String> {
        let val_name = to_wide("ProxyServer");
        unsafe {
            let mut rtype: u32 = 0;
            let mut cb: u32 = 0;
            if RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                ptr::null(),
                &mut rtype,
                ptr::null_mut(),
                &mut cb,
            ) != ERROR_SUCCESS
                || rtype != REG_SZ
                || !(2..=4096).contains(&cb)
            {
                return None;
            }
            let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
            let mut actual_cb = (buf.len() * 2) as u32;
            if RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                ptr::null(),
                &mut rtype,
                buf.as_mut_ptr().cast(),
                &mut actual_cb,
            ) != ERROR_SUCCESS
            {
                return None;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        }
    }

    fn broadcast_internet_settings_changed() {
        let param = to_wide("Internet Settings");
        let mut result: usize = 0;
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                param.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                200,
                &mut result,
            );
        }
    }

    /// 开启严格隔离时：若检测到外部代理软件（如 v2rayN / Clash Verge / CFW / NekoBox）开启了 Windows 系统代理 (ProxyEnable=1)，
    /// 自动保存标记并临时置 0 + 广播刷新，防止浏览器与桌面客户端流量发往被阻断的外部代理端口，统一收口至 ng0 隧道。
    pub fn suspend_conflicting_user_proxy() {
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let val_name = to_wide("ProxyEnable");
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: Standard Win32 HKCU registry read/write.
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return;
            }
            let mut cur_val: u32 = 0;
            let mut cb: u32 = std::mem::size_of::<u32>() as u32;
            let mut rtype: u32 = 0;
            let qrc = RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                ptr::null(),
                &mut rtype,
                (&mut cur_val as *mut u32).cast(),
                &mut cb,
            );
            let mut changed = false;
            if qrc == ERROR_SUCCESS && rtype == REG_DWORD && cur_val != 0 {
                if let Some(flag) = sysproxy_flag_path() {
                    let _ = std::fs::write(flag, b"1");
                }
                let zero: u32 = 0;
                if RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    REG_DWORD,
                    (&zero as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                ) == ERROR_SUCCESS
                {
                    changed = true;
                }
            }
            let _ = RegCloseKey(hkey);
            if changed {
                broadcast_internet_settings_changed();
            }
        }
    }

    /// 关闭隔离或应急恢复时：若开启前曾自动挂起外部代理软件的系统代理，
    /// 先探测原外部本地代理端口是否仍存活监听——仅当原软件仍在运行时才恢复 `ProxyEnable=1` 并广播刷新；
    /// 若原软件在隔离期间已被用户关闭，则保持 `ProxyEnable=0`，杜绝将系统代理恢复到死端口导致全机软件无法联网或拉取订阅！
    pub fn restore_suspended_user_proxy() {
        let Some(flag) = sysproxy_flag_path() else {
            return;
        };
        if !flag.is_file() {
            return;
        }
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let val_name = to_wide("ProxyEnable");
        let mut hkey: HKEY = ptr::null_mut();
        let mut changed = false;
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut hkey,
            ) == ERROR_SUCCESS
            {
                let should_reenable = match read_reg_proxy_server(hkey)
                    .as_deref()
                    .and_then(extract_local_proxy_addr)
                {
                    Some(local_addr) => std::net::TcpStream::connect_timeout(
                        &local_addr,
                        std::time::Duration::from_millis(150),
                    )
                    .is_ok(),
                    // 若 ProxyServer 为企业远程网关（非 127.0.0.1/localhost），按原样恢复
                    None => true,
                };
                if should_reenable {
                    let one: u32 = 1;
                    if RegSetValueExW(
                        hkey,
                        val_name.as_ptr(),
                        0,
                        REG_DWORD,
                        (&one as *const u32).cast(),
                        std::mem::size_of::<u32>() as u32,
                    ) == ERROR_SUCCESS
                    {
                        changed = true;
                    }
                }
                let _ = RegCloseKey(hkey);
            }
        }
        let _ = std::fs::remove_file(flag);
        if changed {
            broadcast_internet_settings_changed();
        }
    }

    /// 非特权枚举当前正在运行的 `netguardd.exe` 进程路径，并核对其 SHA-256 是否与当前版本一致。
    /// 用于在用户打开新版便携包时自动检测并平滑替换残留的旧版后台守护进程。
    pub fn running_daemon_matches_sha256(expected_sha: &str) -> bool {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == (-1isize as *mut _) {
                return false;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut matched = false;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                    if name.eq_ignore_ascii_case("netguardd.exe") {
                        let hproc =
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                        if !hproc.is_null() {
                            let mut buf = [0u16; 1024];
                            let mut size = buf.len() as u32;
                            if QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut size)
                                != 0
                            {
                                let proc_path =
                                    PathBuf::from(String::from_utf16_lossy(&buf[..size as usize]));
                                if guard_policy::sha256_file(&proc_path)
                                    .is_ok_and(|s| s.eq_ignore_ascii_case(expected_sha))
                                {
                                    matched = true;
                                }
                            }
                            let _ = CloseHandle(hproc);
                        }
                        if matched {
                            break;
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
            matched
        }
    }
}

fn zeroize_secret_string(s: &mut String) {
    // SAFETY: Overwriting UTF-8 bytes with 0x00 preserves valid UTF-8 (`\0`) before drop.
    let bytes = unsafe { s.as_bytes_mut() };
    for b in bytes.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    s.clear();
}

fn persist_vault(vault: &VaultState) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_os_bridge::save_vault_encrypted(vault)
    }
    #[cfg(target_os = "macos")]
    {
        macos_os_bridge::save_vault_encrypted(vault)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = vault;
        Ok(())
    }
}

fn load_initial_vault() -> VaultState {
    #[cfg(windows)]
    {
        win_os_bridge::load_vault_encrypted()
    }
    #[cfg(target_os = "macos")]
    {
        macos_os_bridge::load_vault_encrypted()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        VaultState::default()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportRequestDto {
    source_format: String,
    payload: String,
    #[allow(dead_code)]
    target_engine: EngineKind,
}

#[cfg(unix)]
fn is_mutating_request(req: &DaemonRequest) -> bool {
    !matches!(
        req,
        DaemonRequest::Status {}
            | DaemonRequest::ListEngines {}
            | DaemonRequest::DiscoverClients {}
            | DaemonRequest::ListConnections {}
            | DaemonRequest::HealthCheck {}
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_ctl_binary() -> String {
    let installed = "/usr/local/bin/netguard-ctl";
    if Path::new(installed).is_file() {
        return installed.to_string();
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("netguard-ctl");
            if sibling.is_file() {
                return sibling.display().to_string();
            }
        }
    }
    installed.to_string()
}

#[cfg(unix)]
async fn send_ipc_direct(
    socket_path: &str,
    request: &DaemonRequest,
) -> Result<DaemonResponse, String> {
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::UnixStream::connect(socket_path),
    )
    .await
    .map_err(|_| "连接特权守护进程套接字超时。".to_string())?
    .map_err(|_| {
        #[cfg(target_os = "macos")]
        {
            "无法连接特权守护进程 netguardd，请点击顶部「一键启动守护进程」完成授权部署。"
                .to_string()
        }
        #[cfg(not(target_os = "macos"))]
        {
            "无法连接特权守护进程 netguardd，请确认服务已启动（sudo systemctl start netguardd）。"
                .to_string()
        }
    })?;

    // Verify connected Unix domain socket peer is owned by `uid == 0` (root) via kernel `LOCAL_PEERCRED` / `SO_PEERCRED`
    // (unless an explicit non-root test harness overrides `NETGUARD_ALLOW_UNPRIVILEGED_DAEMON=1`).
    let allow_unpriv = std::env::var("NETGUARD_ALLOW_UNPRIVILEGED_DAEMON")
        .ok()
        .is_some_and(|v| v == "1");
    if !allow_unpriv {
        let cred = stream
            .peer_cred()
            .map_err(|e| format!("无法校验特权守护进程套接字身份: {e}"))?;
        if cred.uid() != 0 {
            return Err(format!(
                "安全拒绝：守护进程套接字由非特权 UID ({}) 监听，拒绝建立 IPC 通信。",
                cred.uid()
            ));
        }
    }

    let (reader, mut writer) = stream.into_split();
    let mut payload = serde_json::to_string(request).map_err(|e| e.to_string())?;
    payload.push('\n');
    let write_res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        writer.write_all(payload.as_bytes()),
    )
    .await;
    zeroize_secret_string(&mut payload);
    write_res
        .map_err(|_| "IPC 请求发送超时。".to_string())?
        .map_err(|_| "IPC 请求发送失败。".to_string())?;
    let mut line = String::new();
    let mut buf = BufReader::new(reader);
    tokio::time::timeout(std::time::Duration::from_secs(25), buf.read_line(&mut line))
        .await
        .map_err(|_| "等待守护进程 IPC 响应超时。".to_string())?
        .map_err(|_| "IPC 响应读取失败。".to_string())?;
    serde_json::from_str(&line).map_err(|_| "IPC 响应格式无效。".to_string())
}

#[cfg(target_os = "macos")]
fn resolve_macos_read_socket() -> String {
    if let Ok(custom) = std::env::var("NETGUARD_SOCKET") {
        if !custom.trim().is_empty() {
            return custom;
        }
    }
    let read_sock = "/var/run/netguard/read.sock";
    if Path::new(read_sock).exists() {
        read_sock.to_string()
    } else {
        "/var/run/netguard/daemon.sock".to_string()
    }
}

#[cfg(target_os = "macos")]
fn resolve_macos_admin_socket() -> String {
    if let Ok(custom) = std::env::var("NETGUARD_SOCKET") {
        if !custom.trim().is_empty() {
            return custom;
        }
    }
    let admin_sock = "/var/run/netguard/admin.sock";
    if Path::new(admin_sock).exists() {
        admin_sock.to_string()
    } else {
        "/var/run/netguard/daemon.sock".to_string()
    }
}

#[cfg(target_os = "macos")]
async fn run_elevated_ctl_file_macos(
    subcommand: &str,
    payload: &str,
) -> Result<DaemonResponse, String> {
    let ctl_bin = macos_os_bridge::resolve_ctl_binary_macos();
    let channel_dir = macos_os_bridge::private_ipc_channel_dir()?;
    let nonce = uuid::Uuid::new_v4().to_string();
    let in_guard = macos_os_bridge::ZeroizingTempFile::create_protected(
        channel_dir.join(format!("ng-req-{nonce}.json")),
        payload.as_bytes(),
    )?;
    let out_guard = macos_os_bridge::ZeroizingTempFile::create_protected(
        channel_dir.join(format!("ng-resp-{nonce}.json")),
        b"",
    )?;

    let in_str = in_guard
        .path()
        .to_str()
        .ok_or_else(|| "临时请求路径包含无效 UTF-8 字符".to_string())?
        .to_string();
    let out_str = out_guard
        .path()
        .to_str()
        .ok_or_else(|| "临时响应路径包含无效 UTF-8 字符".to_string())?
        .to_string();
    let mut args = Vec::new();
    let custom_sock = std::env::var("NETGUARD_SOCKET").ok();
    if let Some(ref s) = custom_sock {
        if !s.trim().is_empty() {
            args.push("--socket");
            args.push(s.as_str());
        }
    }
    args.extend_from_slice(&[subcommand, "--input", &in_str, "--output", &out_str]);

    let exit_code = macos_os_bridge::run_elevated_executable(
        &ctl_bin,
        &args,
        std::time::Duration::from_secs(60),
    )
    .await?;

    if exit_code == 0 {
        let text = std::fs::read_to_string(out_guard.path())
            .map_err(|_| "未收到 macOS 提权助手响应。".to_string())?;
        serde_json::from_str(text.trim())
            .map_err(|_| "macOS 提权助手返回了无效的 IPC JSON。".to_string())
    } else {
        Err("管理员授权操作未完成或 netguardd 守护进程未启动。".to_string())
    }
}

#[cfg(target_os = "macos")]
async fn send_ipc(request: &DaemonRequest) -> Result<DaemonResponse, String> {
    // SAFETY: Standard POSIX geteuid call.
    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_mutating_request(request) {
        return send_ipc_direct(&resolve_macos_read_socket(), request).await;
    }
    if is_root {
        return send_ipc_direct(&resolve_macos_admin_socket(), request).await;
    }
    let mut payload = serde_json::to_string(request).map_err(|e| e.to_string())?;
    let res = run_elevated_ctl_file_macos("rpc-file", &payload).await;
    zeroize_secret_string(&mut payload);
    res
}

#[cfg(all(unix, not(target_os = "macos")))]
async fn send_ipc(request: &DaemonRequest) -> Result<DaemonResponse, String> {
    let socket_path = std::env::var("NETGUARD_SOCKET")
        .unwrap_or_else(|_| "/run/netguard/daemon.sock".to_string());

    // SAFETY: Standard POSIX geteuid call.
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root || !is_mutating_request(request) {
        return send_ipc_direct(&socket_path, request).await;
    }

    // Elevate mutating requests cleanly via Polkit (`pkexec /usr/local/bin/netguard-ctl rpc-stdin`),
    // passing the JSON payload over private stdin so node credentials never appear in argv.
    let ctl_bin = resolve_ctl_binary();
    let payload = serde_json::to_string(request).map_err(|e| e.to_string())?;
    let mut child = tokio::process::Command::new("/usr/bin/pkexec")
        .args([&ctl_bin, "--socket", &socket_path, "rpc-stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法调用系统 Polkit 提权程序 pkexec: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{payload}\n").as_bytes())
            .await
            .map_err(|_| "向提权助手发送请求失败。".to_string())?;
        let _ = stdin.shutdown().await;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("等待管理员授权结果失败: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if output.status.code() == Some(126) || output.status.code() == Some(127) {
            return Err("已取消管理员授权，本次操作未执行。".to_string());
        }
        return Err(if stderr.is_empty() {
            "管理员提权执行失败，请确认 netguardd 服务已启动。".to_string()
        } else {
            format!("提权执行失败: {stderr}")
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim())
        .map_err(|_| "提权助手返回了无效的 IPC 响应格式。".to_string())
}

#[cfg(windows)]
fn is_mutating_request_win(req: &DaemonRequest) -> bool {
    !matches!(
        req,
        DaemonRequest::Status {}
            | DaemonRequest::ListEngines {}
            | DaemonRequest::DiscoverClients {}
            | DaemonRequest::ListConnections {}
            | DaemonRequest::HealthCheck {}
    )
}

#[cfg(windows)]
fn resolve_ctl_binary_win() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("netguard-ctl.exe");
            if sibling.is_file() {
                return sibling.display().to_string();
            }
        }
    }
    r"C:\Program Files\NetGuard\netguard-ctl.exe".to_string()
}

#[cfg(windows)]
async fn send_named_pipe(
    pipe: &str,
    request: &DaemonRequest,
) -> Result<DaemonResponse, std::io::Error> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let mut attempts = 0u32;
    let client = loop {
        // SECURITY_IDENTIFICATION (0x0001_0000): 禁止管道服务端模拟客户端令牌提升权限。
        match ClientOptions::new()
            .security_qos_flags(0x0001_0000)
            .open(pipe)
        {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(231) && attempts < 20 => {
                // ERROR_PIPE_BUSY: wait briefly while daemon prepares the next pipe instance.
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    };
    win_os_bridge::verify_named_pipe_server(&client)?;
    let (reader, mut writer) = tokio::io::split(client);
    let mut payload = serde_json::to_string(request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;
    let mut line = String::new();
    BufReader::new(reader).read_line(&mut line).await?;
    serde_json::from_str(&line).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(windows)]
async fn run_elevated_ctl_file(subcommand: &str, payload: &str) -> Result<DaemonResponse, String> {
    // 非管理员桌面用户通过专用受保护 DACL 通道目录 + 固定提权助手触发系统 UAC，RAII 守卫确保失败/拒绝时必定清零删除。
    let ctl_bin = std::path::PathBuf::from(resolve_ctl_binary_win());
    let channel_dir = win_os_bridge::private_ipc_channel_dir()?;
    let nonce = uuid::Uuid::new_v4().to_string();
    let in_guard = win_os_bridge::ZeroizingTempFile::create_protected(
        channel_dir.join(format!("ng-req-{nonce}.json")),
        payload.as_bytes(),
    )?;
    let out_guard = win_os_bridge::ZeroizingTempFile::create_protected(
        channel_dir.join(format!("ng-resp-{nonce}.json")),
        b"",
    )?;

    let arg_line = format!(
        "{subcommand} --input \"{}\" --output \"{}\"",
        in_guard.path().display(),
        out_guard.path().display()
    );
    let exit_code = win_os_bridge::run_elevated_executable(
        &ctl_bin,
        &arg_line,
        std::time::Duration::from_secs(60),
    )
    .await?;

    if exit_code == 0 {
        let text = std::fs::read_to_string(out_guard.path())
            .map_err(|_| "未收到 UAC 提权助手响应。".to_string())?;
        serde_json::from_str(text.trim())
            .map_err(|_| "UAC 提权助手返回了无效的 IPC JSON。".to_string())
    } else {
        Err("管理员提权操作未完成或 NetGuardService 未启动。".to_string())
    }
}

#[cfg(windows)]
async fn send_ipc(request: &DaemonRequest) -> Result<DaemonResponse, String> {
    let mutating = is_mutating_request_win(request);
    let pipe = if mutating {
        r"\\.\pipe\netguard-admin"
    } else {
        r"\\.\pipe\netguard-read"
    };

    match send_named_pipe(pipe, request).await {
        Ok(resp) => Ok(resp),
        Err(err) if mutating && err.kind() == std::io::ErrorKind::PermissionDenied => {
            let payload = serde_json::to_string(request).map_err(|e| e.to_string())?;
            run_elevated_ctl_file("rpc-file", &payload).await
        }
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
            Err(format!("守护进程返回了无效的 IPC 响应格式: {err}"))
        }
        Err(err) => Err(format!(
            "无法连接 Windows 特权服务 NetGuardService（{err}），请确认服务已启动（以管理员运行 netguardd.exe service install）。"
        )),
    }
}

fn resolve_host_blocking(host: &str) -> Result<IpAddr, PolicyError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let addrs = (host, 443)
        .to_socket_addrs()
        .map_err(|e| PolicyError::DohFailed(format!("无法解析域名 {host}: {e}")))?;
    addrs
        .map(|a| a.ip())
        .find(|ip| ip.is_ipv4())
        .ok_or_else(|| PolicyError::DohFailed(format!("域名 {host} 未返回 IPv4 地址")))
}

fn extract_clash_handover(
    raw: &str,
    config_path: Option<&Path>,
    client_kind: ExternalClientKind,
    restore_tun_on_disable: bool,
) -> Option<ExternalHandoverSpec> {
    let doc: serde_yaml::Value = serde_yaml::from_str(raw).ok()?;
    let configured = doc
        .get("external-controller")
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            doc.get("external-controller-unix")
                .and_then(serde_yaml::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|p| {
                    if p.starts_with("unix://") {
                        p.to_string()
                    } else {
                        format!("unix://{p}")
                    }
                })
        });
    let controller_addr =
        guard_discovery::resolve_effective_clash_controller(configured, config_path);
    let controller_secret = doc
        .get("secret")
        .and_then(serde_yaml::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    controller_addr.map(|addr| ExternalHandoverSpec {
        client_kind,
        controller_addr: Some(addr),
        controller_secret,
        restore_on_disable: restore_tun_on_disable,
    })
}

async fn resolve_domains_via_local_socks(
    domains: &[String],
    socks_port: u16,
) -> HashMap<String, IpAddr> {
    let cfg = Socks5Config {
        addr: SocketAddr::from(([127, 0, 0, 1], socks_port)),
        auth: None,
    };
    let mut cache = HashMap::new();
    for domain in domains {
        if domain.parse::<IpAddr>().is_ok() || cache.contains_key(domain) {
            continue;
        }
        if let Ok(ipv4) = resolve_domain_consensus_via_socks5(
            &cfg,
            domain,
            (Ipv4Addr::new(1, 1, 1, 1), 53),
            (Ipv4Addr::new(8, 8, 8, 8), 53),
        )
        .await
        {
            cache.insert(domain.clone(), IpAddr::V4(ipv4));
        }
    }
    cache
}

#[tauri::command]
async fn guard_status() -> Result<StatusSnapshot, String> {
    match send_ipc(&DaemonRequest::Status {}).await? {
        DaemonResponse::Status(snapshot) => Ok(snapshot),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("守护进程返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_list_engines() -> Result<Vec<EngineInfo>, String> {
    match send_ipc(&DaemonRequest::ListEngines {}).await? {
        DaemonResponse::Engines { engines } => Ok(engines),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("守护进程返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_discover_clients() -> Result<Vec<DiscoveredClient>, String> {
    // 优先在桌面端进程内执行毫秒级原生扫描（Unix 下仅扫描当前登录用户 $HOME），并仅合并守护进程侧同样处于活跃运行态的额外实例。
    let scoped_homes: Vec<std::path::PathBuf> = {
        #[cfg(unix)]
        {
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .into_iter()
                .collect()
        }
        #[cfg(not(unix))]
        {
            Vec::new()
        }
    };
    let mut local = guard_discovery::discover_local_clients(&scoped_homes).await;
    if let Ok(Ok(DaemonResponse::Clients {
        clients: daemon_clients,
    })) = tokio::time::timeout(
        std::time::Duration::from_millis(800),
        send_ipc(&DaemonRequest::DiscoverClients {}),
    )
    .await
    {
        for dc in daemon_clients {
            let is_running = dc.display_name.contains("运行中")
                || dc.tun_currently_enabled
                || dc.can_auto_handover;
            if is_running
                && Path::new(&dc.config_path).is_file()
                && !local
                    .iter()
                    .any(|existing| existing.config_path.eq_ignore_ascii_case(&dc.config_path))
            {
                local.push(dc);
            }
        }
    }
    Ok(local)
}

#[tauri::command]
async fn guard_list_nodes(
    vault: State<'_, Mutex<VaultState>>,
) -> Result<Vec<SanitizedNodeSummary>, String> {
    let guard = vault
        .lock()
        .map_err(|_| "内部节点保险库锁定失败".to_string())?;
    Ok(guard.nodes.iter().map(NodeSpec::sanitized).collect())
}

async fn maybe_fetch_subscription_url(raw_payload: &str) -> Result<String, String> {
    let trimmed = raw_payload.trim();
    let is_single_http_url = !trimmed.contains('\n')
        && !trimmed.contains('\r')
        && (trimmed.starts_with("https://") || trimmed.starts_with("http://"));
    if !is_single_http_url {
        return Ok(raw_payload.to_string());
    }

    #[cfg(windows)]
    {
        // Windows 使用进程内原生 WinHTTP 请求（自动继承系统代理，限制 4 MiB 与 20s 超时），
        // 含认证 Token 的订阅链接 100% 留在受控进程内存，绝不进入任何外部子进程命令行参数！
        let bytes = win_os_bridge::winhttp_fetch_bytes(trimmed, None, 4 * 1024 * 1024, 20)
            .await
            .map_err(|e| {
                format!(
                    "订阅链接拉取失败（{e}；若需代理访问可先开启本机代理后重试，或复制订阅配置全文后使用「从剪贴板导入」）。"
                )
            })?;
        String::from_utf8(bytes)
            .map_err(|_| "订阅链接返回的内容不是有效的 UTF-8 文本格式。".to_string())
    }

    #[cfg(not(windows))]
    {
        if trimmed.contains('"') || trimmed.chars().any(char::is_control) {
            return Err("订阅链接包含非法字符。".to_string());
        }
        // Unix 平台通过 stdin 传递 curl 配置（--config -），避免订阅 URL 暴露在进程命令行参数。
        let mut child = tokio::process::Command::new("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "12",
                "--max-time",
                "20",
                "--max-filesize",
                "4194304",
                "-H",
                "User-Agent: ClashMeta/1.19 NetGuard/0.1",
                "--config",
                "-",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("无法执行订阅拉取: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin
                .write_all(format!("url = \"{trimmed}\"\n").as_bytes())
                .await;
            let _ = stdin.shutdown().await;
        }
        let out = child
            .wait_with_output()
            .await
            .map_err(|e| format!("等待订阅响应失败: {e}"))?;
        if !out.status.success() || out.stdout.is_empty() {
            return Err(
                "订阅链接拉取失败或响应为空（请确认链接有效，或直接导入订阅配置全文）。"
                    .to_string(),
            );
        }
        String::from_utf8(out.stdout)
            .map_err(|_| "订阅链接返回的内容不是有效的 UTF-8 文本格式。".to_string())
    }
}

fn parse_nodes_smart(requested_format: &str, payload: &str) -> Result<Vec<NodeSpec>, PolicyError> {
    let try_format = |fmt: &str| match fmt {
        "clash_yaml" => import_clash_yaml(payload, resolve_host_blocking),
        "v2ray_uri" => import_uri_lines(payload, resolve_host_blocking),
        "xray_json" => import_xray_json(payload, resolve_host_blocking),
        "singbox_json" => import_singbox_json(payload, resolve_host_blocking),
        other => Err(PolicyError::ImportFailed(format!(
            "不支持的导入格式: {other}"
        ))),
    };

    let primary = try_format(requested_format);
    if let Ok(ref nodes) = primary {
        if !nodes.is_empty() {
            return primary;
        }
    }

    // 当用户选错下拉框格式、或订阅链接返回的内容格式与所选不一致时，自动按内容特征尝试其余格式。
    let trimmed = payload.trim_start();
    let fallback_order: &[&str] = if trimmed.starts_with('{') {
        &["xray_json", "singbox_json", "clash_yaml", "v2ray_uri"]
    } else if trimmed.contains("proxies:")
        || trimmed.contains("Proxy:")
        || trimmed.starts_with("- name:")
    {
        &["clash_yaml", "v2ray_uri", "xray_json", "singbox_json"]
    } else {
        &["v2ray_uri", "clash_yaml", "xray_json", "singbox_json"]
    };

    for &fmt in fallback_order {
        if fmt == requested_format {
            continue;
        }
        if let Ok(nodes) = try_format(fmt) {
            if !nodes.is_empty() {
                return Ok(nodes);
            }
        }
    }
    primary
}

async fn import_raw_payload_into_vault(
    source_format: &str,
    raw_payload: &str,
    vault: &State<'_, Mutex<VaultState>>,
) -> Result<Vec<SanitizedNodeSummary>, String> {
    let mut content = maybe_fetch_subscription_url(raw_payload).await?;
    let parsed_res = parse_nodes_smart(source_format, &content).map_err(|e| e.to_string());
    // 解析完成后立即使用 volatile 写屏障擦除内存中的明文订阅缓冲。
    zeroize_secret_string(&mut content);
    let parsed = parsed_res?;

    if parsed.is_empty() {
        return Err(
            "未能从提交内容中解析出任何有效且启用 TLS 校验的节点（注意：跳过 skip-cert-verify=true 及未开启 TLS 的节点）。"
                .to_string(),
        );
    }

    let mut guard = vault
        .lock()
        .map_err(|_| "内部节点保险库锁定失败".to_string())?;
    let mut next_vault = guard.clone();
    for node in parsed {
        if let Some(slot) = next_vault.nodes.iter_mut().find(|n| n.id == node.id) {
            *slot = node;
        } else {
            next_vault.nodes.push(node);
        }
    }
    // 必须先完成磁盘加密原子提交，再更新内存快照，杜绝持久化失败却向前端返回成功。
    persist_vault(&next_vault)?;
    *guard = next_vault;
    Ok(guard.nodes.iter().map(NodeSpec::sanitized).collect())
}

#[tauri::command]
async fn guard_import_nodes(
    mut request: ImportRequestDto,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<Vec<SanitizedNodeSummary>, String> {
    let res =
        import_raw_payload_into_vault(request.source_format.as_str(), &request.payload, &vault)
            .await;
    zeroize_secret_string(&mut request.payload);
    res
}

#[tauri::command]
async fn guard_import_from_clipboard(
    source_format: String,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<Vec<SanitizedNodeSummary>, String> {
    #[cfg(windows)]
    {
        let mut clip = win_os_bridge::read_clipboard_unicode_text()?;
        let res = import_raw_payload_into_vault(source_format.as_str(), &clip, &vault).await;
        zeroize_secret_string(&mut clip);
        res
    }
    #[cfg(target_os = "macos")]
    {
        let mut clip = macos_os_bridge::read_clipboard_unicode_text()?;
        let res = import_raw_payload_into_vault(source_format.as_str(), &clip, &vault).await;
        zeroize_secret_string(&mut clip);
        res
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (source_format, vault);
        Err("当前系统环境暂不支持原生剪贴板直读，请使用手动输入框导入。".to_string())
    }
}

#[tauri::command]
async fn guard_import_from_client(
    client_id: String,
    node_names: Vec<String>,
    restore_tun_on_disable: bool,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<Vec<SanitizedNodeSummary>, String> {
    if node_names.is_empty() {
        return Err("请至少选择一个节点。".to_string());
    }
    // 优先通过特权守护进程枚举经核验的客户端路径（支持以管理员身份在任意盘符运行的便携版 v2rayN / FlClash / Clash Verge）。
    let mut clients = guard_discover_clients().await.unwrap_or_default();
    if !clients.iter().any(|c| c.client_id == client_id) {
        let local_clients = guard_discovery::discover_local_clients(&[]).await;
        for c in local_clients {
            if !clients
                .iter()
                .any(|existing| existing.client_id == c.client_id)
            {
                clients.push(c);
            }
        }
    }
    let client = clients
        .into_iter()
        .find(|c| c.client_id == client_id)
        .ok_or_else(|| "未找到对应的本机代理客户端配置，请点击「重新扫描」后重试。".to_string())?;

    let path = Path::new(&client.config_path);
    let meta = std::fs::metadata(path).map_err(|e| format!("读取客户端配置元数据失败: {e}"))?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err("客户端配置文件超过 4 MiB 安全上限。".to_string());
    }
    let mut raw = std::fs::read_to_string(path).map_err(|e| format!("读取客户端配置失败: {e}"))?;

    // 仅针对用户本次勾选且 server 为域名的节点尝试经本地 SOCKS5 双 DNS 共识解析，避免全表大量节点串行阻塞。
    let mut pre_resolved = HashMap::new();
    if let Some(port) = client.local_socks_port {
        let mut selected_domains = Vec::new();
        if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&raw) {
            if let Some(proxies) = doc
                .get("proxies")
                .or_else(|| doc.get("Proxy"))
                .and_then(serde_yaml::Value::as_sequence)
            {
                for p in proxies {
                    let name = p.get("name").and_then(serde_yaml::Value::as_str);
                    let server = p.get("server").and_then(serde_yaml::Value::as_str);
                    if let (Some(n), Some(s)) = (name, server) {
                        if node_names.iter().any(|want| want == n) && s.parse::<IpAddr>().is_err() {
                            selected_domains.push(s.to_string());
                        }
                    }
                }
            }
        }
        if !selected_domains.is_empty() {
            pre_resolved = resolve_domains_via_local_socks(&selected_domains, port).await;
        }
    }

    let placeholder = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let resolver = |host: &str| -> Result<IpAddr, PolicyError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        if let Some(&ip) = pre_resolved.get(host) {
            return Ok(ip);
        }
        // 对未被选中的无关域名节点不发起阻塞 DNS 查询，仅对必要节点解析。
        resolve_host_blocking(host).or(Ok(placeholder))
    };

    let all_nodes_res = match client.client_kind {
        ExternalClientKind::V2RayN => {
            if client.config_path.to_ascii_lowercase().contains("sing_box") {
                import_singbox_json(&raw, resolver)
            } else {
                import_xray_json(&raw, resolver).or_else(|_| import_singbox_json(&raw, resolver))
            }
        }
        ExternalClientKind::Nekoray | ExternalClientKind::Hiddify => {
            import_singbox_json(&raw, resolver)
        }
        _ => import_clash_yaml(&raw, resolver),
    }
    .map_err(|e| e.to_string());
    let handover = extract_clash_handover(
        &raw,
        Some(Path::new(&client.config_path)),
        client.client_kind,
        restore_tun_on_disable,
    );
    zeroize_secret_string(&mut raw);
    let all_nodes = all_nodes_res?;

    // 严格按 node_names 传入顺序保留（使真实活跃节点始终排在首位作为主节点，其余作为自动故障转移备用节点），并排除未能解析出真实 IP 的占位节点。
    let mut picked: Vec<NodeSpec> = Vec::new();
    for want_name in &node_names {
        if let Some(node) = all_nodes
            .iter()
            .find(|n| &n.name == want_name && n.pinned_ip != placeholder)
        {
            if !picked.iter().any(|existing| existing.id == node.id) {
                picked.push(node.clone());
            }
        }
        if picked.len() >= 8 {
            break;
        }
    }
    if picked.is_empty() {
        return Err(
            "所选节点均未通过安全校验或域名无法解析（需启用 TLS/SNI 且公网地址可达）。".to_string(),
        );
    }

    let mut guard = vault
        .lock()
        .map_err(|_| "内部节点保险库锁定失败".to_string())?;
    let mut next_vault = guard.clone();
    for node in picked.into_iter().rev() {
        next_vault.nodes.retain(|existing| existing.id != node.id);
        next_vault.nodes.insert(0, node);
    }
    next_vault.handover = handover;
    persist_vault(&next_vault)?;
    *guard = next_vault;
    Ok(guard.nodes.iter().map(NodeSpec::sanitized).collect())
}

#[tauri::command]
async fn guard_list_connections() -> Result<ConnectionsSnapshot, String> {
    match send_ipc(&DaemonRequest::ListConnections {}).await? {
        DaemonResponse::Connections(snapshot) => Ok(snapshot),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("获取实时连接快照返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_close_connection(id: String) -> Result<ConnectionsSnapshot, String> {
    match send_ipc(&DaemonRequest::CloseConnection { id }).await? {
        DaemonResponse::Connections(snapshot) => Ok(snapshot),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("断开连接返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_close_all_connections() -> Result<ConnectionsSnapshot, String> {
    match send_ipc(&DaemonRequest::CloseAllConnections {}).await? {
        DaemonResponse::Connections(snapshot) => Ok(snapshot),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("全部断开连接返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_update_lan_policy(
    expected_version: u64,
    lan_policy: LanPolicy,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<StatusSnapshot, String> {
    {
        let mut guard = vault
            .lock()
            .map_err(|_| "内部节点保险库锁定失败".to_string())?;
        let mut next_vault = guard.clone();
        next_vault.lan_policy = Some(lan_policy.clone());
        persist_vault(&next_vault)?;
        *guard = next_vault;
    }
    let op_id = uuid::Uuid::new_v4().to_string();
    match send_ipc(&DaemonRequest::UpdateLanPolicy {
        operation_id: op_id,
        expected_version,
        lan_policy,
    })
    .await?
    {
        DaemonResponse::Status(snapshot) => Ok(snapshot),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("更新局域网策略返回了非预期响应。".to_string()),
    }
}

fn build_profile_from_vault(
    vault: &State<'_, Mutex<VaultState>>,
    node_ids: &[String],
) -> Result<(String, Option<LanPolicy>, Option<ExternalHandoverSpec>), String> {
    let guard = vault
        .lock()
        .map_err(|_| "内部节点保险库锁定失败".to_string())?;
    // 严格保持用户传入的 node_ids 主备优先顺序（使真实活跃节点始终排在 guard-1 首位）。
    let mut selected: Vec<NodeSpec> = Vec::new();
    for want_id in node_ids {
        if let Some(n) = guard.nodes.iter().find(|n| &n.id == want_id) {
            if !selected.iter().any(|existing| existing.id == n.id) {
                selected.push(n.clone());
            }
        }
    }
    if selected.is_empty() {
        return Err("请先导入并至少选择一个代理节点。".to_string());
    }
    let profile = IsolationProfile {
        nodes: selected,
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: Vec::new(),
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    let json = serde_json::to_string(&profile).map_err(|e| e.to_string())?;
    Ok((json, guard.lan_policy.clone(), guard.handover.clone()))
}

fn preferred_capture_mode(engine: EngineKind) -> CaptureMode {
    #[cfg(windows)]
    {
        if engine == EngineKind::Mihomo {
            return CaptureMode::NativeTun;
        }
    }
    let _ = engine;
    CaptureMode::UnifiedTunSocks5
}

#[tauri::command]
async fn guard_enable(
    engine: EngineKind,
    node_ids: Vec<String>,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<StatusSnapshot, String> {
    let (profile_json, lan_policy, handover) = build_profile_from_vault(&vault, &node_ids)?;
    let prepare_req = DaemonRequest::Prepare {
        operation_id: uuid::Uuid::new_v4().to_string(),
        engine,
        capture_mode: preferred_capture_mode(engine),
        uplink_mode: UplinkMode::AutoPhysical,
        lan_remote_ports: None,
        lan_policy,
        handover,
        profile_json,
    };

    // Windows 非管理员桌面端将 Prepare -> Arm -> Activate 合并为单次 UAC 提权执行，避免连续弹 3 次 UAC 框。
    #[cfg(windows)]
    let prep = match send_named_pipe(r"\\.\pipe\netguard-admin", &prepare_req).await {
        Ok(resp) => resp,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            let flow_payload = serde_json::json!({
                "flow": "enable",
                "prepare": prepare_req,
            })
            .to_string();
            return match run_elevated_ctl_file("rpc-flow-file", &flow_payload).await? {
                DaemonResponse::Status(s) => {
                    if s.phase != Phase::Normal {
                        win_os_bridge::suspend_conflicting_user_proxy();
                    }
                    Ok(s)
                }
                DaemonResponse::Error { message, .. } => Err(message),
                _ => Err("开启隔离提权流程返回了非预期响应。".to_string()),
            };
        }
        Err(_) => {
            return Err(
                "无法连接 Windows 特权服务 NetGuardService，请确认服务已启动（以管理员运行 netguardd.exe service install）。"
                    .to_string(),
            );
        }
    };

    #[cfg(target_os = "macos")]
    {
        // macOS 非 root 桌面端同样将 Prepare -> Arm -> Activate 合并为单次 Touch ID / 管理员授权执行。
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            let mut flow_payload = serde_json::json!({
                "flow": "enable",
                "prepare": prepare_req,
            })
            .to_string();
            let flow_res = run_elevated_ctl_file_macos("rpc-flow-file", &flow_payload).await;
            zeroize_secret_string(&mut flow_payload);
            return match flow_res? {
                DaemonResponse::Status(s) => Ok(s),
                DaemonResponse::Error { message, .. } => Err(message),
                _ => Err("开启隔离提权流程返回了非预期响应。".to_string()),
            };
        }
    }

    #[cfg(not(windows))]
    let prep = send_ipc(&prepare_req).await?;

    let (plan_id, version) = match prep {
        DaemonResponse::Prepared {
            plan_id,
            policy_version,
            ..
        } => (plan_id, policy_version),
        DaemonResponse::Error { message, .. } => return Err(message),
        _ => return Err("Prepare 阶段返回了非预期响应。".to_string()),
    };

    // 2. Arm（先锁定操作系统内核防火墙）
    let armed = send_ipc(&DaemonRequest::Arm {
        operation_id: uuid::Uuid::new_v4().to_string(),
        plan_id: plan_id.clone(),
        expected_version: version,
    })
    .await?;
    let armed_ver = match armed {
        DaemonResponse::Status(s) => s.policy_version,
        DaemonResponse::Error { message, .. } => return Err(message),
        _ => return Err("Arm 阶段返回了非预期响应。".to_string()),
    };

    // 3. Activate（零泄露外部 TUN 交接 -> 启动 ng0 与代理核心）
    match send_ipc(&DaemonRequest::Activate {
        operation_id: uuid::Uuid::new_v4().to_string(),
        plan_id,
        expected_version: armed_ver,
    })
    .await?
    {
        DaemonResponse::Status(s) => {
            #[cfg(windows)]
            if s.phase != Phase::Normal {
                win_os_bridge::suspend_conflicting_user_proxy();
            }
            Ok(s)
        }
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("Activate 阶段返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_rotate(
    engine: EngineKind,
    node_ids: Vec<String>,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<StatusSnapshot, String> {
    let current = guard_status().await?;
    let (profile_json, _, _) = build_profile_from_vault(&vault, &node_ids)?;
    match send_ipc(&DaemonRequest::RotateOrSwitch {
        operation_id: uuid::Uuid::new_v4().to_string(),
        expected_version: current.policy_version,
        engine,
        capture_mode: preferred_capture_mode(engine),
        profile_json,
    })
    .await?
    {
        DaemonResponse::Status(s) => Ok(s),
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("热切换阶段返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_disable() -> Result<StatusSnapshot, String> {
    let current = guard_status().await?;
    let begin_req = DaemonRequest::BeginDisable {
        operation_id: uuid::Uuid::new_v4().to_string(),
        expected_version: current.policy_version,
    };

    // Windows 非管理员桌面端将 Status -> BeginDisable -> FinishDisable 合并为单次 UAC 提权执行。
    #[cfg(windows)]
    let bd = match send_named_pipe(r"\\.\pipe\netguard-admin", &begin_req).await {
        Ok(resp) => resp,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return match run_elevated_ctl_file("rpc-flow-file", r#"{"flow":"disable"}"#).await? {
                DaemonResponse::Status(s) => {
                    if s.phase == Phase::Normal {
                        win_os_bridge::restore_suspended_user_proxy();
                    }
                    Ok(s)
                }
                DaemonResponse::Error { message, .. } => Err(message),
                _ => Err("关闭隔离提权流程返回了非预期响应。".to_string()),
            };
        }
        Err(_) => {
            return Err(
                "无法连接 Windows 特权服务 NetGuardService，请确认服务已启动（以管理员运行 netguardd.exe service install）。"
                    .to_string(),
            );
        }
    };

    #[cfg(target_os = "macos")]
    {
        // macOS 非 root 桌面端将 Status -> BeginDisable -> FinishDisable 合并为单次 Touch ID / 管理员授权执行。
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            return match run_elevated_ctl_file_macos("rpc-flow-file", r#"{"flow":"disable"}"#)
                .await?
            {
                DaemonResponse::Status(s) => Ok(s),
                DaemonResponse::Error { message, .. } => Err(message),
                _ => Err("关闭隔离提权流程返回了非预期响应。".to_string()),
            };
        }
    }

    #[cfg(not(windows))]
    let bd = send_ipc(&begin_req).await?;

    let next_ver = match bd {
        DaemonResponse::Status(s) => s.policy_version,
        DaemonResponse::Error { message, .. } => return Err(message),
        _ => return Err("BeginDisable 阶段返回了非预期响应。".to_string()),
    };

    match send_ipc(&DaemonRequest::FinishDisable {
        operation_id: uuid::Uuid::new_v4().to_string(),
        expected_version: next_ver,
    })
    .await?
    {
        DaemonResponse::Status(s) => {
            #[cfg(windows)]
            if s.phase == Phase::Normal {
                win_os_bridge::restore_suspended_user_proxy();
            }
            Ok(s)
        }
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("FinishDisable 阶段返回了非预期响应。".to_string()),
    }
}

#[tauri::command]
async fn guard_emergency_restore() -> Result<StatusSnapshot, String> {
    let op_id = uuid::Uuid::new_v4().to_string();
    match send_ipc(&DaemonRequest::EmergencyDisable {
        operation_id: op_id,
    })
    .await?
    {
        DaemonResponse::Status(snapshot) => {
            #[cfg(windows)]
            win_os_bridge::restore_suspended_user_proxy();
            Ok(snapshot)
        }
        DaemonResponse::Error { message, .. } => Err(message),
        _ => Err("应急恢复返回了非预期响应。".to_string()),
    }
}

fn format_utc_hms(unix_secs: u64) -> String {
    // Simple local-friendly HH:MM:SS label derived from unix timestamp.
    let secs_in_day = unix_secs % 86_400;
    let h = secs_in_day / 3600;
    let m = (secs_in_day % 3600) / 60;
    let s = secs_in_day % 60;
    format!("{h:02}:{m:02}:{s:02} UTC")
}

#[tauri::command]
async fn guard_run_diagnostics(
    client_timezone: Option<String>,
    client_language: Option<String>,
    vault: State<'_, Mutex<VaultState>>,
) -> Result<HomeDiagnosticsReport, String> {
    let status_snap = guard_status().await.ok();
    let ctx = match status_snap.as_ref() {
        Some(s) => guard_probe::DiagnosticsContext {
            isolation_active: s.phase == Phase::Active,
            guard_confirmed: s.guard_state == GuardState::Confirmed,
            physical_dns_blocked: s.phase != Phase::Normal && s.lan_policy.block_lan_dns,
            dropped_outbound_packets: s.firewall_counters.dropped_outbound_packets,
            kernel_ipv6_blocked: s.phase != Phase::Normal,
            client_timezone,
            client_language,
        },
        None => guard_probe::DiagnosticsContext {
            client_timezone,
            client_language,
            ..guard_probe::DiagnosticsContext::default()
        },
    };

    let report = guard_probe::run_home_diagnostics(ctx).await;

    if let Some(exit_ip) = report.ip_attributes.ip.clone() {
        let probed_id = status_snap
            .as_ref()
            .and_then(|s| s.proxy_probe.active_node_id.as_deref());
        let active_node_name = vault.lock().ok().and_then(|g| {
            probed_id
                .and_then(|id| g.nodes.iter().find(|n| n.id == id).map(|n| n.name.clone()))
                .or_else(|| g.nodes.first().map(|n| n.name.clone()))
        });
        let entry = IpHistoryEntry {
            id: uuid::Uuid::new_v4().to_string(),
            checked_at_unix: report.checked_at_unix,
            checked_at_label: format_utc_hms(report.checked_at_unix),
            phase: status_snap
                .as_ref()
                .map(|s| s.phase)
                .unwrap_or(Phase::Normal),
            engine: status_snap
                .as_ref()
                .map(|s| s.active_engine)
                .unwrap_or(EngineKind::Mihomo),
            node_name: active_node_name,
            exit_ip,
            country_code: report.ip_attributes.country_code.clone(),
            city: report.ip_attributes.city.clone(),
            ip_type: report.ip_attributes.ip_type,
            score: report.score.total,
            tier: report.score.tier.clone(),
        };
        let path = guard_probe::default_history_path();
        let _ = guard_probe::append_history(&path, entry);
    }

    Ok(report)
}

#[tauri::command]
async fn guard_get_ip_history() -> Result<Vec<IpHistoryEntry>, String> {
    let path = guard_probe::default_history_path();
    Ok(guard_probe::load_history(&path))
}

#[tauri::command]
async fn guard_clear_ip_history() -> Result<(), String> {
    let path = guard_probe::default_history_path();
    guard_probe::clear_history(&path);
    Ok(())
}

#[cfg(windows)]
fn resolve_daemon_binary_win() -> Option<std::path::PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("netguardd.exe");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let installed = std::path::PathBuf::from(r"C:\Program Files\NetGuard\netguardd.exe");
    if installed.is_file() {
        return Some(installed);
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn dir_is_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".ng-write-probe-{}", uuid::Uuid::new_v4()));
    match std::fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(windows)]
fn is_untrusted_user_engine_dir(dir: &Path) -> bool {
    let lower = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    lower.contains("\\appdata\\")
        || lower.ends_with("\\appdata")
        || lower.contains("\\temp\\")
        || lower.ends_with("\\temp")
        || lower.contains("\\tmp\\")
        || lower.ends_with("\\tmp")
        || lower.contains("\\downloads\\")
        || lower.ends_with("\\downloads")
        || lower.contains("\\users\\public\\")
}

/// 解析当前受控代理核心目录：
/// Windows 下优先使用守护进程认可的系统级受保护目录 `C:\ProgramData\NetGuard\engines`（若便携版位于受控目录且可写则使用同级 `engines/`），
/// 绝不将核心安装到普通用户可写的 `%LOCALAPPDATA%` 以杜绝跨权限边界加载。
fn resolve_writable_engines_dir() -> Result<std::path::PathBuf, String> {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if !is_untrusted_user_engine_dir(dir) {
                    let sibling = dir.join("engines");
                    if dir_is_writable(&sibling) {
                        return Ok(sibling);
                    }
                }
            }
        }
        Ok(std::path::PathBuf::from(r"C:\ProgramData\NetGuard\engines"))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(std::path::PathBuf::from(
            "/Library/Application Support/NetGuard/engines",
        ))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("engines");
                if dir_is_writable(&sibling) {
                    return Ok(sibling);
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let user_dir = std::path::PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("netguard")
                .join("engines");
            if dir_is_writable(&user_dir) {
                return Ok(user_dir);
            }
        }
        Err("无法创建可写的代理核心目录，请检查目录权限。".to_string())
    }
}

#[cfg(windows)]
fn service_qc_matches_binary(qc_stdout: &str, daemon_exe: &Path) -> bool {
    let target = daemon_exe
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    qc_stdout.lines().any(|line| {
        let Some((key, rest)) = line.trim().split_once(':') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("BINARY_PATH_NAME")
            && rest.to_ascii_lowercase().contains(&target)
    })
}

#[cfg(windows)]
async fn is_registered_service_for_binary(daemon_exe: &Path) -> bool {
    let sc_exe = std::env::var("SystemRoot")
        .map(|r| format!(r"{r}\System32\sc.exe"))
        .unwrap_or_else(|_| r"C:\Windows\System32\sc.exe".into());
    let mut cmd = tokio::process::Command::new(&sc_exe);
    cmd.creation_flags(0x0800_0000)
        .stdin(std::process::Stdio::null())
        .args(["qc", "NetGuardService"]);
    let Ok(Ok(output)) =
        tokio::time::timeout(std::time::Duration::from_secs(3), cmd.output()).await
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    service_qc_matches_binary(&stdout, daemon_exe)
}

#[cfg(any(windows, target_os = "macos"))]
fn daemon_status_matches_expected_sha(
    st: &StatusSnapshot,
    expected_sha: Option<&str>,
) -> Option<bool> {
    let Some(exp) = expected_sha else {
        return Some(true);
    };
    match st.daemon_sha256.as_deref() {
        Some(actual) if !actual.is_empty() => Some(actual.eq_ignore_ascii_case(exp)),
        _ => None,
    }
}

#[cfg(any(windows, target_os = "macos"))]
static ENSURE_DAEMON_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

#[tauri::command]
async fn guard_ensure_daemon() -> Result<String, String> {
    #[cfg(windows)]
    {
        let _guard = ENSURE_DAEMON_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;

        let Some(daemon_exe) = resolve_daemon_binary_win() else {
            if send_named_pipe(r"\\.\pipe\netguard-read", &DaemonRequest::Status {})
                .await
                .is_ok()
            {
                return Ok("已连接运行中的 NetGuard 守护进程。".to_string());
            }
            return Err(
                "未找到同级目录或安装目录下的 netguardd.exe，请重新解压便携包或运行安装器。"
                    .to_string(),
            );
        };

        let expected_sha = guard_policy::sha256_file(&daemon_exe).ok();
        let mut replace_stale = false;
        if let Ok(DaemonResponse::Status(st)) =
            send_named_pipe(r"\\.\pipe\netguard-read", &DaemonRequest::Status {}).await
        {
            // 优先核对守护进程通过管道返回的自身 SHA-256（避免普通权限桌面端对 LocalSystem 服务调用 OpenProcess 被拒绝而误判超时！）。
            let sha_matches = daemon_status_matches_expected_sha(&st, expected_sha.as_deref())
                .unwrap_or_else(|| {
                    expected_sha
                        .as_deref()
                        .map(win_os_bridge::running_daemon_matches_sha256)
                        .unwrap_or(true)
                });
            if st.phase == Phase::Normal {
                win_os_bridge::restore_suspended_user_proxy();
            }
            if sha_matches || st.phase != Phase::Normal {
                return Ok("已连接运行中的 NetGuard 守护进程。".to_string());
            }
            replace_stale = true;
        }

        // 通过固定受控提权助手 `netguard-ctl.exe ensure-daemon` 启动或平滑升级守护进程（零临时 `.ps1` 脚本）。
        let use_service = is_registered_service_for_binary(&daemon_exe).await;
        let ctl_bin = std::path::PathBuf::from(resolve_ctl_binary_win());
        let ctl_args = if use_service {
            format!(
                "ensure-daemon --daemon-exe \"{}\" --service",
                daemon_exe.display()
            )
        } else {
            format!("ensure-daemon --daemon-exe \"{}\"", daemon_exe.display())
        };

        match win_os_bridge::run_elevated_executable(
            &ctl_bin,
            &ctl_args,
            std::time::Duration::from_secs(60),
        )
        .await
        {
            Ok(0) => {}
            Ok(_) | Err(_) => {
                if send_named_pipe(r"\\.\pipe\netguard-read", &DaemonRequest::Status {})
                    .await
                    .is_ok()
                {
                    return Ok("已连接运行中的 NetGuard 守护进程。".to_string());
                }
                return Err(
                    "已取消管理员授权，守护进程未启动（可点击上方按钮随时重试）。".to_string(),
                );
            }
        }

        // 等待新守护进程命名管道就绪（最多 10 秒）。
        let mut ready = false;
        for _ in 0..50 {
            if let Ok(DaemonResponse::Status(st)) =
                send_named_pipe(r"\\.\pipe\netguard-read", &DaemonRequest::Status {}).await
            {
                let sha_ok = !replace_stale
                    || daemon_status_matches_expected_sha(&st, expected_sha.as_deref())
                        .unwrap_or(true);
                if sha_ok {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        if ready {
            if replace_stale {
                return Ok("已自动将后台旧版守护进程平滑升级为当前最新版本。".to_string());
            }
            return Ok("已成功启动特权守护进程并建立连接。".to_string());
        }
        Err("已触发守护进程启动但命名管道在 10 秒内未就绪，请检查安全软件拦截或以管理员手动运行 netguardd.exe serve。".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let _guard = ENSURE_DAEMON_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;

        let daemon_exe = macos_os_bridge::resolve_daemon_binary_macos();
        let expected_sha = daemon_exe
            .as_ref()
            .and_then(|p| guard_policy::sha256_file(p).ok());
        let mut replace_stale = false;

        if let Ok(DaemonResponse::Status(st)) =
            send_ipc_direct(&resolve_macos_read_socket(), &DaemonRequest::Status {}).await
        {
            let sha_matches =
                daemon_status_matches_expected_sha(&st, expected_sha.as_deref()).unwrap_or(true);
            if sha_matches || st.phase != Phase::Normal || daemon_exe.is_none() {
                return Ok("已连接运行中的 macOS NetGuard 守护进程。".to_string());
            }
            replace_stale = true;
        }

        let Some(daemon_bin) = daemon_exe else {
            return Err(
                "未找到同级目录或 /Library/PrivilegedHelperTools 下的 netguardd 二进制。"
                    .to_string(),
            );
        };

        let ctl_bin = macos_os_bridge::resolve_ctl_binary_macos();
        let daemon_str = daemon_bin
            .to_str()
            .ok_or_else(|| "netguardd 路径包含无效 UTF-8 字符".to_string())?
            .to_string();
        match macos_os_bridge::run_elevated_executable(
            &ctl_bin,
            &["ensure-daemon", "--daemon-exe", &daemon_str, "--service"],
            std::time::Duration::from_secs(60),
        )
        .await
        {
            Ok(0) => {}
            Ok(code) => {
                if send_ipc_direct(&resolve_macos_read_socket(), &DaemonRequest::Status {})
                    .await
                    .is_ok()
                {
                    return Ok("已连接运行中的 macOS NetGuard 守护进程。".to_string());
                }
                return Err(format!("部署 macOS 守护进程返回非零退出码 (exit={code})。"));
            }
            Err(err) => {
                if send_ipc_direct(&resolve_macos_read_socket(), &DaemonRequest::Status {})
                    .await
                    .is_ok()
                {
                    return Ok("已连接运行中的 macOS NetGuard 守护进程。".to_string());
                }
                return Err(err);
            }
        }

        for _ in 0..50 {
            if let Ok(DaemonResponse::Status(st)) =
                send_ipc_direct(&resolve_macos_read_socket(), &DaemonRequest::Status {}).await
            {
                let sha_ok = !replace_stale
                    || daemon_status_matches_expected_sha(&st, expected_sha.as_deref())
                        .unwrap_or(true);
                if sha_ok {
                    return Ok(if replace_stale {
                        "已自动将后台旧版 macOS 守护进程平滑升级为当前最新版本。".to_string()
                    } else {
                        "已成功部署并启动 macOS 特权守护进程。".to_string()
                    });
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        Err("已触发 macOS LaunchDaemon 部署但套接字在 10 秒内未就绪，请检查系统日志或运行 sudo netguardd serve。".to_string())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = send_ipc(&DaemonRequest::Status {}).await?;
        Ok("守护进程已在线。".to_string())
    }
}

#[tauri::command]
async fn guard_engines_dir() -> Result<String, String> {
    let dir = resolve_writable_engines_dir()?;
    Ok(dir.display().to_string())
}

#[tauri::command]
async fn guard_open_engines_dir() -> Result<String, String> {
    let dir = resolve_writable_engines_dir()?;
    let dir_str = dir.display().to_string();
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("无法打开引擎目录: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        let dir = resolve_writable_engines_dir()?;
        let open_target = if dir.is_dir() {
            dir
        } else {
            std::path::PathBuf::from("/Library/Application Support")
        };
        let _ = std::process::Command::new("open")
            .arg(&open_target)
            .spawn()
            .map_err(|e| format!("无法打开引擎目录: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("无法打开引擎目录: {e}"))?;
    }
    Ok(dir_str)
}

#[cfg(windows)]
fn pick_windows_release_asset(
    engine: EngineKind,
    assets: &[serde_json::Value],
) -> Option<(String, String)> {
    let mut candidates: Vec<(i32, String, String)> = Vec::new();
    for a in assets {
        let Some(name) = a.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(url) = a
            .get("browser_download_url")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".zip") {
            continue;
        }
        let score = match engine {
            EngineKind::Xray => {
                if lower == "xray-windows-64.zip" {
                    100
                } else if lower.contains("windows-64") && !lower.contains("arm") {
                    80
                } else {
                    0
                }
            }
            EngineKind::V2Ray => {
                if lower == "v2ray-windows-64.zip" {
                    100
                } else if lower.contains("windows-64") && !lower.contains("arm") {
                    80
                } else {
                    0
                }
            }
            EngineKind::Mihomo => {
                if lower.starts_with("mihomo-windows-amd64-compatible-") {
                    100
                } else if lower.starts_with("mihomo-windows-amd64-v")
                    && !lower.contains("go120")
                    && !lower.contains("go122")
                {
                    90
                } else if lower.contains("windows-amd64")
                    && !lower.contains("v1")
                    && !lower.contains("v2")
                    && !lower.contains("v3")
                {
                    80
                } else {
                    0
                }
            }
            EngineKind::SingBox => {
                if lower.contains("windows-amd64.zip")
                    && !lower.contains("legacy")
                    && !lower.contains("fips")
                {
                    100
                } else if lower.contains("windows-amd64") && !lower.contains("legacy") {
                    80
                } else {
                    0
                }
            }
            EngineKind::CustomBinary => 0,
        };
        if score > 0 {
            candidates.push((score, name.to_string(), url.to_string()));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    candidates.into_iter().next().map(|(_, n, u)| (n, u))
}

#[cfg(windows)]
fn find_extracted_engine_exe(root: &Path, engine: EngineKind) -> Option<std::path::PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !name.ends_with(".exe") {
                continue;
            }
            let matched = match engine {
                EngineKind::Xray => name == "xray.exe",
                EngineKind::V2Ray => name == "v2ray.exe",
                EngineKind::Mihomo => name == "mihomo.exe" || name.starts_with("mihomo-"),
                EngineKind::SingBox => name == "sing-box.exe",
                EngineKind::CustomBinary => false,
            };
            if matched {
                return Some(p);
            }
        }
    }
    None
}

#[tauri::command]
async fn guard_download_engine(engine: EngineKind) -> Result<Vec<EngineInfo>, String> {
    #[cfg(target_os = "macos")]
    {
        macos_os_bridge::download_and_install_macos_engine(engine).await?;
        guard_list_engines().await
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = engine;
        Err(
            "当前一键下载官方核心仅支持 Windows 与 macOS，Linux 请通过系统包管理器或手动放入引擎目录。"
                .to_string(),
        )
    }
    #[cfg(windows)]
    {
        let (repo, target_exe, ctl_engine_arg) = match engine {
            EngineKind::Xray => ("XTLS/Xray-core", "xray.exe", "xray"),
            EngineKind::V2Ray => ("v2fly/v2ray-core", "v2ray.exe", "v2ray"),
            EngineKind::Mihomo => ("MetaCubeX/mihomo", "mihomo.exe", "mihomo"),
            EngineKind::SingBox => ("SagerNet/sing-box", "sing-box.exe", "singbox"),
            EngineKind::CustomBinary => {
                return Err("CustomBinary 请手动指定本地自定义二进制路径。".to_string());
            }
        };

        let engines_dir = resolve_writable_engines_dir()?;
        let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");

        // 1. 进程内通过 WinHTTP 查询官方 GitHub Release 最新版本。
        let meta_bytes = win_os_bridge::winhttp_fetch_bytes(
            &api_url,
            Some("application/vnd.github+json"),
            4 * 1024 * 1024,
            30,
        )
        .await
        .map_err(|_| {
            format!(
                "无法连接 GitHub 获取 {repo} 最新版本（如直连 GitHub 受限，可先开启本机代理后重试，或由管理员手动放入 {}）。",
                engines_dir.display()
            )
        })?;

        let meta_json: serde_json::Value = serde_json::from_slice(&meta_bytes)
            .map_err(|_| "解析 GitHub Release 元数据失败。".to_string())?;
        let assets = meta_json
            .get("assets")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "GitHub Release 未包含可下载资产。".to_string())?;
        let (_asset_name, download_url) = pick_windows_release_asset(engine, assets)
            .ok_or_else(|| format!("未在 {repo} 最新发布中找到 Windows x64 压缩包。"))?;

        // 2. 在受保护私有目录下载官方压缩包并解压提取核心二进制。
        let channel_base = win_os_bridge::private_ipc_channel_dir()?;
        let nonce = uuid::Uuid::new_v4().to_string();
        let stage_dir = channel_base.join(format!("dl-{nonce}"));
        let zip_path = stage_dir.join("core.zip");
        let extract_dir = stage_dir.join("extract");
        std::fs::create_dir_all(&extract_dir)
            .map_err(|e| format!("创建受保护下载目录失败: {e}"))?;
        let _ = win_os_bridge::apply_private_user_admin_dacl(&stage_dir);

        let zip_bytes =
            match win_os_bridge::winhttp_fetch_bytes(&download_url, None, 150 * 1024 * 1024, 180)
                .await
            {
                Ok(b) => b,
                Err(_) => {
                    let _ = std::fs::remove_dir_all(&stage_dir);
                    return Err(format!(
                        "下载 {target_exe} 官方压缩包超时或失败，可手动下载后由管理员放入 {}。",
                        engines_dir.display()
                    ));
                }
            };
        if let Err(e) = std::fs::write(&zip_path, &zip_bytes) {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err(format!("写入下载缓存失败: {e}"));
        }

        let ps_exe = std::env::var("SystemRoot")
            .map(|r| format!(r"{r}\System32\WindowsPowerShell\v1.0\powershell.exe"))
            .unwrap_or_else(|_| {
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()
            });
        let expand_script = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            zip_path.display().to_string().replace('\'', "''"),
            extract_dir.display().to_string().replace('\'', "''"),
        );
        let mut ex_cmd = tokio::process::Command::new(&ps_exe);
        ex_cmd.creation_flags(0x0800_0000).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &expand_script,
        ]);
        let ex_status = ex_cmd.status().await;
        if !ex_status.as_ref().is_ok_and(|s| s.success()) {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err("解压官方代理核心压缩包失败。".to_string());
        }

        let Some(found_exe) = find_extracted_engine_exe(&extract_dir, engine) else {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err(format!("压缩包中未找到预期的 {target_exe} 可执行文件。"));
        };

        // 3. 若当前受控目录可直接写入则原子替换，否则通过固定提权助手 `netguard-ctl.exe install-engine` 装入受保护系统目录。
        if dir_is_writable(&engines_dir) {
            let final_path = engines_dir.join(target_exe);
            let tmp_dest = engines_dir.join(format!("{target_exe}.tmp"));
            if let Err(e) = std::fs::copy(&found_exe, &tmp_dest).and_then(|_| {
                let _ = std::fs::remove_file(&final_path);
                std::fs::rename(&tmp_dest, &final_path)
            }) {
                let _ = std::fs::remove_file(&tmp_dest);
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(format!("写入代理核心到 {} 失败: {e}", final_path.display()));
            }
        } else {
            let ctl_bin = std::path::PathBuf::from(resolve_ctl_binary_win());
            let args = format!(
                "install-engine --engine {ctl_engine_arg} --source \"{}\"",
                found_exe.display()
            );
            let install_res = win_os_bridge::run_elevated_executable(
                &ctl_bin,
                &args,
                std::time::Duration::from_secs(60),
            )
            .await;
            let _ = std::fs::remove_dir_all(&stage_dir);
            match install_res {
                Ok(0) => return guard_list_engines().await,
                Ok(code) => {
                    return Err(format!(
                        "管理员安装代理核心至受保护目录失败 (exit={code})。"
                    ));
                }
                Err(err) => return Err(err),
            }
        }
        let _ = std::fs::remove_dir_all(&stage_dir);

        // 4. 通知守护进程重新枚举并返回最新可用引擎列表。
        guard_list_engines().await
    }
}

fn validate_iana_timezone(tz: &str) -> Result<String, String> {
    let trimmed = tz.trim();
    if !(3..=64).contains(&trimmed.len())
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
    {
        return Err("目标时区标识格式无效。".to_string());
    }
    Ok(trimmed.to_string())
}

fn locale_for_country(country_code: Option<&str>) -> (&'static str, &'static str) {
    match country_code
        .unwrap_or("US")
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "JP" => ("ja-JP", "ja-JP,ja,en-US,en"),
        "KR" => ("ko-KR", "ko-KR,ko,en-US,en"),
        "DE" | "AT" | "CH" => ("de-DE", "de-DE,de,en-US,en"),
        "FR" => ("fr-FR", "fr-FR,fr,en-US,en"),
        "TW" | "HK" => ("zh-TW", "zh-TW,zh,en-US,en"),
        _ => ("en-US", "en-US,en"),
    }
}

#[cfg(windows)]
fn locate_chromium_browser_win() -> Option<(&'static str, std::path::PathBuf)> {
    let mut candidates: Vec<(&'static str, std::path::PathBuf)> = vec![
        (
            "Google Chrome",
            std::path::PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ),
        (
            "Google Chrome",
            std::path::PathBuf::from(
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ),
        ),
        (
            "Microsoft Edge",
            std::path::PathBuf::from(
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            ),
        ),
        (
            "Microsoft Edge",
            std::path::PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        ),
    ];
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        if !la.trim().is_empty() {
            candidates.insert(
                2,
                (
                    "Google Chrome",
                    std::path::PathBuf::from(la)
                        .join("Google")
                        .join("Chrome")
                        .join("Application")
                        .join("chrome.exe"),
                ),
            );
        }
    }
    candidates.into_iter().find(|(_, p)| p.is_file())
}

/// 在【完全不修改系统真实时钟与显示语言】的前提下，启动独立防关联浏览器会话：
/// 通过进程级环境变量 `TZ` 与独立 `--user-data-dir`、`--lang`、`--accept-lang` 及 WebRTC 隐私策略，
/// 使该浏览器窗口内的网页 JS (`Intl` / `Date` / `navigator.language`) 100% 识别为出口地区时区与语言。
#[cfg(windows)]
fn spawn_aligned_chromium_process(
    browser_exe: &Path,
    profile_dir: &Path,
    clean_tz: &str,
    posix_locale: &str,
    lang_tag: &str,
    accept_lang: &str,
) -> Result<std::process::Child, std::io::Error> {
    std::process::Command::new(browser_exe)
        .env("TZ", clean_tz)
        .env("LANG", posix_locale)
        .env("LC_ALL", posix_locale)
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("--remote-debugging-port=0")
        .arg("--disable-blink-features=AutomationControlled")
        .arg(format!("--lang={lang_tag}"))
        .arg(format!("--accept-lang={accept_lang}"))
        .arg("--webrtc-ip-handling-policy=disable_non_proxied_udp")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("about:blank")
        .spawn()
}

/// 仅关闭占用了 `aligned-browser-profile` 隔离目录且未开启本地 CDP 端口的旧版遗留窗口（绝不影响用户的日常主浏览器进程）。
#[cfg(windows)]
async fn close_legacy_unshielded_aligned_browser() {
    let ps_exe = std::env::var("SystemRoot")
        .map(|r| format!(r"{r}\System32\WindowsPowerShell\v1.0\powershell.exe"))
        .unwrap_or_else(|_| r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into());
    let script = "Get-CimInstance Win32_Process -Filter \"(Name='chrome.exe' OR Name='msedge.exe') AND CommandLine LIKE '%aligned-browser-profile%'\" -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }";
    let mut cmd = tokio::process::Command::new(&ps_exe);
    cmd.creation_flags(0x0800_0000)
        .args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(4), cmd.status()).await;
}

#[tauri::command]
async fn guard_launch_aligned_browser(
    timezone: String,
    country_code: Option<String>,
) -> Result<String, String> {
    let clean_tz = validate_iana_timezone(&timezone)?;
    let (lang_tag, accept_lang) = locale_for_country(country_code.as_deref());
    let posix_locale = format!("{}.UTF-8", lang_tag.replace('-', "_"));

    #[cfg(windows)]
    {
        let (browser_name, browser_exe) = locate_chromium_browser_win()
            .ok_or_else(|| "未在系统标准目录找到 Google Chrome 或 Microsoft Edge。".to_string())?;
        let base_dir = win_os_bridge::netguard_user_data_dir()
            .ok_or_else(|| "无法创建独立浏览器工作目录 (%LOCALAPPDATA%)。".to_string())?;
        let profile_dir = base_dir.join("aligned-browser-profile");
        std::fs::create_dir_all(&profile_dir)
            .map_err(|e| format!("创建独立防关联配置目录失败: {e}"))?;
        let _ = win_os_bridge::apply_private_user_admin_dacl(&profile_dir);

        // 1. 若已有新版受保护的防关联浏览器在线运行，直接通过本地回环 CDP 热更新时区/区域/中文字体护盾并新开标签页。
        if let Some((port, ws_path)) = cdp_shield::try_connect_existing_devtools(&profile_dir).await
        {
            cdp_shield::attach_and_spawn_cdp_shield(
                port,
                ws_path,
                clean_tz.clone(),
                lang_tag.to_string(),
                "https://claude.ai".to_string(),
                true,
            )
            .await?;
            return Ok(format!(
                "已同步更新运行中的 {browser_name} 防关联窗口并新开标签页（原生时区：{clean_tz}，语言：{lang_tag}，中文字体与 WebRTC 指纹护盾已激活）。"
            ));
        }

        // 2. 清理陈旧端口文件并拉起全新受保护实例（先停在 about:blank，待 C++ 时区与字体护盾挂载完毕后再导航）。
        let port_file = profile_dir.join("DevToolsActivePort");
        let _ = std::fs::remove_file(&port_file);

        let mut child = spawn_aligned_chromium_process(
            &browser_exe,
            &profile_dir,
            &clean_tz,
            &posix_locale,
            lang_tag,
            accept_lang,
        )
        .map_err(|e| format!("启动 {browser_name} 隔离会话失败: {e}"))?;

        let mut active_ep: Option<(u16, String)> = None;
        let mut retried_legacy = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            if let Some(ep) = cdp_shield::try_connect_existing_devtools(&profile_dir).await {
                active_ep = Some(ep);
                break;
            }
            if !retried_legacy && matches!(child.try_wait(), Ok(Some(_))) {
                // 新进程将启动参数委托给了未开启 CDP 的旧版 aligned-browser-profile 残留窗口后退出：
                // 精准回收该旧隔离窗口并重拉起带完整原生时区与字体护盾的新实例（不影响用户日常主浏览器）。
                retried_legacy = true;
                close_legacy_unshielded_aligned_browser().await;
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                let _ = std::fs::remove_file(&port_file);
                child = spawn_aligned_chromium_process(
                    &browser_exe,
                    &profile_dir,
                    &clean_tz,
                    &posix_locale,
                    lang_tag,
                    accept_lang,
                )
                .map_err(|e| format!("重启 {browser_name} 受保护隔离会话失败: {e}"))?;
            }
            tokio::time::sleep(std::time::Duration::from_millis(90)).await;
        }

        let (port, ws_path) = match active_ep {
            Some(ep) => ep,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "等待 {browser_name} 本地防关联护盾通道就绪超时，请重试。"
                ));
            }
        };

        // Reap the browser child process asynchronously when the user closes it so no zombie remains.
        std::thread::spawn(move || {
            let _ = child.wait();
        });

        cdp_shield::attach_and_spawn_cdp_shield(
            port,
            ws_path,
            clean_tz.clone(),
            lang_tag.to_string(),
            "https://claude.ai".to_string(),
            false,
        )
        .await?;

        Ok(format!(
            "已启动 {browser_name} 原生防关联窗口（C++ 时区：{clean_tz}，语言：{lang_tag}，中文字体与 WebRTC 指纹护盾已生效，宿主机系统真实设置未作任何修改）。"
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let (browser_name, browser_exe) = macos_os_bridge::locate_chromium_browser_macos()
            .ok_or_else(|| {
                "未在 /Applications 找到 Google Chrome、Microsoft Edge 或 Brave Browser。"
                    .to_string()
            })?;
        let base_dir = macos_os_bridge::netguard_user_data_dir().ok_or_else(|| {
            "无法创建独立浏览器工作目录 (~/Library/Application Support/NetGuard)。".to_string()
        })?;
        let profile_dir = base_dir.join("aligned-browser-profile");
        std::fs::create_dir_all(&profile_dir)
            .map_err(|e| format!("创建独立防关联配置目录失败: {e}"))?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&profile_dir, std::fs::Permissions::from_mode(0o700));
        }

        if let Some((port, ws_path)) = cdp_shield::try_connect_existing_devtools(&profile_dir).await
        {
            cdp_shield::attach_and_spawn_cdp_shield(
                port,
                ws_path,
                clean_tz.clone(),
                lang_tag.to_string(),
                "https://claude.ai".to_string(),
                true,
            )
            .await?;
            return Ok(format!(
                "已同步更新运行中的 {browser_name} 防关联窗口并新开标签页（原生时区：{clean_tz}，语言：{lang_tag}，中文字体与 WebRTC 指纹护盾已激活）。"
            ));
        }

        let port_file = profile_dir.join("DevToolsActivePort");
        let _ = std::fs::remove_file(&port_file);

        let mut child = macos_os_bridge::spawn_aligned_chromium_macos(
            &browser_exe,
            &profile_dir,
            &clean_tz,
            &posix_locale,
            lang_tag,
            accept_lang,
        )
        .map_err(|e| format!("启动 {browser_name} 隔离会话失败: {e}"))?;

        let mut active_ep: Option<(u16, String)> = None;
        let mut retried_legacy = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            if let Some(ep) = cdp_shield::try_connect_existing_devtools(&profile_dir).await {
                active_ep = Some(ep);
                break;
            }
            if !retried_legacy && matches!(child.try_wait(), Ok(Some(_))) {
                retried_legacy = true;
                macos_os_bridge::close_legacy_unshielded_aligned_browser_macos().await;
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                let _ = std::fs::remove_file(&port_file);
                child = macos_os_bridge::spawn_aligned_chromium_macos(
                    &browser_exe,
                    &profile_dir,
                    &clean_tz,
                    &posix_locale,
                    lang_tag,
                    accept_lang,
                )
                .map_err(|e| format!("重启 {browser_name} 受保护隔离会话失败: {e}"))?;
            }
            tokio::time::sleep(std::time::Duration::from_millis(90)).await;
        }

        let (port, ws_path) = match active_ep {
            Some(ep) => ep,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "等待 {browser_name} 本地防关联护盾通道就绪超时，请重试。"
                ));
            }
        };

        // Reap the browser child process asynchronously when the user closes it so no zombie remains.
        std::thread::spawn(move || {
            let _ = child.wait();
        });

        cdp_shield::attach_and_spawn_cdp_shield(
            port,
            ws_path,
            clean_tz.clone(),
            lang_tag.to_string(),
            "https://claude.ai".to_string(),
            false,
        )
        .await?;

        Ok(format!(
            "已启动 {browser_name} 原生防关联窗口（C++ 时区：{clean_tz}，语言：{lang_tag}，中文字体与 WebRTC 指纹护盾已生效，macOS 系统真实设置未作任何修改）。"
        ))
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = posix_locale;
        Err(format!(
            "请使用环境变量 TZ={clean_tz} LANG={lang_tag} 启动独立浏览器会话。"
        ))
    }
}

/// 启动临时注入了出口时区 (`TZ`)、语言 (`LANG` / `LC_ALL`) 与区域 Culture 的独立终端窗口
/// （供 Claude Code / Node / Python 等 CLI 工具使用，Node V8 原生识别 TZ 环境变量，不改系统真实设置）。
#[tauri::command]
async fn guard_launch_aligned_terminal(
    timezone: String,
    country_code: Option<String>,
) -> Result<String, String> {
    let clean_tz = validate_iana_timezone(&timezone)?;
    let (lang_tag, _) = locale_for_country(country_code.as_deref());
    let posix_locale = format!("{}.UTF-8", lang_tag.replace('-', "_"));

    #[cfg(windows)]
    {
        let ps_exe = std::env::var("SystemRoot")
            .map(|r| format!(r"{r}\System32\WindowsPowerShell\v1.0\powershell.exe"))
            .unwrap_or_else(|_| {
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()
            });
        let banner = format!(
            "chcp 65001 >$null; \
             try {{ [System.Threading.Thread]::CurrentThread.CurrentCulture = '{lang_tag}'; [System.Threading.Thread]::CurrentThread.CurrentUICulture = '{lang_tag}' }} catch {{}}; \
             Write-Host '[NetGuard 防关联隔离终端] 当前窗口进程已对齐 TZ={clean_tz} / LANG={posix_locale}（Claude Code / Node.js / Python 原生生效，未修改 Windows 系统真实时区与语言）' -ForegroundColor Cyan"
        );
        std::process::Command::new(&ps_exe)
            .env("TZ", &clean_tz)
            .env("LANG", &posix_locale)
            .env("LC_ALL", &posix_locale)
            .args(["-NoLogo", "-NoExit", "-Command", &banner])
            .spawn()
            .map_err(|e| format!("启动防关联终端失败: {e}"))?;

        Ok(format!(
            "已打开独立防关联 PowerShell 终端（TZ={clean_tz}, LANG={posix_locale}，仅对该窗口内启动的程序生效）。"
        ))
    }

    #[cfg(target_os = "macos")]
    {
        macos_os_bridge::launch_aligned_terminal_macos(&clean_tz, &posix_locale).await
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err(format!(
            "请在终端执行 export TZ={clean_tz} LANG={posix_locale}"
        ))
    }
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub fn run() {
    #[cfg(windows)]
    let single_instance = match win_os_bridge::acquire_single_instance_or_signal_existing() {
        Some(guard) => guard,
        None => return,
    };

    tauri::Builder::default()
        .manage(Mutex::new(load_initial_vault()))
        .setup(move |app| {
            #[cfg(windows)]
            {
                let handle_for_wakeup = app.handle().clone();
                win_os_bridge::spawn_show_window_listener(&single_instance, move || {
                    show_main_window(&handle_for_wakeup);
                });
                // 将单实例句柄托管给 App 状态，保证与整个应用生命周期一致。
                app.manage(single_instance);
            }

            let status_item = MenuItemBuilder::with_id("tray_status", "状态：正在同步守护进程...")
                .enabled(false)
                .build(app)?;
            let show_item =
                MenuItemBuilder::with_id("tray_show", "打开 NetGuard 主界面").build(app)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let disable_quit_item =
                MenuItemBuilder::with_id("tray_disable_quit", "恢复正常网络并退出").build(app)?;
            let quit_ui_item =
                MenuItemBuilder::with_id("tray_quit_ui", "仅退出界面（保持后台当前状态）")
                    .build(app)?;

            let menu = MenuBuilder::new(app)
                .items(&[
                    &status_item,
                    &show_item,
                    &sep,
                    &disable_quit_item,
                    &quit_ui_item,
                ])
                .build()?;

            let mut tray_builder = TrayIconBuilder::with_id("netguard-tray")
                .menu(&menu)
                .tooltip("NetGuard — 跨平台严格网络隔离")
                .show_menu_on_left_click(cfg!(target_os = "macos"))
                .on_tray_icon_event(|tray, event| {
                    #[cfg(target_os = "macos")]
                    let _ = (tray, event);
                    #[cfg(not(target_os = "macos"))]
                    if matches!(
                        event,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    ) {
                        show_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(|app_handle, event| match event.id().as_ref() {
                    "tray_show" => {
                        show_main_window(app_handle);
                    }
                    "tray_quit_ui" => {
                        ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                        app_handle.exit(0);
                    }
                    "tray_disable_quit" => {
                        let handle = app_handle.clone();
                        tauri::async_runtime::spawn(async move {
                            let mut can_exit = true;
                            if let Ok(st) = guard_status().await {
                                if st.phase != Phase::Normal && guard_disable().await.is_err() {
                                    can_exit = false;
                                }
                            }
                            if can_exit {
                                ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                                handle.exit(0);
                            } else {
                                // User canceled Touch ID / UAC or disable failed: keep UI open so host isn't left locked without controls!
                                show_main_window(&handle);
                            }
                        });
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let tray = tray_builder.build(app)?;

            // 后台定期同步托盘悬停提示与状态菜单文案。
            let status_item_clone = status_item.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    if let Ok(st) = guard_status().await {
                        let (menu_label, tip) = match st.phase {
                            Phase::Active => (
                                format!("状态：严格隔离保护中 ({})", st.active_engine.as_str()),
                                format!(
                                    "NetGuard — 严格隔离保护中 ({})",
                                    st.active_engine.as_str()
                                ),
                            ),
                            Phase::Normal => (
                                "状态：正常网络（未开启隔离）".to_string(),
                                "NetGuard — 正常网络模式（点击打开主界面）".to_string(),
                            ),
                            Phase::Faulted => (
                                "状态：Fail-Closed 故障阻断保护中".to_string(),
                                "NetGuard — 故障阻断保护中".to_string(),
                            ),
                            _ => (
                                "状态：正在切换网络隔离状态...".to_string(),
                                "NetGuard — 正在切换隔离状态...".to_string(),
                            ),
                        };
                        let _ = status_item_clone.set_text(&menu_label);
                        let _ = tray.set_tooltip(Some(&tip));
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if !ALLOW_APP_EXIT.load(Ordering::SeqCst) {
                    // 点击关闭按钮时隐藏至系统菜单栏 / 托盘，避免误关退出；macOS 全屏态下先退出全屏以防残留黑屏桌面空间。
                    api.prevent_close();
                    #[cfg(target_os = "macos")]
                    if window.is_fullscreen().unwrap_or(false) {
                        let _ = window.set_fullscreen(false);
                    }
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            guard_status,
            guard_ensure_daemon,
            guard_list_engines,
            guard_engines_dir,
            guard_open_engines_dir,
            guard_download_engine,
            guard_discover_clients,
            guard_import_from_client,
            guard_list_nodes,
            guard_import_nodes,
            guard_import_from_clipboard,
            guard_list_connections,
            guard_close_connection,
            guard_close_all_connections,
            guard_update_lan_policy,
            guard_enable,
            guard_rotate,
            guard_disable,
            guard_emergency_restore,
            guard_run_diagnostics,
            guard_get_ip_history,
            guard_clear_ip_history,
            guard_launch_aligned_browser,
            guard_launch_aligned_terminal,
        ])
        .build(tauri::generate_context!())
        .expect("error while building NetGuard desktop application")
        .run(|app_handle, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show_main_window(app_handle);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app_handle, event);
        });
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn picks_expected_windows_x64_assets_for_all_four_cores() {
        let xray_assets = vec![
            serde_json::json!({"name": "Xray-windows-arm64-v8a.zip", "browser_download_url": "https://ex/arm"}),
            serde_json::json!({"name": "Xray-windows-64.zip", "browser_download_url": "https://ex/x64"}),
        ];
        assert_eq!(
            pick_windows_release_asset(EngineKind::Xray, &xray_assets)
                .unwrap()
                .0,
            "Xray-windows-64.zip"
        );

        let mihomo_assets = vec![
            serde_json::json!({"name": "mihomo-windows-amd64-v3-v1.19.0.zip", "browser_download_url": "https://ex/v3"}),
            serde_json::json!({"name": "mihomo-windows-amd64-compatible-v1.19.0.zip", "browser_download_url": "https://ex/compat"}),
        ];
        assert_eq!(
            pick_windows_release_asset(EngineKind::Mihomo, &mihomo_assets)
                .unwrap()
                .0,
            "mihomo-windows-amd64-compatible-v1.19.0.zip"
        );

        let sb_assets = vec![
            serde_json::json!({"name": "sing-box-1.11.0-windows-amd64-legacy.zip", "browser_download_url": "https://ex/legacy"}),
            serde_json::json!({"name": "sing-box-1.11.0-windows-amd64.zip", "browser_download_url": "https://ex/x64"}),
        ];
        assert_eq!(
            pick_windows_release_asset(EngineKind::SingBox, &sb_assets)
                .unwrap()
                .0,
            "sing-box-1.11.0-windows-amd64.zip"
        );
    }

    #[test]
    fn matches_service_qc_binary_path_case_insensitively() {
        let qc = r#"
[SC] QueryServiceConfig 成功

SERVICE_NAME: NetGuardService
        TYPE               : 10  WIN32_OWN_PROCESS
        BINARY_PATH_NAME   : "C:\Program Files\NetGuard\netguardd.exe" service run
        DISPLAY_NAME       : NetGuard Privilege Daemon
"#;
        assert!(service_qc_matches_binary(
            qc,
            Path::new(r"c:\program files\netguard\netguardd.exe")
        ));
        assert!(!service_qc_matches_binary(
            qc,
            Path::new(r"D:\Portable\NetGuard\netguardd.exe")
        ));
    }

    #[test]
    fn daemon_sha_matching_prefers_pipe_reported_hash_over_openprocess() {
        use guard_protocol::{
            AccessTier, CapabilityMatrix, CapabilitySupport, CaptureState, FirewallCounters,
            ProbeState, ProxyProbeResult,
        };

        let mut st = StatusSnapshot {
            phase: Phase::Normal,
            guard_state: GuardState::Inactive,
            capture_state: CaptureState::Stopped,
            capture_mode: CaptureMode::NativeTun,
            active_engine: EngineKind::Mihomo,
            access_tier: AccessTier::Level1Managed,
            proxy_probe: ProxyProbeResult {
                state: ProbeState::Unknown,
                latency_ms: None,
                active_node_id: None,
            },
            uptime_seconds: None,
            policy_version: 1,
            active_operation_id: None,
            lan_remote_cidrs: vec![],
            lan_policy: LanPolicy::default(),
            remote_session_warnings: vec![],
            firewall_counters: FirewallCounters::default(),
            capabilities: CapabilityMatrix {
                platform: "windows".into(),
                runtime_block: CapabilitySupport::Verified,
                crash_fail_closed: CapabilitySupport::Verified,
                boot_pre_login: CapabilitySupport::Verified,
                lan_remote_preserve: CapabilitySupport::Verified,
                hot_engine_switch: CapabilitySupport::Verified,
                container_isolation: CapabilitySupport::BestEffort,
            },
            error_code: None,
            message: None,
            daemon_sha256: Some("AABBCCDDEE1122".into()),
        };

        assert_eq!(
            daemon_status_matches_expected_sha(&st, Some("aabbccddee1122")),
            Some(true)
        );
        assert_eq!(
            daemon_status_matches_expected_sha(&st, Some("00000000000000")),
            Some(false)
        );
        st.daemon_sha256 = None;
        assert_eq!(
            daemon_status_matches_expected_sha(&st, Some("aabbccddee1122")),
            None
        );
    }

    #[test]
    fn vault_atomic_save_propagates_encryption_and_replace_errors_without_corrupting_snapshot() {
        let dir = std::env::temp_dir().join(format!("ng-vault-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.dpapi");

        // 1. 首次写入合成快照成功
        let v1 = VaultState::default();
        win_os_bridge::save_vault_encrypted_with(&vault_path, &v1, |plain| Ok(plain.to_vec()))
            .expect("initial save must succeed");
        let original_bytes = std::fs::read(&vault_path).unwrap();

        // 2. 注入加密失败：必须向调用方返回 Err，且磁盘旧快照保持完好
        let err = win_os_bridge::save_vault_encrypted_with(&vault_path, &v1, |_| {
            Err("模拟加密失败".into())
        })
        .expect_err("must propagate encryption failure");
        assert!(err.contains("模拟加密失败"));
        assert_eq!(std::fs::read(&vault_path).unwrap(), original_bytes);

        // 3. 注入替换失败（目标位置被同名目录占据，rename 必败）：必须返回 Err 并清理 .tmp
        let blocked_target = dir.join("blocked-dir-as-file");
        std::fs::create_dir_all(&blocked_target).unwrap();
        let err2 = win_os_bridge::save_vault_encrypted_with(&blocked_target, &v1, |plain| {
            Ok(plain.to_vec())
        })
        .expect_err("must propagate atomic rename failure");
        assert!(err2.contains("原子提交加密节点保险库失败"));

        let leftover_tmps: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "失败后不应残留任何 .tmp 文件: {leftover_tmps:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn private_ipc_temp_file_sets_protected_dacl_and_wipes_on_drop() {
        let dir = std::env::temp_dir().join(format!("ng-ipc-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        win_os_bridge::apply_private_user_admin_dacl(&dir)
            .expect("protected DACL on private dir must succeed");

        let req_path = dir.join("req.json");
        {
            let guard = win_os_bridge::ZeroizingTempFile::create_protected(
                req_path.clone(),
                b"{\"synthetic\":\"secret\"}",
            )
            .expect("create protected temp file");
            assert!(guard.path().is_file());
        }
        assert!(
            !req_path.exists(),
            "RAII 守卫析构后必须自动覆零并删除中间请求文件"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dpapi_encrypt_decrypt_roundtrip_preserves_secret_payload() {
        let sample = b"{\"nodes\":[{\"name\":\"us-res\"}]}";
        let encrypted = win_os_bridge::dpapi_encrypt(sample).expect("DPAPI encrypt should succeed");
        assert_ne!(encrypted.as_slice(), sample);
        let decrypted =
            win_os_bridge::dpapi_decrypt(&encrypted).expect("DPAPI decrypt should succeed");
        assert_eq!(decrypted.as_slice(), sample);
    }

    #[test]
    fn validates_iana_timezone_and_derives_aligned_locale() {
        assert_eq!(
            validate_iana_timezone("America/Los_Angeles").unwrap(),
            "America/Los_Angeles"
        );
        assert!(validate_iana_timezone("America/Los_Angeles; calc").is_err());
        assert!(validate_iana_timezone("../etc/localtime").is_err());
        assert_eq!(locale_for_country(Some("US")).0, "en-US");
        assert_eq!(locale_for_country(Some("JP")).0, "ja-JP");
    }

    #[test]
    fn parses_windows_local_proxy_server_formats_accurately() {
        assert_eq!(
            win_os_bridge::extract_local_proxy_addr("127.0.0.1:7890"),
            Some("127.0.0.1:7890".parse().unwrap())
        );
        assert_eq!(
            win_os_bridge::extract_local_proxy_addr("http=127.0.0.1:10809;https=127.0.0.1:10809"),
            Some("127.0.0.1:10809".parse().unwrap())
        );
        assert_eq!(
            win_os_bridge::extract_local_proxy_addr("localhost:7897"),
            Some("127.0.0.1:7897".parse().unwrap())
        );
        assert_eq!(
            win_os_bridge::extract_local_proxy_addr("proxy.corp.example.com:8080"),
            None
        );
    }
}
