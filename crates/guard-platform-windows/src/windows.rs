//! Full Windows `Platform` implementation combining:
//! - Native Win32 WFP (`wfp_win32`) Persistent + BootTime Fail-Closed firewall
//! - Pure-Rust Wintun (`guard-tun::tun_windows`) + `smoltcp` TCP/IP & DNS capture plane
//! - Dedicated conflict-free TUN subnet (`198.19.247.1/30`) + `/2` quad-split routes (coexists cleanly with FlClash / Clash Verge / sing-box `198.18.0.0/16` & `/0`/`/1` TUNs)
//! - Physical interface-pinned `/32` host routes (`IF <if_idx>`)
//! - Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) supervised proxy core child process

use crate::nrpt_win32::{apply_nrpt_dns_rule, remove_nrpt_dns_rule};
use crate::parse_net::{
    has_active_external_tunnel_routes, parse_netsh_physical_gateway,
    parse_windows_netstat_sessions, parse_windows_route_print,
};
use crate::wfp_plan::{
    compile_wfp_transaction, NETGUARD_WFP_PROVIDER_GUID, NETGUARD_WFP_SUBLAYER_GUID,
};
use crate::wfp_win32::{
    apply_wfp_plan, remove_wfp_rules, verify_wfp_rules_healthy, WfpCounterState, WfpNetEventMonitor,
};
use guard_drivers::CoreLaunchSpec;
use guard_engine::platform::LanAndSessions;
use guard_engine::{EngineError, NetworkSnapshot, Platform};
use guard_policy::{evaluate_remote_sessions, sha256_file, DialerIdentity, FirewallPolicy};
use guard_protocol::{
    CapabilityMatrix, CapabilitySupport, CaptureMode, ConnectionAction, ConnectionState,
    ConnectionsSnapshot, ErrorCode, ExternalHandoverSpec, FirewallCounters, LanPolicy,
    LiveConnection, ProbeState, ProxyProbeResult, UplinkMode, DEFAULT_TUN_NAME,
};
use guard_tun::dns::{spawn_dns_proxy, DnsProxyHandle, DnsReverseMap};
use guard_tun::socks5::{probe_socks5, Socks5Config, Socks5Target};
use guard_tun::tun_windows::{spawn_windows_tun_forwarder, WindowsTunHandle};
use ipnet::Ipv4Net;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, NO_ERROR};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// NetGuard Windows 专属无冲突虚拟网卡地址（避开 Clash / FlClash / Mihomo / Sing-Box 全系默认的 198.18.0.1）。
pub const NG_WIN_TUN_IPV4: &str = "198.19.247.1";
pub const NG_WIN_TUN_MASK: &str = "255.255.255.252";
pub const NG_WIN_TUN_NEXTHOP: &str = "198.19.247.2";
/// 四分全局路由前缀 (`/2`) + NetGuard Fake-IP 池 (`/17`) + 外部残留虚拟网卡 DNS 截胡 (`/32`) + 外部 Fake-IP 池截胡 (`/16`)。
pub const NG_WIN_TUN_ROUTES: [&str; 9] = [
    "0.0.0.0/2",
    "64.0.0.0/2",
    "128.0.0.0/2",
    "192.0.0.0/2",
    "198.19.0.0/17",
    "198.18.0.2/32",
    "172.19.0.2/32",
    "198.18.0.0/16",
    "172.19.0.0/16",
];

/// 将 Windows 命令行工具（netsh / route / netstat）的字节输出解码为 Rust UTF-8 字符串。
/// 优先按 UTF-8 解析；若包含非 UTF-8 字节（如简体中文 Windows 下的 CP936/GBK 输出），
/// 则调用 Win32 `MultiByteToWideChar(CP_OEMCP)` 无损解码，避免报错信息出现乱码。
fn decode_windows_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    let Ok(len_i32) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    // SAFETY: 标准 Win32 MultiByteToWideChar 两阶段探测长度并解码到堆分配的 UTF-16 缓冲区。
    unsafe {
        let needed = MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len_i32, ptr::null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            len_i32,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

struct JobHandle(HANDLE);
// SAFETY: Win32 Job Object handle is closed strictly once on Drop.
unsafe impl Send for JobHandle {}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct NativeConnRateTracker {
    last_sampled: Instant,
    prev_bytes: HashMap<String, (u64, u64)>,
    first_seen: HashMap<String, (Instant, u64)>,
    last_active: HashMap<String, LiveConnection>,
    closed_history: VecDeque<LiveConnection>,
}

impl Default for NativeConnRateTracker {
    fn default() -> Self {
        Self {
            last_sampled: Instant::now(),
            prev_bytes: HashMap::new(),
            first_seen: HashMap::new(),
            last_active: HashMap::new(),
            closed_history: VecDeque::new(),
        }
    }
}

/// 解码 HTTP 响应正文：同时支持 `Transfer-Encoding: chunked` 分块编码与普通无分块正文。
fn decode_http_body(headers: &str, body: &[u8]) -> Option<String> {
    let is_chunked = headers.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    if !is_chunked {
        return Some(String::from_utf8_lossy(body).trim().to_string());
    }

    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while pos < body.len() {
        // 跳过分块前可能存在的多余 CRLF
        while pos < body.len() && (body[pos] == b'\r' || body[pos] == b'\n') {
            pos += 1;
        }
        if pos >= body.len() {
            break;
        }
        let rel_crlf = body[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&body[pos..pos + rel_crlf]).ok()?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos.checked_add(chunk_len)? > body.len() {
            return None;
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len;
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Some(String::from_utf8_lossy(&out).trim().to_string())
}

struct RunningWindowsRuntime {
    child: Option<Child>,
    job: Option<JobHandle>,
    tun_handle: Option<WindowsTunHandle>,
    dns_handle: Option<DnsProxyHandle>,
    socks_cfg: Option<Arc<RwLock<Socks5Config>>>,
    physical_gateway: Option<Ipv4Addr>,
    physical_if_index: Option<u32>,
    applied_host_routes: HashSet<Ipv4Addr>,
    tun_luid: Option<u64>,
    /// 当前运行中的代理核心精确二进制路径，用于局域网策略刷新或看门狗自愈时保留 WFP AppID 放行。
    active_core_binary: Option<PathBuf>,
    /// 当前运行中的代理核心渲染配置路径，用于热切换或停止时精确覆零擦除。
    active_config_path: Option<PathBuf>,
    active_capture_mode: Option<CaptureMode>,
    mihomo_ctrl: Option<(u16, String)>,
    native_rates: NativeConnRateTracker,
    last_policy: Option<FirewallPolicy>,
    /// 实时 WFP 网络丢包事件订阅句柄，激活隔离后自动启动，关闭隔离时优雅反订阅。
    wfp_monitor: Option<WfpNetEventMonitor>,
}

impl RunningWindowsRuntime {
    fn kill_child(&mut self) {
        WindowsPlatform::kill_child(&mut self.child, &mut self.job);
    }
}

pub struct WindowsPlatform {
    rt: tokio::runtime::Handle,
    runtime_dir: PathBuf,
    counters: Arc<WfpCounterState>,
    inner: Mutex<RunningWindowsRuntime>,
}

impl WindowsPlatform {
    pub fn new(rt: tokio::runtime::Handle, runtime_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&runtime_dir);
        let _ = guard_engine::apply_strict_private_dacl(&runtime_dir);
        Self::scrub_runtime_configs(&runtime_dir);
        Self::ensure_controlled_engines_dir_dacl();

        Self {
            rt,
            runtime_dir,
            counters: Arc::new(WfpCounterState::new()),
            inner: Mutex::new(RunningWindowsRuntime {
                child: None,
                job: None,
                tun_handle: None,
                dns_handle: None,
                socks_cfg: None,
                physical_gateway: None,
                physical_if_index: None,
                applied_host_routes: HashSet::new(),
                tun_luid: None,
                active_core_binary: None,
                active_config_path: None,
                active_capture_mode: None,
                mihomo_ctrl: None,
                native_rates: NativeConnRateTracker::default(),
                last_policy: None,
                wfp_monitor: None,
            }),
        }
    }

    /// 确保受控引擎目录 `C:\ProgramData\NetGuard\engines` 具备受保护 DACL：
    /// 阻断来自 ProgramData 的普通用户写继承，仅允许 SYSTEM 与 Administrators 写入，普通已认证用户只读可执行。
    fn ensure_controlled_engines_dir_dacl() {
        let dir = PathBuf::from(r"C:\ProgramData\NetGuard\engines");
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let sddl = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)";
        let sddl_w: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
        let mut path_w: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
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
                return;
            }
            let mut dacl_present = 0i32;
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut dacl_defaulted = 0i32;
            if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) != 0
                && dacl_present != 0
            {
                let _ = SetNamedSecurityInfoW(
                    path_w.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    dacl,
                    ptr::null_mut(),
                );
            }
            let _ = LocalFree(sd as HLOCAL);
        }
    }

    /// 覆零并删除指定运行配置文件，防止节点密码/UUID/密钥残留在磁盘。
    pub(crate) fn scrub_file(path: &Path) {
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() {
                let len = usize::try_from(meta.len().min(4 * 1024 * 1024)).unwrap_or(0);
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                    if len > 0 {
                        let zeros = vec![0u8; len];
                        let _ = f.write_all(&zeros);
                    }
                    let _ = f.sync_all();
                }
                let _ = fs::remove_file(path);
            }
        }
    }

    /// 清理运行目录下所有渲染的代理核心配置文件（`.json` / `.yaml` / `.yml`）。
    pub(crate) fn scrub_runtime_configs(dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let is_cfg = p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("json")
                    || ext.eq_ignore_ascii_case("yaml")
                    || ext.eq_ignore_ascii_case("yml")
            });
            if is_cfg {
                Self::scrub_file(&p);
            }
        }
    }

    fn sys32_bin(exe: &str) -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join(exe)
    }

    fn run_sys32(exe: &str, args: &[&str]) -> Result<String, EngineError> {
        let bin = Self::sys32_bin(exe);
        let out = Command::new(&bin)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| {
                EngineError::new(
                    ErrorCode::InternalError,
                    format!("无法执行 {}: {e}", bin.display()),
                )
            })?;
        let stdout = decode_windows_output(&out.stdout);
        if !out.status.success() {
            let stderr = decode_windows_output(&out.stderr);
            // Windows netsh.exe 常将中文错误说明输出到 stdout 而非 stderr，失败时两者合并提取。
            let detail = match (stderr.trim(), stdout.trim()) {
                ("", s) | (s, "") => s.to_string(),
                (e, o) => format!("{e} | {o}"),
            };
            return Err(EngineError::new(
                ErrorCode::InternalError,
                format!("{exe} 执行失败: {detail}"),
            ));
        }
        Ok(stdout)
    }

    fn run_sys32_retry(
        exe: &str,
        args: &[&str],
        attempts: usize,
        delay: Duration,
        error_code: ErrorCode,
    ) -> Result<String, EngineError> {
        let mut last_err = None;
        for idx in 0..attempts.max(1) {
            match Self::run_sys32(exe, args) {
                Ok(out) => return Ok(out),
                Err(err) => {
                    last_err = Some(err);
                    if idx + 1 < attempts {
                        std::thread::sleep(delay);
                    }
                }
            }
        }
        let msg = last_err
            .map(|e| e.message)
            .unwrap_or_else(|| format!("{exe} 执行失败"));
        Err(EngineError::new(error_code, msg))
    }

    /// 刷新并缓存真实物理网卡默认网关 `(gateway_ip, if_index)`，自动忽略 FlClash / Clash Verge / Sing-Box / NetGuard 虚拟网卡。
    fn refresh_physical_uplink(&self) -> (Option<Ipv4Addr>, Option<u32>, Vec<(String, Ipv4Net)>) {
        let netsh_gw = Self::run_sys32("netsh.exe", &["interface", "ipv4", "show", "route"])
            .ok()
            .and_then(|out| parse_netsh_physical_gateway(&out));
        let route_out = Self::run_sys32("route.exe", &["print", "-4"]).unwrap_or_default();
        let (fallback_gw, subnets) = parse_windows_route_print(&route_out);

        let (gw, if_idx) = match netsh_gw {
            Some((g, idx)) => (Some(g), Some(idx)),
            None => (fallback_gw, None),
        };
        if let Ok(mut g) = self.inner.lock() {
            if gw.is_some() {
                g.physical_gateway = gw;
            }
            if if_idx.is_some() {
                g.physical_if_index = if_idx;
            }
        }
        (gw, if_idx, subnets)
    }

    /// 同步确保 `policy.approved_endpoints` 的 `/32` 直连路由精确指向真实物理网关与物理网卡接口（`IF <idx>`），
    /// 并自动清理已淘汰的旧节点 `/32` 路由，支持首次启动与零中断热切换。
    fn sync_endpoint_host_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        let (mut gw, mut if_idx, prev_routes) = self
            .inner
            .lock()
            .ok()
            .map(|g| {
                (
                    g.physical_gateway,
                    g.physical_if_index,
                    g.applied_host_routes.clone(),
                )
            })
            .unwrap_or((None, None, HashSet::new()));

        if gw.is_none() {
            let (detected_gw, detected_idx, _) = self.refresh_physical_uplink();
            gw = detected_gw;
            if_idx = detected_idx;
        }

        let Some(gw_ip) = gw else {
            return Ok(());
        };
        let gw_str = gw_ip.to_string();
        let mut desired = HashSet::new();

        for ep in &policy.approved_endpoints {
            if let IpAddr::V4(v4) = ep.ip {
                if !desired.insert(v4) {
                    continue;
                }
                let dst = v4.to_string();
                let _ = Self::run_sys32("route.exe", &["DELETE", &dst, "MASK", "255.255.255.255"]);
                let added = if let Some(idx) = if_idx {
                    let idx_str = idx.to_string();
                    Self::run_sys32_retry(
                        "route.exe",
                        &[
                            "ADD",
                            &dst,
                            "MASK",
                            "255.255.255.255",
                            &gw_str,
                            "METRIC",
                            "1",
                            "IF",
                            &idx_str,
                        ],
                        3,
                        Duration::from_millis(100),
                        ErrorCode::RouteApplyFailed,
                    )
                    .or_else(|_| {
                        Self::run_sys32_retry(
                            "route.exe",
                            &[
                                "ADD",
                                &dst,
                                "MASK",
                                "255.255.255.255",
                                &gw_str,
                                "METRIC",
                                "1",
                            ],
                            2,
                            Duration::from_millis(100),
                            ErrorCode::RouteApplyFailed,
                        )
                    })
                } else {
                    Self::run_sys32_retry(
                        "route.exe",
                        &[
                            "ADD",
                            &dst,
                            "MASK",
                            "255.255.255.255",
                            &gw_str,
                            "METRIC",
                            "1",
                        ],
                        3,
                        Duration::from_millis(100),
                        ErrorCode::RouteApplyFailed,
                    )
                };
                added?;
            }
        }

        // 清理热切换后不再使用的旧节点 /32 路由（显式绑定物理网关，避免误删其他 VPN 同目标路由）。
        for stale in prev_routes.difference(&desired) {
            let dst = stale.to_string();
            if let Some(idx) = if_idx {
                let idx_str = idx.to_string();
                let _ = Self::run_sys32(
                    "route.exe",
                    &[
                        "DELETE",
                        &dst,
                        "MASK",
                        "255.255.255.255",
                        &gw_str,
                        "IF",
                        &idx_str,
                    ],
                );
            }
            let _ = Self::run_sys32(
                "route.exe",
                &["DELETE", &dst, "MASK", "255.255.255.255", &gw_str],
            );
        }

        if let Ok(mut g) = self.inner.lock() {
            g.applied_host_routes = desired;
        }
        Ok(())
    }

    fn kill_child(child: &mut Option<Child>, job: &mut Option<JobHandle>) {
        if let Some(mut c) = child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        // Dropping JobHandle with KILL_ON_JOB_CLOSE guarantees no orphaned grandchildren.
        let _ = job.take();
    }

    fn spawn_sandboxed_core(
        &self,
        spec: &CoreLaunchSpec,
    ) -> Result<(Child, JobHandle, Option<PathBuf>), EngineError> {
        self.validate_core_config(spec)?;

        fs::create_dir_all(&self.runtime_dir)
            .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
        let _ = guard_engine::apply_strict_private_dacl(&self.runtime_dir);

        let mut args = spec.args.clone();
        let mut written_cfg_path: Option<PathBuf> = None;
        if let Some(cfg) = &spec.rendered_config {
            let cfg_path = spec.config_path.clone().unwrap_or_else(|| {
                self.runtime_dir
                    .join(format!("{}.json", spec.engine.as_str()))
            });
            fs::write(&cfg_path, cfg)
                .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
            if let Err(err) = guard_engine::apply_strict_private_dacl(&cfg_path) {
                Self::scrub_file(&cfg_path);
                return Err(EngineError::new(
                    ErrorCode::CoreStartFailed,
                    format!("无法锁定代理核心运行配置 DACL: {err}"),
                ));
            }
            let cfg_str = cfg_path.to_string_lossy().into_owned();
            for arg in &mut args {
                if arg == "{config}" {
                    *arg = cfg_str.clone();
                }
            }
            written_cfg_path = Some(cfg_path);
        }

        let mut child = Command::new(&spec.binary_path)
            .args(&args)
            .current_dir(&self.runtime_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                if let Some(ref p) = written_cfg_path {
                    Self::scrub_file(p);
                }
                EngineError::new(
                    ErrorCode::CoreStartFailed,
                    format!("无法启动代理核心 {}: {e}", spec.binary_path.display()),
                )
            })?;

        // 强制将代理核心绑定至 Win32 Job Object (KILL_ON_JOB_CLOSE)；任一步骤失败必须立即回收子进程并报错。
        let job_res: Result<JobHandle, &'static str> = unsafe {
            let hjob = CreateJobObjectW(ptr::null(), ptr::null());
            if hjob.is_null() {
                Err("CreateJobObjectW 失败")
            } else {
                let job_guard = JobHandle(hjob);
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let set_ok = SetInformationJobObject(
                    job_guard.0,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if set_ok == 0 {
                    Err("SetInformationJobObject(KILL_ON_JOB_CLOSE) 失败")
                } else if AssignProcessToJobObject(job_guard.0, child.as_raw_handle()) == 0 {
                    Err("AssignProcessToJobObject 绑定核心进程失败")
                } else {
                    Ok(job_guard)
                }
            }
        };

        match job_res {
            Ok(job) => Ok((child, job, written_cfg_path)),
            Err(reason) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(ref p) = written_cfg_path {
                    Self::scrub_file(p);
                }
                Err(EngineError::new(
                    ErrorCode::CoreStartFailed,
                    format!("代理核心进程沙箱化失败 ({reason})"),
                ))
            }
        }
    }

    fn wait_for_loopback_socks(port: u16, timeout: Duration) -> Result<(), EngineError> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(EngineError::new(
            ErrorCode::CoreStartFailed,
            format!("代理核心本地 SOCKS5 端口 {port} 未在超时内就绪"),
        ))
    }

    /// 自动将官方 `wintun.dll` 同步至运行时目录与代理核心同级目录（若可写），确保 `NativeTun` 模式下 Mihomo 100% 成功加载驱动。
    fn ensure_wintun_for_core(&self, core_binary: &Path) {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll"));
            }
        }
        candidates.push(PathBuf::from(r"C:\Program Files\NetGuard\wintun.dll"));
        candidates.push(Self::sys32_bin("wintun.dll"));

        let Some(src_dll) = candidates.into_iter().find(|p| p.is_file()) else {
            return;
        };
        let src_len = fs::metadata(&src_dll).map(|m| m.len()).unwrap_or(0);
        if src_len == 0 {
            return;
        }

        let mut dsts = vec![self.runtime_dir.join("wintun.dll")];
        if let Some(core_dir) = core_binary.parent() {
            dsts.push(core_dir.join("wintun.dll"));
        }
        for dst in dsts {
            if dst == src_dll {
                continue;
            }
            let same_size = fs::metadata(&dst)
                .map(|m| m.is_file() && m.len() == src_len)
                .unwrap_or(false);
            if !same_size {
                let _ = fs::create_dir_all(&self.runtime_dir);
                let _ = fs::copy(&src_dll, &dst);
            }
        }
    }

    /// 通过 Win32 IP Helper `ConvertInterfaceAliasToLuid` 无损查询指定虚拟网卡（如 `ng0`）的内核 64 位 LUID。
    fn lookup_interface_luid(alias: &str) -> Option<u64> {
        let wide: Vec<u16> = OsStr::new(alias).encode_wide().chain(Some(0)).collect();
        // SAFETY: 标准 Win32 ConvertInterfaceAliasToLuid 只读转换，不持有外部资源。
        unsafe {
            let mut luid: NET_LUID_LH = std::mem::zeroed();
            if ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) == NO_ERROR && luid.Value != 0
            {
                Some(luid.Value)
            } else {
                None
            }
        }
    }

    fn wait_for_tun_interface_luid(
        alias: &str,
        child: &mut Child,
        timeout: Duration,
    ) -> Result<u64, EngineError> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(EngineError::new(
                    ErrorCode::CoreStartFailed,
                    format!(
                        "代理核心在创建虚拟网卡 {alias} 前意外退出 (exit={status})，请检查核心日志或端口占用"
                    ),
                ));
            }
            if let Some(luid) = Self::lookup_interface_luid(alias) {
                return Ok(luid);
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        Err(EngineError::new(
            ErrorCode::CoreStartFailed,
            format!(
                "等待代理核心创建虚拟网卡 {alias} 超时（请确认 wintun.dll 存在且具备管理员权限）"
            ),
        ))
    }

    /// 等待 Windows Tcpip IPv4 协议栈完成对虚拟网卡（如 `ng0`）的接口元素注册，
    /// 彻底根治 Wintun 刚创建或跨引擎重建瞬间调用 `netsh interface ipv4` 报「找不到元素。」的竞态。
    fn wait_for_ipv4_interface_ready(alias: &str, timeout: Duration) {
        let iface_arg = format!("interface={alias}");
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if Self::run_sys32(
                "netsh.exe",
                &["interface", "ipv4", "show", "interface", &iface_arg],
            )
            .is_ok()
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// 配置 `ng0` 接口参数：修复 Windows netsh 手动接口跃点数最小合法值为 `metric=1`（此前 `metric=0` 会报参数错误导致 `dadtransmits=0` 失效！），
    /// 关闭 DAD 重复地址检测等待使静态 IP 0ms 立即进入 Preferred 可用态，并将 MTU 对齐至 1400。
    fn configure_ng0_interface(assign_static_ip: bool) -> Result<(), EngineError> {
        Self::wait_for_ipv4_interface_ready(DEFAULT_TUN_NAME, Duration::from_secs(6));
        let iface_arg = format!("interface={DEFAULT_TUN_NAME}");
        let _ = Self::run_sys32_retry(
            "netsh.exe",
            &[
                "interface",
                "ipv4",
                "set",
                "interface",
                &iface_arg,
                "metric=1",
                "mtu=1400",
                "dadtransmits=0",
                "store=active",
            ],
            5,
            Duration::from_millis(100),
            ErrorCode::CoreStartFailed,
        );
        let _ = Self::run_sys32_retry(
            "netsh.exe",
            &[
                "interface",
                "ipv4",
                "set",
                "subinterface",
                &iface_arg,
                "mtu=1400",
                "store=active",
            ],
            5,
            Duration::from_millis(100),
            ErrorCode::CoreStartFailed,
        );

        let name_arg = format!("name={DEFAULT_TUN_NAME}");
        let addr_arg = format!("addr={NG_WIN_TUN_IPV4}");
        let mask_arg = format!("mask={NG_WIN_TUN_MASK}");

        if assign_static_ip {
            Self::run_sys32_retry(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "address",
                    &name_arg,
                    "source=static",
                    &addr_arg,
                    &mask_arg,
                ],
                10,
                Duration::from_millis(150),
                ErrorCode::CoreStartFailed,
            )?;
        } else {
            // NativeTun 模式下 Mihomo 会通过 inet4-address 原生注入 198.19.247.1/30；轮询确认就绪，若超时未出现再兜底静态赋值。
            let mut has_ip = false;
            for _ in 0..15 {
                if let Ok(out) = Self::run_sys32(
                    "netsh.exe",
                    &["interface", "ipv4", "show", "addresses", &name_arg],
                ) {
                    if out.contains(NG_WIN_TUN_IPV4) {
                        has_ip = true;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            if !has_ip {
                let _ = Self::run_sys32_retry(
                    "netsh.exe",
                    &[
                        "interface",
                        "ipv4",
                        "set",
                        "address",
                        &name_arg,
                        "source=static",
                        &addr_arg,
                        &mask_arg,
                    ],
                    5,
                    Duration::from_millis(120),
                    ErrorCode::CoreStartFailed,
                );
            }
        }
        Ok(())
    }

    fn mihomo_ctrl_request(port: u16, secret: &str, method: &str, path: &str) -> Option<String> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
        let auth_hdr = if secret.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {secret}\r\n")
        };
        // 使用 HTTP/1.0 避免服务端分块传输开销，并在响应解码层额外支持 Transfer-Encoding: chunked 双重兜底。
        let req = format!(
            "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{auth_hdr}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).ok()?;
        let mut raw = Vec::with_capacity(32768);
        stream.take(4 * 1024 * 1024).read_to_end(&mut raw).ok()?;
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let headers = String::from_utf8_lossy(&raw[..sep]);
        decode_http_body(&headers, &raw[sep + 4..])
    }

    /// 通过 Mihomo 本地鉴权 RESTful 控制接口执行 `PUT /configs?force=true` 内存级热重载：
    /// 当 `tun` 配置保持不变时，Mihomo 直接复用现有 `ng0` Wintun 句柄与内核路由，无需杀进程或调用 `netsh.exe`。
    fn mihomo_ctrl_reload_config(port: u16, secret: &str, cfg_path: &Path) -> bool {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        let auth_hdr = if secret.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {secret}\r\n")
        };
        let body = serde_json::json!({
            "path": cfg_path.display().to_string()
        })
        .to_string();
        let req = format!(
            "PUT /configs?force=true HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(req.as_bytes()).is_err() {
            return false;
        }
        let mut resp = Vec::with_capacity(512);
        let _ = stream.take(16384).read_to_end(&mut resp);
        let first_line = String::from_utf8_lossy(&resp);
        let status_line = first_line.lines().next().unwrap_or("");
        status_line.contains(" 204") || status_line.contains(" 200")
    }

    fn parse_mihomo_connections(
        body: &str,
        tracker: &mut NativeConnRateTracker,
    ) -> ConnectionsSnapshot {
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(body) else {
            return ConnectionsSnapshot::default();
        };
        let now_inst = Instant::now();
        let elapsed = tracker.last_sampled.elapsed().as_secs_f64().max(0.25);
        tracker.last_sampled = now_inst;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut next_prev = HashMap::new();
        let mut next_first_seen = HashMap::new();
        let mut next_active_map = HashMap::new();
        let mut total_download_bps = 0u64;
        let mut total_upload_bps = 0u64;
        let mut active_conns = Vec::new();

        if let Some(arr) = doc.get("connections").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                let dl = item.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                let ul = item.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                let (dl_bps, ul_bps) = match tracker.prev_bytes.get(id) {
                    Some(&(prev_dl, prev_ul)) => (
                        ((dl.saturating_sub(prev_dl)) as f64 / elapsed) as u64,
                        ((ul.saturating_sub(prev_ul)) as f64 / elapsed) as u64,
                    ),
                    None => (0, 0),
                };
                next_prev.insert(id.to_string(), (dl, ul));
                total_download_bps = total_download_bps.saturating_add(dl_bps);
                total_upload_bps = total_upload_bps.saturating_add(ul_bps);

                let (seen_inst, started_at_unix) = tracker
                    .first_seen
                    .get(id)
                    .copied()
                    .unwrap_or((now_inst, now_unix));
                next_first_seen.insert(id.to_string(), (seen_inst, started_at_unix));
                let duration_secs = seen_inst.elapsed().as_secs();

                let meta = item.get("metadata");
                let host_raw = meta
                    .and_then(|m| m.get("host"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        meta.and_then(|m| m.get("destinationIP"))
                            .and_then(|v| v.as_str())
                    })
                    .unwrap_or("unknown");
                let dst_port = meta
                    .and_then(|m| m.get("destinationPort"))
                    .and_then(|v| {
                        v.as_str()
                            .map(ToString::to_string)
                            .or_else(|| v.as_u64().map(|n| n.to_string()))
                    })
                    .unwrap_or_default();
                let host = if dst_port.is_empty() {
                    host_raw.to_string()
                } else {
                    format!("{host_raw}:{dst_port}")
                };
                let process = meta
                    .and_then(|m| m.get("process"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("TUN 客户端")
                    .to_string();
                let protocol = meta
                    .and_then(|m| m.get("network"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("tcp")
                    .to_ascii_uppercase();
                let outbound = item
                    .get("chains")
                    .and_then(|v| v.as_array())
                    .and_then(|c| c.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("GUARD-PROXY")
                    .to_string();
                let rule = item
                    .get("rule")
                    .and_then(|v| v.as_str())
                    .unwrap_or("MATCH")
                    .to_string();

                let conn = LiveConnection {
                    id: id.to_string(),
                    host,
                    process,
                    pid: None,
                    protocol,
                    rule,
                    outbound,
                    outbound_kind: ConnectionAction::Proxied,
                    state: ConnectionState::Active,
                    download_bps: dl_bps,
                    upload_bps: ul_bps,
                    download_bytes: dl,
                    upload_bytes: ul,
                    started_at_unix,
                    duration_secs,
                };
                next_active_map.insert(id.to_string(), conn.clone());
                active_conns.push(conn);
            }
        }

        // 将上一轮活跃但本轮已断开的连接归档到最近关闭列表（最多保留 100 条），便于审计排查。
        for (old_id, mut old_conn) in tracker.last_active.drain() {
            if !next_active_map.contains_key(&old_id) {
                old_conn.state = ConnectionState::Closed;
                old_conn.download_bps = 0;
                old_conn.upload_bps = 0;
                tracker.closed_history.push_front(old_conn);
                while tracker.closed_history.len() > 100 {
                    tracker.closed_history.pop_back();
                }
            }
        }

        tracker.prev_bytes = next_prev;
        tracker.first_seen = next_first_seen;
        tracker.last_active = next_active_map;

        active_conns.sort_by(|a, b| {
            (b.download_bps + b.upload_bps)
                .cmp(&(a.download_bps + a.upload_bps))
                .then_with(|| {
                    (b.download_bytes + b.upload_bytes).cmp(&(a.download_bytes + a.upload_bytes))
                })
        });
        let active_count = active_conns.len();
        let closed_count = tracker.closed_history.len();
        let mut connections = active_conns;
        connections.extend(tracker.closed_history.iter().cloned());

        ConnectionsSnapshot {
            total_download_bps,
            total_upload_bps,
            active_count,
            closed_count,
            blocked_count: 0,
            connections,
        }
    }

    /// 在 WFP 防火墙彻底卸除后，若检测到本机存在正在运行并接管全局路由（`/0`、`/1` 或 `/2`）的外部代理 / VPN 虚拟网卡
    /// （如 FlClash、Clash Verge、Mihomo Party、v2rayN TUN、Sing-Box、NekoBox、Hiddify、OpenVPN、WireGuard 等），
    /// 自动向真实物理网关施加短暂的 `/2 -> 物理网关` 路由回绑脉冲并清理 DNS 负缓存：
    /// 1. 触发 Windows `NotifyRouteChange2`，使外部软件的 `auto-detect-interface` / `DefaultInterfaceMonitor` 重新绑定至真实物理网卡，
    ///    彻底消除 `ng0` 销毁后因外部 TUN 自身 `Metric=0` 路由遮蔽而永久悬空在旧 `ng0` 上的死锁；
    /// 2. 在防火墙已完全放开的状态下唤醒外部内核立即重建上游连接与 DoH/DoT DNS 连接池，防止关闭隔离后外部软件假死或无法拉取新订阅。
    pub fn rebind_external_monitors_after_teardown(
        cached_gw: Option<Ipv4Addr>,
        cached_if_idx: Option<u32>,
    ) {
        let route_out = Self::run_sys32("route.exe", &["print", "-4"]).unwrap_or_default();
        let (gw, if_idx) = match cached_gw {
            Some(g) => (Some(g), cached_if_idx),
            None => {
                let netsh_gw =
                    Self::run_sys32("netsh.exe", &["interface", "ipv4", "show", "route"])
                        .ok()
                        .and_then(|out| parse_netsh_physical_gateway(&out));
                match netsh_gw {
                    Some((g, idx)) => (Some(g), Some(idx)),
                    None => (parse_windows_route_print(&route_out).0, None),
                }
            }
        };

        let Some(gw_ip) = gw else {
            return;
        };
        if !has_active_external_tunnel_routes(&route_out, gw_ip) {
            return;
        }

        let gw_str = gw_ip.to_string();
        let pulse_nets = ["0.0.0.0", "64.0.0.0", "128.0.0.0", "192.0.0.0"];
        for net in pulse_nets {
            let added_with_if = if let Some(idx) = if_idx {
                let idx_str = idx.to_string();
                Self::run_sys32(
                    "route.exe",
                    &[
                        "ADD",
                        net,
                        "MASK",
                        "192.0.0.0",
                        &gw_str,
                        "METRIC",
                        "1",
                        "IF",
                        &idx_str,
                    ],
                )
                .is_ok()
            } else {
                false
            };
            if !added_with_if {
                let _ = Self::run_sys32(
                    "route.exe",
                    &["ADD", net, "MASK", "192.0.0.0", &gw_str, "METRIC", "1"],
                );
            }
        }

        std::thread::sleep(Duration::from_millis(350));

        for net in pulse_nets {
            if let Some(idx) = if_idx {
                let idx_str = idx.to_string();
                let _ = Self::run_sys32(
                    "route.exe",
                    &["DELETE", net, "MASK", "192.0.0.0", &gw_str, "IF", &idx_str],
                );
            }
            let _ = Self::run_sys32("route.exe", &["DELETE", net, "MASK", "192.0.0.0", &gw_str]);
        }
        let _ = Self::run_sys32("ipconfig.exe", &["/flushdns"]);
    }
}

impl Platform for WindowsPlatform {
    fn capabilities(&self) -> CapabilityMatrix {
        CapabilityMatrix {
            platform: "windows".into(),
            runtime_block: CapabilitySupport::Verified,
            crash_fail_closed: CapabilitySupport::Verified,
            boot_pre_login: CapabilitySupport::Verified,
            lan_remote_preserve: CapabilitySupport::Verified,
            hot_engine_switch: CapabilitySupport::Verified,
            container_isolation: CapabilitySupport::BestEffort,
        }
    }

    fn dialer_identity(&self) -> Result<DialerIdentity, EngineError> {
        // 准备阶段先返回运行目录占位（非文件），确保 WFP 在核心就绪前保持 Fail-Closed，
        // 待 start_capture_and_core 阶段再精确绑定到目标代理核心二进制 AppID 与 SHA-256。
        Ok(DialerIdentity::WindowsService {
            app_path: self.runtime_dir.display().to_string(),
            service_sid: "NetGuardService".into(),
            sha256: String::new(),
        })
    }

    fn detect_uplinks_and_bridges(
        &self,
        _mode: &UplinkMode,
        _configured_bridges: &[String],
    ) -> Result<(Vec<String>, Vec<String>), EngineError> {
        let (_, _, subnets) = self.refresh_physical_uplink();
        let uplinks: Vec<String> = subnets.into_iter().map(|(iface, _)| iface).collect();
        let uplinks = if uplinks.is_empty() {
            vec!["win-default".into()]
        } else {
            uplinks
        };
        Ok((uplinks, Vec::new()))
    }

    fn check_conflicts(
        &self,
        _uplinks: &[String],
        _bridges: &[String],
        _allow_own_tun: bool,
    ) -> Result<(), EngineError> {
        Ok(())
    }

    fn snapshot_normal_network(&self) -> Result<NetworkSnapshot, EngineError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(NetworkSnapshot {
            captured_at_unix: now,
            dns_backend: "windows-nrpt".into(),
            original_resolv_conf: None,
            had_system_proxy: false,
            platform_opaque: None,
        })
    }

    fn restore_normal_network(&self, _snapshot: &NetworkSnapshot) -> Result<(), EngineError> {
        self.restore_dns()
    }

    fn compute_lan_and_sessions(
        &self,
        _uplinks: &[String],
        lan_policy: &LanPolicy,
    ) -> Result<LanAndSessions, EngineError> {
        let (_, _, subnets) = self.refresh_physical_uplink();
        let netstat_out =
            Self::run_sys32("netstat.exe", &["-ano", "-p", "tcp"]).unwrap_or_default();
        let sockets = parse_windows_netstat_sessions(&netstat_out);
        let warnings = evaluate_remote_sessions(&sockets, &subnets, lan_policy);
        Ok((subnets, warnings))
    }

    fn apply_firewall(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        let (tun_luid, active_bin) = self
            .inner
            .lock()
            .ok()
            .map(|g| (g.tun_luid, g.active_core_binary.clone()))
            .unwrap_or((None, None));
        let mut effective_policy = policy.clone();
        // 当上层状态机触发局域网策略刷新、热切换或看门狗自愈时，可能传入 prepare 阶段的占位目录路径；
        // 若当前已有运行中的代理核心且非 deny_all 模式，自动回填精确二进制路径，防止误杀代理出口。
        if !effective_policy.deny_all_mode {
            if let DialerIdentity::WindowsService {
                ref mut app_path,
                ref mut sha256,
                ..
            } = effective_policy.dialer_identity
            {
                if !std::path::Path::new(app_path).is_file() {
                    if let Some(ref bin) = active_bin {
                        if bin.is_file() {
                            *app_path = bin.display().to_string();
                            *sha256 = sha256_file(bin).unwrap_or_default();
                        }
                    }
                }
            }
        }
        // 在 TUN 活跃期间（如节点热切换 Phase A / Phase C），同步维护首跳 /32 物理主机路由，避免新节点流量掉进 ng0 环路。
        if tun_luid.is_some() && !effective_policy.deny_all_mode {
            let _ = self.sync_endpoint_host_routes(&effective_policy);
        }

        let plan = compile_wfp_transaction(&effective_policy);
        let applied = apply_wfp_plan(&plan, tun_luid)
            .map_err(|e| EngineError::new(ErrorCode::FirewallApplyFailed, e))?;
        self.counters.update_filters(applied);
        if let Ok(mut g) = self.inner.lock() {
            g.last_policy = Some(effective_policy);
            // 首次安装 WFP 规则时按需启动实时拦截事件订阅；若当前环境暂不支持事件采集仅记录警告，不阻断主隔离。
            if g.wfp_monitor.is_none() {
                match WfpNetEventMonitor::start(Arc::clone(&self.counters)) {
                    Ok(mon) => g.wfp_monitor = Some(mon),
                    Err(e) => {
                        warn!(error = %e, "启动 WFP 实时拦截计数订阅失败（已优雅降级，不影响主防火墙）")
                    }
                }
            }
        }
        Ok(())
    }

    fn update_lan_allowlist(&self, subnets: &[(String, Ipv4Net)]) -> Result<(), EngineError> {
        let mut policy = match self.inner.lock().ok().and_then(|g| g.last_policy.clone()) {
            Some(p) => p,
            None => return Ok(()),
        };
        policy.lan_subnets = subnets.to_vec();
        self.apply_firewall(&policy)
    }

    fn remove_firewall(&self) -> Result<(), EngineError> {
        let (cached_gw, cached_if_idx) = self
            .inner
            .lock()
            .ok()
            .map(|mut g| {
                g.wfp_monitor = None;
                (g.physical_gateway, g.physical_if_index)
            })
            .unwrap_or((None, None));
        self.counters.reset();
        remove_wfp_rules(NETGUARD_WFP_PROVIDER_GUID, NETGUARD_WFP_SUBLAYER_GUID)
            .map_err(|e| EngineError::new(ErrorCode::RestoreFailed, e))?;
        Self::rebind_external_monitors_after_teardown(cached_gw, cached_if_idx);
        Ok(())
    }

    fn is_firewall_active(&self) -> Result<bool, EngineError> {
        let require_ipv6 = self
            .inner
            .lock()
            .ok()
            .and_then(|g| g.last_policy.as_ref().map(|p| p.block_ipv6))
            .unwrap_or(true);
        verify_wfp_rules_healthy(
            NETGUARD_WFP_PROVIDER_GUID,
            NETGUARD_WFP_SUBLAYER_GUID,
            require_ipv6,
        )
        .map_err(|e| EngineError::new(ErrorCode::InternalError, e))
    }

    fn firewall_counters(&self) -> FirewallCounters {
        self.counters.snapshot()
    }

    fn validate_core_config(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        if !spec.binary_path.is_file() {
            return Err(EngineError::new(
                ErrorCode::CoreValidationFailed,
                format!("代理核心不存在: {}", spec.binary_path.display()),
            ));
        }
        if spec
            .binary_path
            .parent()
            .is_some_and(guard_drivers::is_untrusted_engine_dir)
        {
            return Err(EngineError::new(
                ErrorCode::CoreValidationFailed,
                format!(
                    "拒绝加载非受控目录中的代理核心: {}",
                    spec.binary_path.display()
                ),
            ));
        }
        let actual_sha = sha256_file(&spec.binary_path).map_err(|e| {
            EngineError::new(
                ErrorCode::CoreValidationFailed,
                format!("无法读取并计算代理核心 SHA-256: {e}"),
            )
        })?;
        if let Some(ref expected) = spec.expected_sha256 {
            if !expected.is_empty() && !actual_sha.eq_ignore_ascii_case(expected) {
                return Err(EngineError::new(
                    ErrorCode::CoreValidationFailed,
                    format!(
                        "代理核心 SHA-256 校验不匹配 (expected={expected}, actual={actual_sha})"
                    ),
                ));
            }
        }
        Ok(())
    }

    fn start_capture_and_core(
        &self,
        spec: &CoreLaunchSpec,
        policy: &FirewallPolicy,
    ) -> Result<(), EngineError> {
        let mut refined_policy = policy.clone();
        refined_policy.dialer_identity = DialerIdentity::WindowsService {
            app_path: spec.binary_path.display().to_string(),
            service_sid: "NetGuardService".into(),
            sha256: sha256_file(&spec.binary_path).unwrap_or_default(),
        };

        if spec.capture_mode == CaptureMode::NativeTun {
            self.ensure_wintun_for_core(&spec.binary_path);
        }

        // 1. 预先建立首跳节点 -> 真实物理网卡 (/32 + IF <idx>) 直连路由，并在拉起代理核心前率先放行其 WFP AppID！
        //    彻底杜绝核心启动第 0 毫秒预连接撞上 WFP 阻断墙或误入外部软件残留 TUN（如 FlClash 0.0.0.0/0）。
        self.sync_endpoint_host_routes(&refined_policy)?;
        self.apply_firewall(&refined_policy)?;

        let (mut child, job, cfg_path) = match self.spawn_sandboxed_core(spec) {
            Ok(triple) => triple,
            Err(err) => {
                // 启动失败时回退至不含拨号器放行的锁墙策略，严守 Fail-Closed。
                let _ = self.apply_firewall(policy);
                return Err(err);
            }
        };

        if spec.capture_mode == CaptureMode::UnifiedTunSocks5 {
            if let Err(err) =
                Self::wait_for_loopback_socks(spec.local_socks_port, Duration::from_secs(10))
            {
                let mut c = Some(child);
                let mut j = Some(job);
                Self::kill_child(&mut c, &mut j);
                if let Some(ref p) = cfg_path {
                    Self::scrub_file(p);
                }
                let _ = self.apply_firewall(policy);
                return Err(err);
            }

            let socks_cfg = Arc::new(RwLock::new(Socks5Config {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
                auth: spec.socks_auth.clone(),
            }));
            let reverse_map = DnsReverseMap::new();
            let dns_listen = SocketAddr::from((Ipv4Addr::new(127, 77, 0, 1), 53));
            let dns_handle = match self.rt.block_on(spawn_dns_proxy(
                dns_listen,
                Arc::clone(&socks_cfg),
                vec![
                    (Ipv4Addr::new(1, 1, 1, 1), 53),
                    (Ipv4Addr::new(8, 8, 8, 8), 53),
                ],
                reverse_map.clone(),
            )) {
                Ok(h) => h,
                Err(e) => {
                    let mut c = Some(child);
                    let mut j = Some(job);
                    Self::kill_child(&mut c, &mut j);
                    if let Some(ref p) = cfg_path {
                        Self::scrub_file(p);
                    }
                    let _ = self.apply_firewall(policy);
                    return Err(EngineError::new(ErrorCode::DnsApplyFailed, e.to_string()));
                }
            };

            let tun_handle = {
                // 确保在 Tokio 运行时上下文内创建 smoltcp 异步转发任务，兼容非 Tokio 线程调用。
                let _enter = self.rt.enter();
                match spawn_windows_tun_forwarder(
                    DEFAULT_TUN_NAME,
                    Arc::clone(&socks_cfg),
                    vec![
                        (Ipv4Addr::new(1, 1, 1, 1), 53),
                        (Ipv4Addr::new(8, 8, 8, 8), 53),
                    ],
                    reverse_map,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        dns_handle.shutdown();
                        let mut c = Some(child);
                        let mut j = Some(job);
                        Self::kill_child(&mut c, &mut j);
                        if let Some(ref p) = cfg_path {
                            Self::scrub_file(p);
                        }
                        let _ = self.apply_firewall(policy);
                        return Err(EngineError::new(ErrorCode::CoreStartFailed, e.to_string()));
                    }
                }
            };

            let luid = tun_handle.adapter_luid;

            // 先设置 metric=1 与 dadtransmits=0，再赋专属静态地址 198.19.247.1/30，确保 IP 第 0 毫秒即为 Preferred 可用态。
            if let Err(err) = Self::configure_ng0_interface(true) {
                tun_handle.shutdown();
                dns_handle.shutdown();
                let mut c = Some(child);
                let mut j = Some(job);
                Self::kill_child(&mut c, &mut j);
                if let Some(ref p) = cfg_path {
                    Self::scrub_file(p);
                }
                let _ = self.apply_firewall(policy);
                return Err(err);
            }

            {
                let mut g = self.inner.lock().unwrap();
                g.kill_child();
                if let Some(old_cfg) = g.active_config_path.take() {
                    if Some(&old_cfg) != cfg_path.as_ref() {
                        Self::scrub_file(&old_cfg);
                    }
                }
                g.child = Some(child);
                g.job = Some(job);
                g.tun_luid = Some(luid);
                g.tun_handle = Some(tun_handle);
                g.dns_handle = Some(dns_handle);
                g.socks_cfg = Some(socks_cfg);
                g.active_core_binary = Some(spec.binary_path.clone());
                g.active_config_path = cfg_path;
                g.active_capture_mode = Some(CaptureMode::UnifiedTunSocks5);
                g.mihomo_ctrl = None;
            }

            // 携带精确代理核心 AppID 与 ng0 Wintun LUID 重新原子提交 WFP 规则，放行全机经由 ng0 的隧道流量。
            if let Err(err) = self.apply_firewall(&refined_policy) {
                let _ = self.stop_capture_and_core();
                let _ = self.apply_firewall(policy);
                return Err(err);
            }
        } else {
            // NativeTun 模式：由 Mihomo 原生驱动 Wintun ng0 (Google gVisor 协议栈 + 0ms Fake-IP DNS)，
            // 守护进程精确获取 ng0 64-bit LUID 并绑定至内核 WFP 放行规则。
            let luid = match Self::wait_for_tun_interface_luid(
                DEFAULT_TUN_NAME,
                &mut child,
                Duration::from_secs(10),
            ) {
                Ok(id) => id,
                Err(err) => {
                    let mut c = Some(child);
                    let mut j = Some(job);
                    Self::kill_child(&mut c, &mut j);
                    if let Some(ref p) = cfg_path {
                        Self::scrub_file(p);
                    }
                    let _ = self.apply_firewall(policy);
                    return Err(err);
                }
            };

            if let Err(err) =
                Self::wait_for_loopback_socks(spec.local_socks_port, Duration::from_secs(10))
            {
                let mut c = Some(child);
                let mut j = Some(job);
                Self::kill_child(&mut c, &mut j);
                if let Some(ref p) = cfg_path {
                    Self::scrub_file(p);
                }
                let _ = self.apply_firewall(policy);
                return Err(err);
            }

            let _ = Self::configure_ng0_interface(false);
            info!(
                engine = spec.engine.as_str(),
                tun_luid = luid,
                "NativeTun ng0 Wintun 适配器已就绪"
            );

            {
                let mut g = self.inner.lock().unwrap();
                g.kill_child();
                if let Some(old_cfg) = g.active_config_path.take() {
                    if Some(&old_cfg) != cfg_path.as_ref() {
                        Self::scrub_file(&old_cfg);
                    }
                }
                g.child = Some(child);
                g.job = Some(job);
                g.tun_luid = Some(luid);
                g.tun_handle = None;
                g.dns_handle = None;
                g.socks_cfg = None;
                g.active_core_binary = Some(spec.binary_path.clone());
                g.active_config_path = cfg_path;
                g.active_capture_mode = Some(CaptureMode::NativeTun);
                g.mihomo_ctrl = spec
                    .controller_port
                    .map(|p| (p, spec.controller_secret.clone().unwrap_or_default()));
                g.native_rates = NativeConnRateTracker::default();
            }

            if let Err(err) = self.apply_firewall(&refined_policy) {
                let _ = self.stop_capture_and_core();
                let _ = self.apply_firewall(policy);
                return Err(err);
            }
        }
        Ok(())
    }

    fn swap_core_backend(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        let (prev_policy, prev_mode) = self
            .inner
            .lock()
            .ok()
            .map(|g| (g.last_policy.clone(), g.active_capture_mode))
            .unwrap_or((None, None));

        // 情形 1：前后均为 UnifiedTunSocks5，保持 ng0 不断开，仅热替换后端 SOCKS5 进程与端口。
        if prev_mode == Some(CaptureMode::UnifiedTunSocks5)
            && spec.capture_mode == CaptureMode::UnifiedTunSocks5
        {
            if let Some(mut policy) = prev_policy.clone() {
                policy.dialer_identity = DialerIdentity::WindowsService {
                    app_path: spec.binary_path.display().to_string(),
                    service_sid: "NetGuardService".into(),
                    sha256: sha256_file(&spec.binary_path).unwrap_or_default(),
                };
                self.apply_firewall(&policy)?;
            }

            let (new_child, new_job, new_cfg_path) = match self.spawn_sandboxed_core(spec) {
                Ok(triple) => triple,
                Err(err) => {
                    if let Some(old) = prev_policy {
                        let _ = self.apply_firewall(&old);
                    }
                    return Err(err);
                }
            };
            if let Err(err) =
                Self::wait_for_loopback_socks(spec.local_socks_port, Duration::from_secs(10))
            {
                let mut c = Some(new_child);
                let mut j = Some(new_job);
                Self::kill_child(&mut c, &mut j);
                if let Some(ref p) = new_cfg_path {
                    Self::scrub_file(p);
                }
                if let Some(old) = prev_policy {
                    let _ = self.apply_firewall(&old);
                }
                return Err(err);
            }
            let mut g = self.inner.lock().unwrap();
            if let Some(socks_lock) = &g.socks_cfg {
                let new_cfg = Socks5Config {
                    addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
                    auth: spec.socks_auth.clone(),
                };
                self.rt.block_on(async {
                    *socks_lock.write().await = new_cfg;
                });
            }
            g.kill_child();
            if let Some(old_cfg) = g.active_config_path.take() {
                if Some(&old_cfg) != new_cfg_path.as_ref() {
                    Self::scrub_file(&old_cfg);
                }
            }
            g.child = Some(new_child);
            g.job = Some(new_job);
            g.active_core_binary = Some(spec.binary_path.clone());
            g.active_config_path = new_cfg_path;
            return Ok(());
        }

        // 情形 2：前后均为 Mihomo NativeTun —— 优先通过本地鉴权控制端口 `PUT /configs?force=true` 原地无感热切，
        // 保持同一 mihomo.exe 进程与同一 ng0 Wintun 适配器不断开、零 netsh 路由重建！
        if prev_mode == Some(CaptureMode::NativeTun)
            && spec.capture_mode == CaptureMode::NativeTun
            && spec.engine == guard_protocol::EngineKind::Mihomo
        {
            let existing_ctrl = self.inner.lock().ok().and_then(|mut g| {
                let alive = g
                    .child
                    .as_mut()
                    .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
                if alive {
                    g.mihomo_ctrl.clone().zip(Some(g.tun_luid))
                } else {
                    None
                }
            });

            if let (Some(((cur_port, cur_secret), prev_luid)), Some(cfg_text)) =
                (existing_ctrl, spec.rendered_config.as_ref())
            {
                let _ = fs::create_dir_all(&self.runtime_dir);
                let _ = guard_engine::apply_strict_private_dacl(&self.runtime_dir);
                let new_cfg_path = spec.config_path.clone().unwrap_or_else(|| {
                    self.runtime_dir
                        .join(format!("core-mihomo-{}.json", spec.local_socks_port))
                });
                // 保持正在运行的 Mihomo 控制端口与 Bearer 密钥恒定，确保连续多次热切与实时连接监控 100% 无缝衔接。
                let pinned_cfg = match serde_json::from_str::<serde_json::Value>(cfg_text) {
                    Ok(mut doc) => {
                        doc["external-controller"] =
                            serde_json::json!(format!("127.0.0.1:{cur_port}"));
                        doc["secret"] = serde_json::json!(cur_secret);
                        serde_json::to_string_pretty(&doc).unwrap_or_else(|_| cfg_text.clone())
                    }
                    Err(_) => cfg_text.clone(),
                };
                if fs::write(&new_cfg_path, &pinned_cfg).is_ok()
                    && guard_engine::apply_strict_private_dacl(&new_cfg_path).is_ok()
                {
                    if Self::mihomo_ctrl_reload_config(cur_port, &cur_secret, &new_cfg_path)
                        && Self::wait_for_loopback_socks(
                            spec.local_socks_port,
                            Duration::from_secs(5),
                        )
                        .is_ok()
                    {
                        let cur_luid = Self::lookup_interface_luid(DEFAULT_TUN_NAME);
                        {
                            let mut g = self.inner.lock().unwrap();
                            if let Some(old_cfg) = g.active_config_path.take() {
                                if old_cfg != new_cfg_path {
                                    Self::scrub_file(&old_cfg);
                                }
                            }
                            g.active_config_path = Some(new_cfg_path);
                            if let Some(luid) = cur_luid {
                                g.tun_luid = Some(luid);
                            }
                            g.mihomo_ctrl = Some((cur_port, cur_secret));
                        }
                        // 若 Mihomo 重建了 ng0 导致 LUID 变化，同步刷新 WFP LUID 与路由；若 LUID 未变，原路由与 DNS 全程保持有效！
                        if cur_luid.is_some() && cur_luid != prev_luid {
                            if let Some(ref pol) = prev_policy {
                                self.apply_firewall(pol)?;
                                self.apply_routes(pol)?;
                                self.apply_dns(pol.dns_listen_addr)?;
                            }
                        }
                        return Ok(());
                    }
                    Self::scrub_file(&new_cfg_path);
                }
            }
        }

        // 情形 3：跨引擎切换（如 Mihomo NativeTun <-> Xray UnifiedTunSocks5）或控制接口不可达兜底。
        // WFP expanded_policy 在内核层全程保持锁墙零泄漏，先停止旧核心并轮询确认旧 ng0 接口与监听端口彻底释放，再重建新 ng0、路由与 DNS。
        let Some(policy) = prev_policy else {
            return Err(EngineError::new(
                ErrorCode::InternalError,
                "缺少当前防火墙策略，无法执行热切换",
            ));
        };
        let _ = self.stop_capture_and_core();
        let release_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < release_deadline {
            if Self::lookup_interface_luid(DEFAULT_TUN_NAME).is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.start_capture_and_core(spec, &policy)?;
        self.apply_routes(&policy)?;
        self.apply_dns(policy.dns_listen_addr)?;
        Ok(())
    }

    fn stop_capture_and_core(&self) -> Result<(), EngineError> {
        {
            let mut g = self.inner.lock().unwrap();
            if let Some(h) = g.dns_handle.take() {
                h.shutdown();
            }
            if let Some(h) = g.tun_handle.take() {
                h.shutdown();
            }
            g.socks_cfg = None;
            g.tun_luid = None;
            g.active_core_binary = None;
            g.active_capture_mode = None;
            g.mihomo_ctrl = None;
            g.native_rates = NativeConnRateTracker::default();
            g.kill_child();
            if let Some(cfg_path) = g.active_config_path.take() {
                Self::scrub_file(&cfg_path);
            }
        }
        Self::scrub_runtime_configs(&self.runtime_dir);
        Ok(())
    }

    fn is_capture_ready(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|g| g.child.is_some() && (g.tun_handle.is_some() || g.tun_luid.is_some()))
    }

    fn apply_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        self.sync_endpoint_host_routes(policy)?;
        Self::wait_for_ipv4_interface_ready(DEFAULT_TUN_NAME, Duration::from_secs(6));

        // 使用四分前缀 0.0.0.0/2, 64.0.0.0/2, 128.0.0.0/2, 192.0.0.0/2 指向 ng0 (198.19.247.2)：
        // 1. 最长前缀匹配天然压制 FlClash 的 /0 与 Clash Verge / Sing-Box / OpenVPN 的 /1 路由（免手动关原软件 TUN！）；
        // 2. 不影响 /24 局域网直连（如 RDP 3389）与 /32 节点直连；
        // 3. store=active 仅驻留内核内存，意外断电重启后自动消失。
        let iface_arg = format!("interface={DEFAULT_TUN_NAME}");
        let nexthop_arg = format!("nexthop={NG_WIN_TUN_NEXTHOP}");
        for prefix in NG_WIN_TUN_ROUTES {
            let _ = Self::run_sys32(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    prefix,
                    &iface_arg,
                    "store=active",
                ],
            );
            Self::run_sys32_retry(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    prefix,
                    &iface_arg,
                    &nexthop_arg,
                    "metric=1",
                    "store=active",
                ],
                15,
                Duration::from_millis(200),
                ErrorCode::RouteApplyFailed,
            )?;
        }
        Ok(())
    }

    fn remove_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        let (mut gw, mut if_idx, mut all_hosts) = self
            .inner
            .lock()
            .ok()
            .map(|mut g| {
                (
                    g.physical_gateway,
                    g.physical_if_index,
                    std::mem::take(&mut g.applied_host_routes),
                )
            })
            .unwrap_or((None, None, HashSet::new()));

        if gw.is_none() {
            let (detected_gw, detected_idx, _) = self.refresh_physical_uplink();
            gw = detected_gw;
            if_idx = detected_idx;
        }
        for ep in &policy.approved_endpoints {
            if let IpAddr::V4(v4) = ep.ip {
                all_hosts.insert(v4);
            }
        }

        for (exe, args) in build_scoped_route_cleanup_commands(&all_hosts, gw, if_idx) {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = Self::run_sys32(exe, &arg_refs);
        }
        Ok(())
    }

    fn apply_dns(&self, dns_ip: Ipv4Addr) -> Result<(), EngineError> {
        Self::wait_for_ipv4_interface_ready(DEFAULT_TUN_NAME, Duration::from_secs(6));
        // 将 ng0 网卡静态 DNS 设为单播虚拟网关 198.19.247.2（主）与 1.1.1.1（备），
        // 确保绕过 Windows NRPT 直接读取网卡 DNS 的 Chrome / Edge / Electron 内置异步解析器 100% 走 ng0 隧道解析！
        let primary_tun_dns = format!("addr={NG_WIN_TUN_NEXTHOP}");
        let name_arg = format!("name={DEFAULT_TUN_NAME}");
        Self::run_sys32_retry(
            "netsh.exe",
            &[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &name_arg,
                "source=static",
                &primary_tun_dns,
                "validate=no",
            ],
            15,
            Duration::from_millis(200),
            ErrorCode::DnsApplyFailed,
        )?;
        let _ = Self::run_sys32(
            "netsh.exe",
            &[
                "interface",
                "ipv4",
                "add",
                "dnsservers",
                &name_arg,
                "address=1.1.1.1",
                "index=2",
                "validate=no",
            ],
        );
        // 同时写入 Windows 全局 NRPT 策略（`.` -> 127.77.0.1），将系统 Dnscache 统一收口到本地回环 DNS 代理，
        // 且全程不修改任何物理网卡原有的 DHCP/静态 DNS 设置。
        if let Err(err) = apply_nrpt_dns_rule(dns_ip) {
            return Err(EngineError::new(ErrorCode::DnsApplyFailed, err));
        }
        // 刷新系统 DNS 客户端缓存，触发 Dnscache 立即应用 NRPT 策略并清空历史直连记录。
        let _ = Self::run_sys32("ipconfig.exe", &["/flushdns"]);
        Ok(())
    }

    fn restore_dns(&self) -> Result<(), EngineError> {
        remove_nrpt_dns_rule().map_err(|err| {
            warn!(error = %err, "删除 NetGuard NRPT 策略失败，保留防火墙阻断");
            EngineError::new(
                ErrorCode::RestoreFailed,
                format!("清理 NetGuard NRPT DNS 策略失败: {err}"),
            )
        })?;
        let _ = Self::run_sys32("ipconfig.exe", &["/flushdns"]);
        Ok(())
    }

    fn probe_proxy(&self, spec: &CoreLaunchSpec) -> ProxyProbeResult {
        let cfg = Socks5Config {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
            auth: spec.socks_auth.clone(),
        };
        // 使用全球任播纯 IP 探针避免探测阶段依赖额外 DNS 解析环路。
        let target = Socks5Target::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443);
        match self
            .rt
            .block_on(probe_socks5(&cfg, &target, Duration::from_secs(6)))
        {
            Ok(ms) => ProxyProbeResult {
                state: ProbeState::Reachable,
                latency_ms: Some(ms),
                active_node_id: None,
            },
            Err(_) => ProxyProbeResult {
                state: ProbeState::Unreachable,
                latency_ms: None,
                active_node_id: None,
            },
        }
    }

    fn yield_external_proxy(&self, spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        // 若外部代理控制器可达则优雅请求其释放 TUN；若不可达也不阻断（四分路由 /2 与独立网段已原生保证零冲突覆盖）。
        if let Err(e) = self.rt.block_on(guard_discovery::yield_external_tun(spec)) {
            warn!(error = %e, "外部代理控制器未响应自动关闭 TUN，已自动降级采用 /2 最长前缀路由无感压制");
        } else {
            std::thread::sleep(Duration::from_millis(400));
        }
        Ok(())
    }

    fn restore_external_proxy(&self, spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        let _ = self
            .rt
            .block_on(guard_discovery::restore_external_tun(spec));
        Ok(())
    }

    fn connections_snapshot(&self) -> ConnectionsSnapshot {
        let ctrl = {
            let Ok(rt) = self.inner.lock() else {
                return ConnectionsSnapshot::default();
            };
            if let Some(h) = rt.tun_handle.as_ref() {
                return h.inner.connections_snapshot();
            }
            rt.mihomo_ctrl.clone()
        };
        let Some((port, secret)) = ctrl else {
            return ConnectionsSnapshot::default();
        };
        let Some(body) = Self::mihomo_ctrl_request(port, &secret, "GET", "/connections") else {
            return ConnectionsSnapshot::default();
        };
        let Ok(mut rt) = self.inner.lock() else {
            return ConnectionsSnapshot::default();
        };
        Self::parse_mihomo_connections(&body, &mut rt.native_rates)
    }

    fn close_connection(&self, id: &str) -> Result<(), EngineError> {
        let ctrl = {
            let Ok(rt) = self.inner.lock() else {
                return Ok(());
            };
            if let Some(h) = rt.tun_handle.as_ref() {
                h.inner.close_connection(id);
                return Ok(());
            }
            rt.mihomo_ctrl.clone()
        };
        if let Some((port, secret)) = ctrl {
            if !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                let path = format!("/connections/{id}");
                let _ = Self::mihomo_ctrl_request(port, &secret, "DELETE", &path);
            }
        }
        Ok(())
    }

    fn close_all_connections(&self) -> Result<(), EngineError> {
        let ctrl = {
            let Ok(rt) = self.inner.lock() else {
                return Ok(());
            };
            if let Some(h) = rt.tun_handle.as_ref() {
                h.inner.close_all_connections();
                return Ok(());
            }
            rt.mihomo_ctrl.clone()
        };
        if let Some((port, secret)) = ctrl {
            let _ = Self::mihomo_ctrl_request(port, &secret, "DELETE", "/connections");
        }
        Ok(())
    }
}

/// 生成严格绑定 NetGuard 自身虚拟网卡 (`ng0`)、专属下一跳 (`198.19.247.2`) 或物理上行网关的路由删除指令，
/// 确保退出恢复时绝不误删其他 VPN / 代理客户端在同前缀（如 `0.0.0.0/1`、`0.0.0.0/2`、`198.18.0.0/16`）上建立的路由。
fn build_scoped_route_cleanup_commands(
    host_ips: &HashSet<Ipv4Addr>,
    physical_gw: Option<Ipv4Addr>,
    physical_if_index: Option<u32>,
) -> Vec<(&'static str, Vec<String>)> {
    let mut cmds = Vec::new();
    let iface_arg = format!("interface={DEFAULT_TUN_NAME}");
    let nexthop_arg = format!("nexthop={NG_WIN_TUN_NEXTHOP}");

    for prefix in NG_WIN_TUN_ROUTES {
        cmds.push((
            "netsh.exe",
            vec![
                "interface".into(),
                "ipv4".into(),
                "delete".into(),
                "route".into(),
                prefix.into(),
                iface_arg.clone(),
                nexthop_arg.clone(),
                "store=active".into(),
            ],
        ));
    }

    for (net, mask) in [
        ("0.0.0.0", "192.0.0.0"),
        ("64.0.0.0", "192.0.0.0"),
        ("128.0.0.0", "192.0.0.0"),
        ("192.0.0.0", "192.0.0.0"),
        ("198.19.0.0", "255.255.128.0"),
        ("198.18.0.2", "255.255.255.255"),
        ("172.19.0.2", "255.255.255.255"),
        ("198.18.0.0", "255.255.0.0"),
        ("172.19.0.0", "255.255.0.0"),
    ] {
        // 显式指定网关 198.19.247.2，避免删除指向其他虚拟网卡的同前缀路由。
        cmds.push((
            "route.exe",
            vec![
                "DELETE".into(),
                net.into(),
                "MASK".into(),
                mask.into(),
                NG_WIN_TUN_NEXTHOP.into(),
            ],
        ));
    }

    let mut sorted_hosts: Vec<Ipv4Addr> = host_ips.iter().copied().collect();
    sorted_hosts.sort();
    for host in sorted_hosts {
        let dst = host.to_string();
        if let Some(gw) = physical_gw {
            let gw_str = gw.to_string();
            if let Some(if_idx) = physical_if_index {
                cmds.push((
                    "route.exe",
                    vec![
                        "DELETE".into(),
                        dst.clone(),
                        "MASK".into(),
                        "255.255.255.255".into(),
                        gw_str.clone(),
                        "IF".into(),
                        if_idx.to_string(),
                    ],
                ));
            }
            cmds.push((
                "route.exe",
                vec![
                    "DELETE".into(),
                    dst,
                    "MASK".into(),
                    "255.255.255.255".into(),
                    gw_str,
                ],
            ));
        }
    }

    cmds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_and_empty_windows_output_cleanly() {
        assert_eq!(decode_windows_output(b""), "");
        assert_eq!(decode_windows_output("确定。\r\n".as_bytes()), "确定。\r\n");
        assert_eq!(decode_windows_output(b"OK!\r\n"), "OK!\r\n");
    }

    #[test]
    fn decodes_chunked_mihomo_connections_and_tracks_closed_history() {
        let json = r#"{"downloadTotal":4096,"uploadTotal":1024,"connections":[{"id":"c-1","download":2048,"upload":512,"chains":["guard-1","GUARD-PROXY"],"rule":"MATCH","metadata":{"network":"tcp","host":"claude.ai","destinationPort":"443","process":"chrome.exe"}}]}"#;
        let part1 = &json[..64];
        let part2 = &json[64..];
        let chunked = format!(
            "{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            part1.len(),
            part1,
            part2.len(),
            part2
        );
        let headers =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked";
        let decoded = decode_http_body(headers, chunked.as_bytes()).expect("chunked decode");
        assert_eq!(decoded, json);

        let mut tracker = NativeConnRateTracker::default();
        let snap1 = WindowsPlatform::parse_mihomo_connections(&decoded, &mut tracker);
        assert_eq!(snap1.active_count, 1);
        assert_eq!(snap1.closed_count, 0);
        assert_eq!(snap1.connections[0].host, "claude.ai:443");
        assert_eq!(snap1.connections[0].process, "chrome.exe");

        // 连接消失后应自动归档为已关闭状态
        let empty = r#"{"downloadTotal":4096,"uploadTotal":1024,"connections":[]}"#;
        let snap2 = WindowsPlatform::parse_mihomo_connections(empty, &mut tracker);
        assert_eq!(snap2.active_count, 0);
        assert_eq!(snap2.closed_count, 1);
        assert_eq!(snap2.connections[0].state, ConnectionState::Closed);
    }

    #[test]
    fn scoped_route_cleanup_never_deletes_other_vpn_routes_with_identical_prefixes() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct SimRoute {
            prefix: String,
            mask: String,
            gateway: String,
            iface: String,
        }

        let mut table = vec![
            // NetGuard 自身创建的路由
            SimRoute {
                prefix: "0.0.0.0".into(),
                mask: "192.0.0.0".into(),
                gateway: NG_WIN_TUN_NEXTHOP.into(),
                iface: DEFAULT_TUN_NAME.into(),
            },
            SimRoute {
                prefix: "198.18.0.0".into(),
                mask: "255.255.0.0".into(),
                gateway: NG_WIN_TUN_NEXTHOP.into(),
                iface: DEFAULT_TUN_NAME.into(),
            },
            SimRoute {
                prefix: "203.0.113.10".into(),
                mask: "255.255.255.255".into(),
                gateway: "192.168.1.1".into(),
                iface: "if-12".into(),
            },
            // 其他代理软件（如 FlClash / OpenVPN）在同一前缀上创建的路由
            SimRoute {
                prefix: "0.0.0.0".into(),
                mask: "192.0.0.0".into(),
                gateway: "198.18.0.1".into(),
                iface: "Meta".into(),
            },
            SimRoute {
                prefix: "0.0.0.0".into(),
                mask: "128.0.0.0".into(),
                gateway: "10.8.0.1".into(),
                iface: "OpenVPN".into(),
            },
            SimRoute {
                prefix: "198.18.0.0".into(),
                mask: "255.255.0.0".into(),
                gateway: "198.18.0.1".into(),
                iface: "Meta".into(),
            },
            SimRoute {
                prefix: "203.0.113.10".into(),
                mask: "255.255.255.255".into(),
                gateway: "10.8.0.1".into(),
                iface: "OpenVPN".into(),
            },
        ];

        let mut hosts = HashSet::new();
        hosts.insert(Ipv4Addr::new(203, 0, 113, 10));
        let cmds = build_scoped_route_cleanup_commands(
            &hosts,
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(12),
        );

        // 断言没有任何一条 route.exe DELETE 缺少网关约束，且绝不包含 0.0.0.0/1 (128.0.0.0)
        for (exe, args) in &cmds {
            if *exe == "route.exe" && args.first().map(String::as_str) == Some("DELETE") {
                assert!(
                    args.len() >= 5,
                    "route.exe DELETE 必须包含显式网关约束: {args:?}"
                );
                assert_ne!(args[3], "128.0.0.0");
                let dst = &args[1];
                let mask = &args[3];
                let gw = &args[4];
                table.retain(|r| !(&r.prefix == dst && &r.mask == mask && &r.gateway == gw));
            }
        }

        // NetGuard 的 3 条路由应全部被清除，而其他代理同前缀的 4 条路由必须 100% 保留！
        assert_eq!(table.len(), 4);
        assert!(table
            .iter()
            .all(|r| r.gateway != NG_WIN_TUN_NEXTHOP && r.gateway != "192.168.1.1"));
    }

    #[test]
    fn scrub_runtime_configs_zeroes_and_removes_rendered_secrets() {
        let tmp = std::env::temp_dir().join(format!("ng-scrub-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = tmp.join("core-mihomo-20999.json");
        fs::write(&cfg, r#"{"uuid":"synthetic-secret-uuid-9999"}"#).unwrap();
        assert!(cfg.is_file());

        WindowsPlatform::scrub_runtime_configs(&tmp);
        assert!(!cfg.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
