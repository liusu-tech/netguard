use crate::dns::{apply_linux_dns, detect_dns_backend, restore_linux_dns, LinuxDnsBackend};
use crate::nft::{parse_nft_counters, render_nft_lan_update, render_nft_policy, NFT_TABLE};
use crate::proc_net::parse_proc_net_tcp_remote_sessions;
use guard_drivers::CoreLaunchSpec;
use guard_engine::{EngineError, NetworkSnapshot, Platform};
use guard_policy::{
    compute_lan_subnets, evaluate_remote_sessions, DialerIdentity, FirewallPolicy, KernelRoute,
};
use guard_protocol::{
    CapabilityMatrix, CapabilitySupport, CaptureMode, ConnectionsSnapshot, ErrorCode,
    ExternalHandoverSpec, FirewallCounters, LanDirection, LanPolicy, LanPortSpec, ProbeState,
    ProxyProbeResult, RemoteSessionWarning, UplinkMode, DEFAULT_TUN_NAME,
};
use guard_tun::dns::{spawn_dns_proxy, DnsProxyHandle, DnsReverseMap};
use guard_tun::socks5::{probe_socks5, Socks5Config, Socks5Target};
use guard_tun::tun_linux::{spawn_linux_tun_forwarder, TunForwarderHandle};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

const NFT_BIN: &str = "/usr/sbin/nft";
const IP_BIN: &str = "/usr/bin/ip";
const ROUTE_TABLE: &str = "18242";
const ROUTE_PROTOCOL: &str = "242";
const PRIORITIES: [u32; 4] = [18240, 18241, 18242, 18243];

struct RunningRuntime {
    child: Option<Child>,
    tun_handle: Option<TunForwarderHandle>,
    dns_handle: Option<DnsProxyHandle>,
    socks_cfg: Option<Arc<RwLock<Socks5Config>>>,
    dns_backend: LinuxDnsBackend,
    original_resolv_conf: Option<String>,
}

pub struct LinuxPlatform {
    rt: tokio::runtime::Handle,
    runtime_dir: PathBuf,
    dialer_uid: u32,
    dialer_gid: u32,
    no_system_dns: bool,
    inner: Mutex<RunningRuntime>,
}

impl LinuxPlatform {
    pub fn new(
        rt: tokio::runtime::Handle,
        runtime_dir: PathBuf,
        dialer_uid: u32,
        dialer_gid: u32,
    ) -> Self {
        Self {
            rt,
            runtime_dir,
            dialer_uid,
            dialer_gid,
            no_system_dns: false,
            inner: Mutex::new(RunningRuntime {
                child: None,
                tun_handle: None,
                dns_handle: None,
                socks_cfg: None,
                dns_backend: detect_dns_backend(),
                original_resolv_conf: None,
            }),
        }
    }

    pub fn with_no_system_dns(mut self, skip: bool) -> Self {
        self.no_system_dns = skip;
        self
    }

    fn run_cmd(bin: &str, args: &[&str], stdin_data: Option<&str>) -> Result<String, EngineError> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C.UTF-8")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().map_err(|e| {
            EngineError::new(ErrorCode::InternalError, format!("无法执行 {bin}: {e}"))
        })?;
        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data.as_bytes()).map_err(|e| {
                    EngineError::new(ErrorCode::InternalError, format!("写入 {bin} 失败: {e}"))
                })?;
            }
        }
        let output = child.wait_with_output().map_err(|e| {
            EngineError::new(ErrorCode::InternalError, format!("等待 {bin} 失败: {e}"))
        })?;
        if !output.status.success() {
            return Err(EngineError::new(
                ErrorCode::InternalError,
                format!("{bin} 执行失败（退出码 {:?}）", output.status.code()),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn write_runtime_config(&self, spec: &CoreLaunchSpec) -> Result<Option<PathBuf>, EngineError> {
        let (Some(content), Some(path)) = (&spec.rendered_config, &spec.config_path) else {
            return Ok(None);
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
        }
        fs::write(path, content)
            .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o640));
        // Make config readable by the dedicated low-priv dialer GID.
        // SAFETY: Standard POSIX chown on a regular file we just created.
        unsafe {
            let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
                .map_err(|_| EngineError::new(ErrorCode::InvalidInput, "路径含 NUL 字节"))?;
            libc::chown(c_path.as_ptr(), 0, self.dialer_gid);
        }
        Ok(Some(path.clone()))
    }

    fn verify_engine_binary(spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        if !spec.binary_path.is_file() {
            return Err(EngineError::new(
                ErrorCode::BinaryIntegrityFailed,
                format!("代理核心二进制不存在: {}", spec.binary_path.display()),
            ));
        }
        if guard_drivers::is_untrusted_engine_dir(&spec.binary_path) {
            return Err(EngineError::new(
                ErrorCode::BinaryIntegrityFailed,
                format!(
                    "拒绝执行不受信任目录中的代理核心: {}",
                    spec.binary_path.display()
                ),
            ));
        }
        if unsafe { libc::geteuid() } == 0
            && !guard_drivers::is_root_owned_trusted_unix_binary(&spec.binary_path)
        {
            return Err(EngineError::new(
                ErrorCode::BinaryIntegrityFailed,
                format!(
                    "安全拒绝：代理核心或其上级目录非 root 受控只读权限: {}",
                    spec.binary_path.display()
                ),
            ));
        }
        if let Some(ref expected) = spec.expected_sha256 {
            if !expected.is_empty() {
                let actual = guard_policy::sha256_file(&spec.binary_path).map_err(|e| {
                    EngineError::new(ErrorCode::BinaryIntegrityFailed, e.to_string())
                })?;
                if !actual.eq_ignore_ascii_case(expected) {
                    return Err(EngineError::new(
                        ErrorCode::BinaryIntegrityFailed,
                        "代理核心 SHA-256 完整性校验未通过",
                    ));
                }
            }
        }
        Ok(())
    }

    fn scrub_runtime_configs(runtime_dir: &Path) {
        let Ok(entries) = fs::read_dir(runtime_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("core-") && (name.ends_with(".json") || name.ends_with(".yaml")) {
                let len = meta.len().min(4 * 1024 * 1024) as usize;
                if len > 0 {
                    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&p) {
                        use std::io::Write;
                        let _ = f.write_all(&vec![0u8; len]);
                        let _ = f.sync_all();
                    }
                }
                let _ = fs::remove_file(&p);
            }
        }
    }

    fn spawn_sandboxed_core(&self, spec: &CoreLaunchSpec) -> Result<Child, EngineError> {
        Self::verify_engine_binary(spec)?;
        let _ = self.write_runtime_config(spec)?;
        let core_home = self.runtime_dir.join("core-home");
        let _ = fs::create_dir_all(&core_home);
        let _ = fs::set_permissions(&core_home, fs::Permissions::from_mode(0o700));
        if self.dialer_uid != 0 {
            if let Ok(c_home) = std::ffi::CString::new(core_home.to_string_lossy().as_bytes()) {
                unsafe {
                    let _ = libc::chown(c_home.as_ptr(), self.dialer_uid, self.dialer_gid);
                }
            }
        }

        let mut cmd = Command::new(&spec.binary_path);
        cmd.args(&spec.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", &core_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let uid = self.dialer_uid;
        let gid = self.dialer_gid;
        // SAFETY: pre_exec runs only async-signal-safe syscalls: PR_SET_PDEATHSIG + setgroups/setgid/setuid.
        unsafe {
            cmd.pre_exec(move || {
                // Guarantee the proxy engine dies immediately if netguardd exits unexpectedly.
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::geteuid() == 0 && uid != 0 {
                    let groups = [gid as libc::gid_t];
                    if libc::setgroups(1, groups.as_ptr()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        cmd.spawn().map_err(|e| {
            Self::scrub_runtime_configs(&self.runtime_dir);
            EngineError::new(
                ErrorCode::CoreStartFailed,
                format!("无法启动代理核心 {}: {e}", spec.engine.as_str()),
            )
        })
    }

    fn wait_for_loopback_socks(port: u16, timeout: Duration) -> Result<(), EngineError> {
        let deadline = std::time::Instant::now() + timeout;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        while std::time::Instant::now() < deadline {
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(EngineError::new(
            ErrorCode::CoreStartFailed,
            format!("代理核心未在限定时间内监听 127.0.0.1:{port}"),
        ))
    }

    fn kill_child(child: &mut Option<Child>) {
        if let Some(mut c) = child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Platform for LinuxPlatform {
    fn capabilities(&self) -> CapabilityMatrix {
        CapabilityMatrix {
            platform: "linux".into(),
            runtime_block: CapabilitySupport::Verified,
            crash_fail_closed: CapabilitySupport::Verified,
            boot_pre_login: CapabilitySupport::Verified,
            lan_remote_preserve: CapabilitySupport::Verified,
            hot_engine_switch: CapabilitySupport::Verified,
            container_isolation: CapabilitySupport::Verified,
        }
    }

    fn dialer_identity(&self) -> Result<DialerIdentity, EngineError> {
        Ok(DialerIdentity::UnixUid {
            uid: self.dialer_uid,
            cgroup_path: None,
        })
    }

    fn detect_uplinks_and_bridges(
        &self,
        mode: &UplinkMode,
        configured_bridges: &[String],
    ) -> Result<(Vec<String>, Vec<String>), EngineError> {
        let sys_net = Path::new("/sys/class/net");
        let mut auto_uplinks = Vec::new();
        let mut auto_bridges = Vec::new();
        if let Ok(entries) = fs::read_dir(sys_net) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let path = entry.path();
                if path.join("device").exists() {
                    auto_uplinks.push(name.clone());
                }
                if (name == "docker0" || name.starts_with("br-")) && path.join("bridge").exists() {
                    auto_bridges.push(name);
                }
            }
        }
        auto_uplinks.sort();
        auto_bridges.sort();

        let uplinks = match mode {
            UplinkMode::AutoPhysical => {
                if auto_uplinks.is_empty() {
                    return Err(EngineError::new(
                        ErrorCode::ConflictDetected,
                        "未检测到可用物理网卡",
                    ));
                }
                auto_uplinks
            }
            UplinkMode::Pinned { interfaces } => interfaces.clone(),
        };

        let bridges = if configured_bridges.is_empty() {
            auto_bridges
        } else {
            configured_bridges.to_vec()
        };
        Ok((uplinks, bridges))
    }

    fn check_conflicts(
        &self,
        _uplinks: &[String],
        bridges: &[String],
        allow_own_tun: bool,
    ) -> Result<(), EngineError> {
        if let Ok(stdout) = Self::run_cmd(IP_BIN, &["-j", "-d", "link", "show"], None) {
            let links: Vec<Value> = serde_json::from_str(&stdout).unwrap_or_default();
            for item in links {
                let name = item.get("ifname").and_then(Value::as_str).unwrap_or("");
                let kind = item
                    .pointer("/linkinfo/info_kind")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if kind == "tun" && !(allow_own_tun && name == DEFAULT_TUN_NAME) {
                    return Err(EngineError::new(
                        ErrorCode::ConflictDetected,
                        format!("检测到已有 TUN 接口 {name}，请先停用外部代理 TUN"),
                    ));
                }
                if matches!(kind, "macvlan" | "ipvlan" | "wireguard") {
                    return Err(EngineError::new(
                        ErrorCode::ConflictDetected,
                        format!("检测到冲突接口 {name} ({kind})，请先停用该网络"),
                    ));
                }
            }
        }
        let sys_net = Path::new("/sys/class/net");
        for br in bridges {
            let brif = sys_net.join(br).join("brif");
            if let Ok(ports) = fs::read_dir(brif) {
                for p in ports.flatten() {
                    if p.path().join("device").exists() {
                        return Err(EngineError::new(
                            ErrorCode::ConflictDetected,
                            format!("网桥 {br} 桥接了物理网卡，拒绝放行"),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn snapshot_normal_network(&self) -> Result<NetworkSnapshot, EngineError> {
        let backend = detect_dns_backend();
        let resolv = fs::read_to_string("/etc/resolv.conf").ok();
        let mut g = self.inner.lock().unwrap();
        g.dns_backend = backend;
        g.original_resolv_conf = resolv.clone();
        Ok(NetworkSnapshot {
            captured_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            dns_backend: backend.as_str().to_string(),
            original_resolv_conf: resolv,
            had_system_proxy: false,
            platform_opaque: None,
        })
    }

    fn restore_normal_network(&self, snapshot: &NetworkSnapshot) -> Result<(), EngineError> {
        if self.no_system_dns {
            return Ok(());
        }
        let backend = match snapshot.dns_backend.as_str() {
            "systemd-resolved" => LinuxDnsBackend::SystemdResolved,
            "networkmanager" => LinuxDnsBackend::NetworkManager,
            _ => LinuxDnsBackend::ResolvConfAtomic,
        };
        restore_linux_dns(
            backend,
            DEFAULT_TUN_NAME,
            snapshot.original_resolv_conf.as_deref(),
        )
    }

    fn compute_lan_and_sessions(
        &self,
        uplinks: &[String],
        lan_policy: &LanPolicy,
    ) -> Result<(Vec<(String, Ipv4Net)>, Vec<RemoteSessionWarning>), EngineError> {
        let stdout = Self::run_cmd(
            IP_BIN,
            &[
                "-j", "-4", "route", "show", "table", "main", "scope", "link",
            ],
            None,
        )?;
        let parsed: Vec<Value> = serde_json::from_str(&stdout).unwrap_or_default();
        let routes: Vec<KernelRoute> = parsed
            .into_iter()
            .filter_map(|item| {
                let dev = item.get("dev")?.as_str()?.to_string();
                let dst = item.get("dst")?.as_str()?.to_string();
                let is_kernel = item.get("protocol").and_then(Value::as_str) == Some("kernel");
                let has_gw = item.get("gateway").is_some();
                Some(KernelRoute {
                    dev,
                    dst,
                    is_kernel_onlink: is_kernel,
                    has_gateway: has_gw,
                })
            })
            .collect();

        let subnets = compute_lan_subnets(uplinks, &routes);
        // Inspect active inbound TCP sessions across all well-known remote ports + user-configured ports.
        let mut watch_ports: std::collections::BTreeSet<u16> =
            [22u16, 3389, 3390, 5900, 445].into_iter().collect();
        watch_ports.extend(lan_policy.inbound_remote_ports.iter().copied());
        for rule in &lan_policy.custom_rules {
            if rule.enabled
                && matches!(
                    rule.direction,
                    LanDirection::InboundReply | LanDirection::Bidirectional
                )
            {
                if let LanPortSpec::Ports { ports } = &rule.ports {
                    watch_ports.extend(ports.iter().copied());
                }
            }
        }
        let watch_vec: Vec<u16> = watch_ports.into_iter().collect();
        let tcp_table = fs::read_to_string("/proc/net/tcp").unwrap_or_default();
        let sessions = parse_proc_net_tcp_remote_sessions(&tcp_table, &watch_vec);
        let warnings = evaluate_remote_sessions(&sessions, &subnets, lan_policy);
        Ok((subnets, warnings))
    }

    fn apply_firewall(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        let batch = render_nft_policy(policy);
        Self::run_cmd(NFT_BIN, &["-c", "-f", "-"], Some(&batch)).map_err(|_| {
            EngineError::new(ErrorCode::FirewallApplyFailed, "nftables 规则预检失败")
        })?;
        Self::run_cmd(NFT_BIN, &["-f", "-"], Some(&batch)).map_err(|_| {
            EngineError::new(ErrorCode::FirewallApplyFailed, "nftables 规则装载失败")
        })?;
        Ok(())
    }

    fn update_lan_allowlist(&self, subnets: &[(String, Ipv4Net)]) -> Result<(), EngineError> {
        let batch = render_nft_lan_update(subnets);
        Self::run_cmd(NFT_BIN, &["-f", "-"], Some(&batch))
            .map_err(|_| EngineError::new(ErrorCode::FirewallApplyFailed, "刷新 LAN 集合失败"))?;
        Ok(())
    }

    fn remove_firewall(&self) -> Result<(), EngineError> {
        let batch = format!("destroy table inet {NFT_TABLE}\n");
        Self::run_cmd(NFT_BIN, &["-f", "-"], Some(&batch))
            .map_err(|_| EngineError::new(ErrorCode::RestoreFailed, "移除 nftables 隔离表失败"))?;
        Ok(())
    }

    fn is_firewall_active(&self) -> Result<bool, EngineError> {
        let stdout = Self::run_cmd(NFT_BIN, &["-j", "list", "tables"], None)?;
        let val: Value = serde_json::from_str(&stdout).unwrap_or_default();
        let present = val
            .get("nftables")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|item| {
                    let t = item.get("table");
                    t.and_then(|v| v.get("name")).and_then(Value::as_str) == Some(NFT_TABLE)
                        && t.and_then(|v| v.get("family")).and_then(Value::as_str) == Some("inet")
                })
            });
        Ok(present)
    }

    fn firewall_counters(&self) -> FirewallCounters {
        match Self::run_cmd(NFT_BIN, &["-j", "list", "table", "inet", NFT_TABLE], None) {
            Ok(out) => parse_nft_counters(&out),
            Err(_) => FirewallCounters::default(),
        }
    }

    fn validate_core_config(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        Self::verify_engine_binary(spec)?;
        let Some(validate_args) = &spec.validate_args else {
            return Ok(());
        };
        let _ = self.write_runtime_config(spec)?;
        let core_home = self.runtime_dir.join("core-home");
        let _ = fs::create_dir_all(&core_home);
        let _ = fs::set_permissions(&core_home, fs::Permissions::from_mode(0o700));
        if self.dialer_uid != 0 {
            if let Ok(c_home) = std::ffi::CString::new(core_home.to_string_lossy().as_bytes()) {
                unsafe {
                    let _ = libc::chown(c_home.as_ptr(), self.dialer_uid, self.dialer_gid);
                }
            }
        }
        let uid = self.dialer_uid;
        let gid = self.dialer_gid;
        let mut cmd = Command::new(&spec.binary_path);
        cmd.args(validate_args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", &core_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                if libc::geteuid() == 0 && uid != 0 {
                    let groups = [gid as libc::gid_t];
                    if libc::setgroups(1, groups.as_ptr()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let status = cmd.status();
        Self::scrub_runtime_configs(&self.runtime_dir);
        let status = status.map_err(|e| {
            EngineError::new(
                ErrorCode::CoreValidationFailed,
                format!("无法执行核心语法校验: {e}"),
            )
        })?;
        if !status.success() {
            return Err(EngineError::new(
                ErrorCode::CoreValidationFailed,
                format!("{} 配置语法校验未通过", spec.engine.as_str()),
            ));
        }
        Ok(())
    }

    fn start_capture_and_core(
        &self,
        spec: &CoreLaunchSpec,
        policy: &FirewallPolicy,
    ) -> Result<(), EngineError> {
        let child = self.spawn_sandboxed_core(spec)?;
        if spec.capture_mode == CaptureMode::UnifiedTunSocks5 {
            if let Err(err) =
                Self::wait_for_loopback_socks(spec.local_socks_port, Duration::from_secs(10))
            {
                let mut tmp = Some(child);
                Self::kill_child(&mut tmp);
                return Err(err);
            }
            let socks_cfg = Arc::new(RwLock::new(Socks5Config {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
                auth: spec.socks_auth.clone(),
            }));
            let rev = DnsReverseMap::new();
            let tun_handle = self
                .rt
                .block_on(spawn_linux_tun_forwarder(
                    &policy.tun_interface,
                    Arc::clone(&socks_cfg),
                    vec![],
                    rev.clone(),
                ))
                .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;

            // Bring up ng0 interface with IPv4 address.
            Self::run_cmd(
                IP_BIN,
                &[
                    "-4",
                    "addr",
                    "replace",
                    "198.18.0.1/30",
                    "dev",
                    &policy.tun_interface,
                ],
                None,
            )?;
            Self::run_cmd(
                IP_BIN,
                &["link", "set", "dev", &policy.tun_interface, "up"],
                None,
            )?;

            let dns_handle = self
                .rt
                .block_on(spawn_dns_proxy(
                    SocketAddr::from((policy.dns_listen_addr, 53)),
                    Arc::clone(&socks_cfg),
                    vec![],
                    rev,
                ))
                .map_err(|e| EngineError::new(ErrorCode::DnsApplyFailed, e.to_string()))?;

            let mut g = self.inner.lock().unwrap();
            Self::kill_child(&mut g.child);
            g.child = Some(child);
            g.tun_handle = Some(tun_handle);
            g.dns_handle = Some(dns_handle);
            g.socks_cfg = Some(socks_cfg);
        } else {
            let mut g = self.inner.lock().unwrap();
            Self::kill_child(&mut g.child);
            g.child = Some(child);
        }
        Ok(())
    }

    fn swap_core_backend(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        let new_child = self.spawn_sandboxed_core(spec)?;
        if spec.capture_mode == CaptureMode::UnifiedTunSocks5 {
            if let Err(err) =
                Self::wait_for_loopback_socks(spec.local_socks_port, Duration::from_secs(10))
            {
                let mut tmp = Some(new_child);
                Self::kill_child(&mut tmp);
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
            Self::kill_child(&mut g.child);
            g.child = Some(new_child);
        } else {
            let mut g = self.inner.lock().unwrap();
            Self::kill_child(&mut g.child);
            g.child = Some(new_child);
        }
        Ok(())
    }

    fn stop_capture_and_core(&self) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if let Some(h) = g.dns_handle.take() {
            h.shutdown();
        }
        if let Some(h) = g.tun_handle.take() {
            h.shutdown();
        }
        g.socks_cfg = None;
        Self::kill_child(&mut g.child);
        Self::scrub_runtime_configs(&self.runtime_dir);
        Ok(())
    }

    fn is_capture_ready(&self) -> bool {
        Self::run_cmd(
            IP_BIN,
            &["-j", "-d", "link", "show", "dev", DEFAULT_TUN_NAME],
            None,
        )
        .is_ok_and(|out| out.contains("\"UP\""))
    }

    fn apply_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        let uid = match &policy.dialer_identity {
            DialerIdentity::UnixUid { uid, .. } => *uid,
            _ => self.dialer_uid,
        };
        let uid_range = format!("{uid}-{uid}");
        Self::run_cmd(
            IP_BIN,
            &[
                "-4",
                "route",
                "replace",
                "default",
                "dev",
                &policy.tun_interface,
                "table",
                ROUTE_TABLE,
                "proto",
                ROUTE_PROTOCOL,
            ],
            None,
        )
        .map_err(|_| EngineError::new(ErrorCode::RouteApplyFailed, "添加隔离路由表失败"))?;

        let rules: [Vec<&str>; 4] = [
            vec!["uidrange", &uid_range, "lookup", "main"],
            vec![
                "ipproto", "udp", "sport", "68", "dport", "67", "lookup", "main",
            ],
            vec!["lookup", "main", "suppress_prefixlength", "0"],
            vec!["lookup", ROUTE_TABLE],
        ];
        for (pref, sel) in PRIORITIES.iter().zip(rules.iter()) {
            let pref_s = pref.to_string();
            let mut args = vec!["-4", "rule", "add", "pref", &pref_s];
            args.extend_from_slice(sel);
            args.extend_from_slice(&["protocol", ROUTE_PROTOCOL]);
            Self::run_cmd(IP_BIN, &args, None).map_err(|_| {
                EngineError::new(ErrorCode::RouteApplyFailed, "添加策略路由规则失败")
            })?;
        }
        Ok(())
    }

    fn remove_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        for pref in PRIORITIES {
            let pref_s = pref.to_string();
            let _ = Self::run_cmd(
                IP_BIN,
                &[
                    "-4",
                    "rule",
                    "del",
                    "pref",
                    &pref_s,
                    "protocol",
                    ROUTE_PROTOCOL,
                ],
                None,
            );
        }
        let _ = Self::run_cmd(
            IP_BIN,
            &[
                "-4",
                "route",
                "del",
                "default",
                "dev",
                &policy.tun_interface,
                "table",
                ROUTE_TABLE,
                "proto",
                ROUTE_PROTOCOL,
            ],
            None,
        );
        Ok(())
    }

    fn apply_dns(&self, dns_ip: Ipv4Addr) -> Result<(), EngineError> {
        if self.no_system_dns {
            return Ok(());
        }
        let backend = self.inner.lock().unwrap().dns_backend;
        apply_linux_dns(backend, DEFAULT_TUN_NAME, dns_ip)
    }

    fn restore_dns(&self) -> Result<(), EngineError> {
        if self.no_system_dns {
            return Ok(());
        }
        let (backend, orig) = {
            let g = self.inner.lock().unwrap();
            (g.dns_backend, g.original_resolv_conf.clone())
        };
        restore_linux_dns(backend, DEFAULT_TUN_NAME, orig.as_deref())
    }

    fn probe_proxy(&self, spec: &CoreLaunchSpec) -> ProxyProbeResult {
        if spec.capture_mode == CaptureMode::UnifiedTunSocks5 {
            let cfg = Socks5Config {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
                auth: spec.socks_auth.clone(),
            };
            let target = Socks5Target::Domain("www.gstatic.com".into(), 443);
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
        } else {
            ProxyProbeResult {
                state: ProbeState::Unknown,
                latency_ms: None,
                active_node_id: None,
            }
        }
    }

    fn yield_external_proxy(&self, spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        let yielded = self
            .rt
            .block_on(guard_discovery::yield_external_tun(spec))
            .map_err(|e| EngineError::new(ErrorCode::ConflictDetected, e.to_string()))?;
        if yielded {
            // Wait up to 5 seconds for external proxy TUN device to finish tearing down.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if self.check_conflicts(&[], &[], false).is_ok() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(120));
            }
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
        self.inner
            .lock()
            .ok()
            .and_then(|rt| rt.tun_handle.as_ref().map(|h| h.connections_snapshot()))
            .unwrap_or_default()
    }

    fn close_connection(&self, id: &str) -> Result<(), EngineError> {
        if let Ok(rt) = self.inner.lock() {
            if let Some(h) = rt.tun_handle.as_ref() {
                h.close_connection(id);
            }
        }
        Ok(())
    }

    fn close_all_connections(&self) -> Result<(), EngineError> {
        if let Ok(rt) = self.inner.lock() {
            if let Some(h) = rt.tun_handle.as_ref() {
                h.close_all_connections();
            }
        }
        Ok(())
    }
}
