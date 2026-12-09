use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use guard_drivers::discover_engines;
use guard_policy::{
    audit_raw_xray_json, import_clash_yaml, import_singbox_json, import_uri_lines,
    import_xray_json, IsolationProfile,
};
use guard_protocol::{CaptureMode, DaemonRequest, DaemonResponse, EngineKind, UplinkMode};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "netguard-ctl", about = "NetGuard 独立控制与离线应急恢复命令行")]
struct Cli {
    #[arg(long, default_value = "/run/netguard/daemon.sock")]
    socket: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum EngineArg {
    Xray,
    V2ray,
    Mihomo,
    Singbox,
    Custom,
}

impl From<EngineArg> for EngineKind {
    fn from(value: EngineArg) -> Self {
        match value {
            EngineArg::Xray => EngineKind::Xray,
            EngineArg::V2ray => EngineKind::V2Ray,
            EngineArg::Mihomo => EngineKind::Mihomo,
            EngineArg::Singbox => EngineKind::SingBox,
            EngineArg::Custom => EngineKind::CustomBinary,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ImportFormat {
    ClashYaml,
    Uri,
    XrayJson,
    SingboxJson,
    RawXrayAudit,
}

#[derive(Subcommand)]
enum Commands {
    /// 查看当前隔离状态与能力矩阵
    Status,
    /// 扫描本机可用的代理核心引擎 (Xray / V2Ray / Mihomo / sing-box)
    Engines,
    /// 自动扫描本机已安装的代理客户端 (Clash Verge / Mihomo Party / v2rayN / Nekoray 等) 及当前激活节点
    Discover,
    /// 运行全维度出口 IP 纯净度、DNS/WebRTC/IPv6 泄露与 Claude 可用性综合体检（0–100 评分）
    Probe,
    /// 从 Clash YAML / V2RayN URI / Xray JSON / sing-box JSON 导入并导出规范隔离配置
    Import {
        #[arg(long, value_enum)]
        format: ImportFormat,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        pin_ip: Option<IpAddr>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// 一键执行 prepare -> arm -> activate 启动严格网络隔离
    Enable {
        #[arg(long, value_enum, default_value = "xray")]
        engine: EngineArg,
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, default_value_t = false)]
        native_tun: bool,
    },
    /// 隔离态零中断热切换引擎或节点池
    Rotate {
        #[arg(long, value_enum)]
        engine: EngineArg,
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        expected_version: u64,
        #[arg(long, default_value_t = false)]
        native_tun: bool,
    },
    /// 关闭隔离并恢复正常网络（支持 --emergency 离线应急恢复）
    Disable {
        #[arg(long, default_value_t = false)]
        emergency: bool,
    },
    /// 从标准输入读取单行 JSON IPC 请求并转发至特权守护进程（供 Polkit / 桌面前端使用）
    RpcStdin,
    /// 从受保护文件读取单行 JSON IPC 请求并将响应写入目标文件（供 Windows UAC 提权使用）
    RpcFile {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// 从受保护文件读取编排流程（开启/关闭隔离），在单次 UAC 提权内完成全部阶段
    RpcFlowFile {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// 受控提权助手：清理孤儿管道占用并启动/平滑重启守护进程（供桌面端 UAC 调用，消除临时脚本）
    EnsureDaemon {
        #[arg(long)]
        daemon_exe: PathBuf,
        #[arg(long, default_value_t = false)]
        service: bool,
    },
    /// 受控提权助手：校验并将已下载的代理核心安装至受保护的系统引擎目录
    InstallEngine {
        #[arg(long, value_enum)]
        engine: EngineArg,
        #[arg(long)]
        source: PathBuf,
    },
}

#[cfg(any(windows, target_os = "macos"))]
fn is_read_only_req(req: &DaemonRequest) -> bool {
    matches!(
        req,
        DaemonRequest::Status {}
            | DaemonRequest::ListEngines {}
            | DaemonRequest::DiscoverClients {}
            | DaemonRequest::ListConnections {}
            | DaemonRequest::HealthCheck {}
    )
}

#[cfg(target_os = "macos")]
fn resolve_macos_socket_path(configured: &std::path::Path, req: &DaemonRequest) -> PathBuf {
    if configured.as_os_str() != "/run/netguard/daemon.sock" {
        return configured.to_path_buf();
    }
    let base = std::path::Path::new("/var/run/netguard");
    let preferred = if is_read_only_req(req) {
        base.join("read.sock")
    } else {
        base.join("admin.sock")
    };
    if preferred.exists() {
        preferred
    } else {
        base.join("daemon.sock")
    }
}

#[cfg(unix)]
async fn rpc(socket: &std::path::Path, req: &DaemonRequest) -> Result<DaemonResponse> {
    #[cfg(target_os = "macos")]
    let target_sock = resolve_macos_socket_path(socket, req);
    #[cfg(not(target_os = "macos"))]
    let target_sock = socket.to_path_buf();

    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::UnixStream::connect(&target_sock),
    )
    .await
    .map_err(|_| anyhow::anyhow!("连接守护进程套接字超时: {}", target_sock.display()))?
    .with_context(|| format!("无法连接守护进程套接字 {}", target_sock.display()))?;

    // Verify connected Unix socket peer is owned by root (`uid == 0`) via kernel `LOCAL_PEERCRED` / `SO_PEERCRED`
    // (covers `/private/var/run/...` symlinks and custom `--socket` paths with zero TOCTOU).
    let allow_unpriv = std::env::var("NETGUARD_ALLOW_UNPRIVILEGED_DAEMON")
        .ok()
        .is_some_and(|v| v == "1");
    if !allow_unpriv {
        let cred = stream
            .peer_cred()
            .context("无法读取守护进程 Unix 套接字对端身份")?;
        if cred.uid() != 0 {
            bail!(
                "安全拦截：守护进程套接字 {} 由非特权进程 (uid={}) 监听，拒绝传输任何敏感配置",
                target_sock.display(),
                cred.uid()
            );
        }
    }

    let (reader, mut writer) = stream.into_split();
    let payload = format!("{}\n", serde_json::to_string(req)?);
    writer.write_all(payload.as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(reader).read_line(&mut line).await?;
    let resp: DaemonResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

fn scrub_and_remove_file(path: &std::path::Path) {
    use std::io::Write;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_file() {
        let len = usize::try_from(meta.len().clamp(4096, 4 * 1024 * 1024)).unwrap_or(4096);
        let mut opts = fs::OpenOptions::new();
        opts.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        if let Ok(mut f) = opts.open(path) {
            let _ = f.write_all(&vec![0u8; len]);
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn write_ipc_response_file(output: &std::path::Path, content: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::os::unix::io::AsRawFd;

        if let Ok(existing) = fs::symlink_metadata(output) {
            if existing.file_type().is_symlink() {
                bail!(
                    "安全拦截：IPC 响应路径为符号链接，拒绝写入: {}",
                    output.display()
                );
            }
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(output)
            .with_context(|| {
                format!(
                    "无法安全打开 IPC 响应文件（拒绝跟随符号链接） {}",
                    output.display()
                )
            })?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;

        // SAFETY: `fchmod` and `fchown` operate strictly on the open `RawFd` (zero symlink TOCTOU!).
        unsafe {
            let _ = libc::fchmod(f.as_raw_fd(), 0o600);
        }
        if let Some(parent) = output.parent() {
            if let Ok(pmeta) = fs::symlink_metadata(parent) {
                if pmeta.file_type().is_dir() {
                    unsafe {
                        let _ = libc::fchown(f.as_raw_fd(), pmeta.uid(), pmeta.gid());
                    }
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(output, content)
            .with_context(|| format!("无法写入 IPC 响应文件 {}", output.display()))?;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn ensure_macos_netguard_user() -> Result<()> {
    let c_name = std::ffi::CString::new("_netguard").unwrap();
    // SAFETY: Standard POSIX getpwnam check.
    if unsafe { !libc::getpwnam(c_name.as_ptr()).is_null() } {
        return Ok(());
    }

    let mut chosen_id = None;
    for candidate in (400..500u32).chain(300..400u32) {
        // SAFETY: Standard POSIX getpwuid / getgrgid checks for an unused system ID.
        let uid_free = unsafe { libc::getpwuid(candidate).is_null() };
        let gid_free = unsafe { libc::getgrgid(candidate).is_null() };
        if uid_free && gid_free {
            chosen_id = Some(candidate);
            break;
        }
    }
    let Some(id) = chosen_id else {
        bail!("未能在 macOS 300..499 范围内分配空闲的系统沙箱账户 UID/GID (_netguard)");
    };
    let id_str = id.to_string();
    let dscl = "/usr/bin/dscl";
    for args in [
        vec![".", "-create", "/Groups/_netguard"],
        vec![
            ".",
            "-create",
            "/Groups/_netguard",
            "PrimaryGroupID",
            &id_str,
        ],
        vec![".", "-create", "/Groups/_netguard", "Password", "*"],
        vec![".", "-create", "/Users/_netguard"],
        vec![".", "-create", "/Users/_netguard", "UniqueID", &id_str],
        vec![
            ".",
            "-create",
            "/Users/_netguard",
            "PrimaryGroupID",
            &id_str,
        ],
        vec![
            ".",
            "-create",
            "/Users/_netguard",
            "UserShell",
            "/usr/bin/false",
        ],
        vec![
            ".",
            "-create",
            "/Users/_netguard",
            "NFSHomeDirectory",
            "/var/empty",
        ],
        vec![
            ".",
            "-create",
            "/Users/_netguard",
            "RealName",
            "NetGuard Core Sandbox",
        ],
        vec![".", "-create", "/Users/_netguard", "IsHidden", "1"],
        vec![".", "-create", "/Users/_netguard", "Password", "*"],
    ] {
        let status = std::process::Command::new(dscl)
            .args(&args)
            .status()
            .context("调用 /usr/bin/dscl 创建 _netguard 沙箱用户失败")?;
        if !status.success() {
            bail!("dscl 创建 _netguard 系统账户失败: {:?}", args);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_pipe_server_privileged(
    client: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TokenElevation, TokenUser, WinLocalSystemSid,
        TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let mut server_pid: u32 = 0;
        if GetNamedPipeServerProcessId(client.as_raw_handle(), &mut server_pid) == 0
            || server_pid == 0
        {
            bail!("无法核验命名管道服务端进程身份");
        }
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid);
        if hproc.is_null() {
            let err = GetLastError();
            if err == ERROR_ACCESS_DENIED {
                // 对端运行在更高完整性级别或 LocalSystem 服务会话，非普通用户态欺骗进程。
                return Ok(());
            }
            bail!("无法打开命名管道服务端进程以核验身份 (os error {err})");
        }

        let mut htok = std::ptr::null_mut();
        if OpenProcessToken(hproc, TOKEN_QUERY, &mut htok) == 0 || htok.is_null() {
            let err = GetLastError();
            let _ = CloseHandle(hproc);
            if err == ERROR_ACCESS_DENIED {
                return Ok(());
            }
            bail!("无法读取命名管道服务端令牌 (os error {err})");
        }

        let mut is_trusted = false;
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
                is_trusted = true;
            }
        }
        if !is_trusted {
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
                is_trusted = true;
            }
        }
        let _ = CloseHandle(htok);
        let _ = CloseHandle(hproc);

        if !is_trusted {
            bail!(
                "安全拦截：命名管道对端进程 (PID={server_pid}) 未具备 SYSTEM 或管理员特权，拒绝通信"
            );
        }
        Ok(())
    }
}

#[cfg(windows)]
async fn rpc(_socket: &PathBuf, req: &DaemonRequest) -> Result<DaemonResponse> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let pipe = if is_read_only_req(req) {
        r"\\.\pipe\netguard-read"
    } else {
        r"\\.\pipe\netguard-admin"
    };
    let mut attempts = 0u32;
    let client = loop {
        // SECURITY_IDENTIFICATION (0x0001_0000): 禁止服务端模拟客户端令牌提升权限。
        match ClientOptions::new()
            .security_qos_flags(0x0001_0000)
            .open(pipe)
        {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(231) && attempts < 20 => {
                // ERROR_PIPE_BUSY: server is rotating to next pipe instance.
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "无法连接 Windows 守护进程命名管道 {pipe}（请确认 NetGuardService 已启动，写操作需管理员权限）"
                    )
                });
            }
        }
    };
    verify_pipe_server_privileged(&client)?;
    let (reader, mut writer) = tokio::io::split(client);
    let payload = format!("{}\n", serde_json::to_string(req)?);
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;
    let mut line = String::new();
    BufReader::new(reader).read_line(&mut line).await?;
    let resp: DaemonResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Engines => {
            let engines = discover_engines();
            println!("{}", serde_json::to_string_pretty(&engines)?);
        }
        Commands::Discover => {
            let clients = guard_discovery::discover_local_clients(&[]).await;
            println!("{}", serde_json::to_string_pretty(&clients)?);
        }
        Commands::Probe => {
            let status_snap = rpc(&cli.socket, &DaemonRequest::Status {})
                .await
                .ok()
                .and_then(|r| match r {
                    DaemonResponse::Status(s) => Some(s),
                    _ => None,
                });
            let ctx = match status_snap {
                Some(ref s) => guard_probe::DiagnosticsContext {
                    isolation_active: s.phase == guard_protocol::Phase::Active,
                    guard_confirmed: s.guard_state == guard_protocol::GuardState::Confirmed,
                    physical_dns_blocked: s.phase != guard_protocol::Phase::Normal
                        && s.lan_policy.block_lan_dns,
                    dropped_outbound_packets: s.firewall_counters.dropped_outbound_packets,
                    kernel_ipv6_blocked: s.phase != guard_protocol::Phase::Normal,
                    client_timezone: None,
                    client_language: None,
                },
                None => guard_probe::DiagnosticsContext::default(),
            };
            let report = guard_probe::run_home_diagnostics(ctx).await;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Status => {
            let resp = rpc(&cli.socket, &DaemonRequest::Status {}).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Import {
            format,
            input,
            pin_ip,
            output,
        } => {
            let raw = fs::read_to_string(&input)
                .with_context(|| format!("无法读取输入文件 {}", input.display()))?;
            if matches!(format, ImportFormat::RawXrayAudit) {
                let audit = audit_raw_xray_json(&raw)?;
                println!("{audit:#?}");
                return Ok(());
            }
            let resolver = |host: &str| {
                pin_ip.ok_or_else(|| {
                    guard_policy::PolicyError::ImportFailed(format!(
                        "域名节点 {host} 需要通过 --pin-ip 提供已核验的公网 IP"
                    ))
                })
            };
            let nodes = match format {
                ImportFormat::ClashYaml => import_clash_yaml(&raw, resolver)?,
                ImportFormat::Uri => import_uri_lines(&raw, resolver)?,
                ImportFormat::XrayJson => import_xray_json(&raw, resolver)?,
                ImportFormat::SingboxJson => import_singbox_json(&raw, resolver)?,
                ImportFormat::RawXrayAudit => unreachable!(),
            };
            let profile = IsolationProfile {
                nodes,
                custom_binary: None,
                uplink_mode: UplinkMode::AutoPhysical,
                bridges: vec![],
                block_ipv6: true,
                allow_non_global_test_endpoints: false,
            };
            let json_out = serde_json::to_string_pretty(&profile)?;
            if let Some(out_path) = output {
                fs::write(&out_path, &json_out)?;
                println!(
                    "已导出 {} 个规范节点至 {}",
                    profile.nodes.len(),
                    out_path.display()
                );
            } else {
                // Only print sanitized summaries to stdout so credentials aren't dumped accidentally.
                let sanitized: Vec<_> = profile.nodes.iter().map(|n| n.sanitized()).collect();
                println!("{}", serde_json::to_string_pretty(&sanitized)?);
            }
        }
        Commands::Enable {
            engine,
            profile,
            native_tun,
        } => {
            let profile_json = fs::read_to_string(&profile)?;
            let engine_kind: EngineKind = engine.into();
            let capture_mode = if native_tun
                || (cfg!(target_os = "windows") && engine_kind == EngineKind::Mihomo)
            {
                CaptureMode::NativeTun
            } else {
                CaptureMode::UnifiedTunSocks5
            };
            let prep = rpc(
                &cli.socket,
                &DaemonRequest::Prepare {
                    operation_id: Uuid::new_v4().to_string(),
                    engine: engine_kind,
                    capture_mode,
                    uplink_mode: UplinkMode::AutoPhysical,
                    lan_remote_ports: None,
                    lan_policy: None,
                    handover: None,
                    profile_json,
                },
            )
            .await?;
            let DaemonResponse::Prepared {
                plan_id,
                policy_version,
                ..
            } = prep
            else {
                println!("{}", serde_json::to_string_pretty(&prep)?);
                bail!("prepare 阶段失败");
            };
            let armed = rpc(
                &cli.socket,
                &DaemonRequest::Arm {
                    operation_id: Uuid::new_v4().to_string(),
                    plan_id: plan_id.clone(),
                    expected_version: policy_version,
                },
            )
            .await?;
            let DaemonResponse::Status(arm_st) = armed else {
                println!("{}", serde_json::to_string_pretty(&armed)?);
                bail!("arm 阶段失败");
            };
            let active = rpc(
                &cli.socket,
                &DaemonRequest::Activate {
                    operation_id: Uuid::new_v4().to_string(),
                    plan_id,
                    expected_version: arm_st.policy_version,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&active)?);
        }
        Commands::Rotate {
            engine,
            profile,
            expected_version,
            native_tun,
        } => {
            let profile_json = fs::read_to_string(&profile)?;
            let engine_kind: EngineKind = engine.into();
            let resp = rpc(
                &cli.socket,
                &DaemonRequest::RotateOrSwitch {
                    operation_id: Uuid::new_v4().to_string(),
                    expected_version,
                    engine: engine_kind,
                    capture_mode: if native_tun
                        || (cfg!(target_os = "windows") && engine_kind == EngineKind::Mihomo)
                    {
                        CaptureMode::NativeTun
                    } else {
                        CaptureMode::UnifiedTunSocks5
                    },
                    profile_json,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Disable { emergency } => {
            if emergency {
                let offline_reason = match rpc(
                    &cli.socket,
                    &DaemonRequest::EmergencyDisable {
                        operation_id: Uuid::new_v4().to_string(),
                    },
                )
                .await
                {
                    Ok(resp @ DaemonResponse::Status(_)) => {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                        return Ok(());
                    }
                    Ok(DaemonResponse::Error { message, .. }) => {
                        format!("守护进程在线但应急卸载返回错误: {message}")
                    }
                    Ok(_) => "守护进程返回非预期响应".to_string(),
                    Err(err) => err.to_string(),
                };

                #[cfg(windows)]
                {
                    eprintln!(
                        "无法经由 NetGuardService 完成应急恢复 ({offline_reason})，切换至离线应急模式直接卸载 WFP 规则与路由..."
                    );
                    guard_platform_windows::wfp_win32::remove_wfp_rules(
                        guard_platform_windows::NETGUARD_WFP_PROVIDER_GUID,
                        guard_platform_windows::NETGUARD_WFP_SUBLAYER_GUID,
                    )
                    .map_err(|e| anyhow::anyhow!("离线清理 WFP 失败（请以管理员权限执行）: {e}"))?;
                    let sys32 = std::env::var("SystemRoot")
                        .map(|r| PathBuf::from(r).join("System32"))
                        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32"));
                    for prefix in [
                        "0.0.0.0/2",
                        "64.0.0.0/2",
                        "128.0.0.0/2",
                        "192.0.0.0/2",
                        "198.19.0.0/17",
                        "198.18.0.2/32",
                        "172.19.0.2/32",
                        "198.18.0.0/16",
                        "172.19.0.0/16",
                    ] {
                        let _ = std::process::Command::new(sys32.join("netsh.exe"))
                            .args([
                                "interface",
                                "ipv4",
                                "delete",
                                "route",
                                prefix,
                                "interface=ng0",
                                "nexthop=198.19.247.2",
                                "store=active",
                            ])
                            .status();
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
                        let _ = std::process::Command::new(sys32.join("route.exe"))
                            .args(["DELETE", net, "MASK", mask, "198.19.247.2"])
                            .status();
                    }
                    let _ = guard_platform_windows::nrpt_win32::remove_nrpt_dns_rule();
                    let _ = std::process::Command::new(sys32.join("ipconfig.exe"))
                        .arg("/flushdns")
                        .status();
                    let _ = fs::remove_file(r"C:\ProgramData\NetGuard\state\wal_state.json");
                    guard_platform_windows::WindowsPlatform::rebind_external_monitors_after_teardown(
                        None, None,
                    );
                    println!("离线应急恢复完成：已清除 NetGuard WFP 防火墙、NRPT DNS 策略、分裂路由并重置 WAL 状态。");
                    return Ok(());
                }
                #[cfg(target_os = "macos")]
                {
                    eprintln!(
                        "无法经由 macOS netguardd 完成应急恢复 ({offline_reason})，切换至离线应急模式直接卸载 PF 子锚点、路由与 DNS 策略..."
                    );
                    guard_platform_macos::emergency_cleanup_offline(
                        std::path::Path::new("/Library/Application Support/NetGuard/state"),
                        std::path::Path::new("/var/run/netguard"),
                    )
                    .map_err(|e| {
                        anyhow::anyhow!("macOS 离线应急恢复失败（请使用 sudo 执行）: {e}")
                    })?;
                    println!("离线应急恢复完成：已清空 NetGuard PF 子锚点、释放引用计数、卸载 /2 与 /32 路由、重置 WAL 并还原 DNS/系统代理。");
                    return Ok(());
                }
                #[cfg(target_os = "linux")]
                {
                    eprintln!(
                        "无法经由 Linux netguardd 完成应急恢复 ({offline_reason})，切换至离线应急模式直接卸载 nftables 表与策略路由..."
                    );
                    let _ = std::process::Command::new("/usr/sbin/nft")
                        .args(["delete", "table", "inet", "netguard"])
                        .status();
                    while std::process::Command::new("/usr/sbin/ip")
                        .args(["-4", "rule", "del", "lookup", "51820"])
                        .status()
                        .is_ok_and(|s| s.success())
                    {}
                    let _ = std::process::Command::new("/usr/sbin/ip")
                        .args(["-4", "route", "flush", "table", "51820"])
                        .status();
                    let _ = std::process::Command::new("/usr/sbin/ip")
                        .args(["link", "delete", "dev", "ng0"])
                        .status();
                    let _ = fs::remove_file("/etc/netguard/wal_state.json");
                    println!("Linux 离线应急恢复完成：已删除 nftables inet netguard 表、策略路由与 WAL 状态。");
                    return Ok(());
                }
                #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
                bail!("{offline_reason}");
            }
            let DaemonResponse::Status(st) = rpc(&cli.socket, &DaemonRequest::Status {}).await?
            else {
                bail!("无法读取当前状态");
            };
            let DaemonResponse::Status(dis) = rpc(
                &cli.socket,
                &DaemonRequest::BeginDisable {
                    operation_id: Uuid::new_v4().to_string(),
                    expected_version: st.policy_version,
                },
            )
            .await?
            else {
                bail!("beginDisable 失败");
            };
            let fin = rpc(
                &cli.socket,
                &DaemonRequest::FinishDisable {
                    operation_id: Uuid::new_v4().to_string(),
                    expected_version: dis.policy_version,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&fin)?);
        }
        Commands::RpcStdin => {
            use std::io::Read;
            let mut raw = String::new();
            std::io::stdin()
                .take(512 * 1024)
                .read_to_string(&mut raw)
                .context("无法从标准输入读取 IPC 请求")?;
            let line = raw.trim();
            if line.is_empty() {
                bail!("标准输入为空");
            }
            let req: DaemonRequest =
                serde_json::from_str(line).context("非法的 DaemonRequest JSON")?;
            let resp = rpc(&cli.socket, &req).await?;
            println!("{}", serde_json::to_string(&resp)?);
        }
        Commands::RpcFile { input, output } => {
            let raw = fs::read_to_string(&input)
                .with_context(|| format!("无法读取 IPC 请求文件 {}", input.display()))?;
            scrub_and_remove_file(&input);
            let req: DaemonRequest =
                serde_json::from_str(raw.trim()).context("非法的 DaemonRequest JSON")?;
            let resp = rpc(&cli.socket, &req).await?;
            write_ipc_response_file(&output, &serde_json::to_string(&resp)?)?;
        }
        Commands::RpcFlowFile { input, output } => {
            let raw = fs::read_to_string(&input)
                .with_context(|| format!("无法读取流程请求文件 {}", input.display()))?;
            scrub_and_remove_file(&input);
            let doc: serde_json::Value =
                serde_json::from_str(raw.trim()).context("非法的流程请求 JSON")?;
            let flow = doc
                .get("flow")
                .and_then(serde_json::Value::as_str)
                .context("缺少 flow 字段")?;
            let final_resp = match flow {
                "enable" => {
                    let prep_val = doc.get("prepare").cloned().context("缺少 prepare 字段")?;
                    let prep_req: DaemonRequest = serde_json::from_value(prep_val)
                        .context("prepare 字段不是合法的 DaemonRequest")?;
                    if !matches!(prep_req, DaemonRequest::Prepare { .. }) {
                        bail!("enable 流程仅允许传入 Prepare 请求");
                    }
                    let prep_resp = rpc(&cli.socket, &prep_req).await?;
                    match prep_resp {
                        DaemonResponse::Prepared {
                            plan_id,
                            policy_version,
                            ..
                        } => {
                            let arm_resp = rpc(
                                &cli.socket,
                                &DaemonRequest::Arm {
                                    operation_id: Uuid::new_v4().to_string(),
                                    plan_id: plan_id.clone(),
                                    expected_version: policy_version,
                                },
                            )
                            .await?;
                            match arm_resp {
                                DaemonResponse::Status(arm_st) => {
                                    rpc(
                                        &cli.socket,
                                        &DaemonRequest::Activate {
                                            operation_id: Uuid::new_v4().to_string(),
                                            plan_id,
                                            expected_version: arm_st.policy_version,
                                        },
                                    )
                                    .await?
                                }
                                other => other,
                            }
                        }
                        other => other,
                    }
                }
                "disable" => {
                    let status_resp = rpc(&cli.socket, &DaemonRequest::Status {}).await?;
                    match status_resp {
                        DaemonResponse::Status(st) => {
                            let begin_resp = rpc(
                                &cli.socket,
                                &DaemonRequest::BeginDisable {
                                    operation_id: Uuid::new_v4().to_string(),
                                    expected_version: st.policy_version,
                                },
                            )
                            .await?;
                            match begin_resp {
                                DaemonResponse::Status(dis) => {
                                    rpc(
                                        &cli.socket,
                                        &DaemonRequest::FinishDisable {
                                            operation_id: Uuid::new_v4().to_string(),
                                            expected_version: dis.policy_version,
                                        },
                                    )
                                    .await?
                                }
                                other => other,
                            }
                        }
                        other => other,
                    }
                }
                other => bail!("不支持的提权流程类型: {other}"),
            };
            write_ipc_response_file(&output, &serde_json::to_string(&final_resp)?)?;
        }
        Commands::EnsureDaemon {
            daemon_exe,
            service,
        } => {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, DETACHED_PROCESS};

                if !daemon_exe.is_file() {
                    bail!("指定的 netguardd.exe 不存在: {}", daemon_exe.display());
                }
                if daemon_exe
                    .parent()
                    .is_some_and(guard_drivers::is_untrusted_engine_dir)
                {
                    bail!("拒绝从不受信任的临时或用户目录启动守护进程");
                }
                let sys32 = std::env::var("SystemRoot")
                    .map(|r| PathBuf::from(r).join("System32"))
                    .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32"));
                let _ = std::process::Command::new(sys32.join("sc.exe"))
                    .creation_flags(CREATE_NO_WINDOW)
                    .args(["stop", "NetGuardService"])
                    .status();
                let _ = std::process::Command::new(sys32.join("taskkill.exe"))
                    .creation_flags(CREATE_NO_WINDOW)
                    .args(["/F", "/IM", "netguardd.exe"])
                    .status();
                std::thread::sleep(std::time::Duration::from_millis(350));

                if service {
                    let status = std::process::Command::new(sys32.join("sc.exe"))
                        .creation_flags(CREATE_NO_WINDOW)
                        .args(["start", "NetGuardService"])
                        .status()
                        .context("无法执行 sc.exe start NetGuardService")?;
                    if !status.success() {
                        bail!("启动 NetGuardService 失败 (exit={status})");
                    }
                } else {
                    let work_dir = daemon_exe
                        .parent()
                        .map(std::path::Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from("."));
                    std::process::Command::new(&daemon_exe)
                        .arg("serve")
                        .current_dir(work_dir)
                        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .with_context(|| format!("无法后台拉起 {}", daemon_exe.display()))?;
                }
            }
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::PermissionsExt;

                if !daemon_exe.is_file() {
                    bail!("指定的 netguardd 不存在: {}", daemon_exe.display());
                }
                if daemon_exe
                    .parent()
                    .is_some_and(guard_drivers::is_untrusted_engine_dir)
                {
                    bail!(
                        "拒绝从不受信任的临时或下载目录部署守护进程，请先将 NetGuard.app 移入 /Applications 目录后再启动"
                    );
                }

                ensure_macos_netguard_user()?;

                let helper_dir = PathBuf::from("/Library/PrivilegedHelperTools");
                let app_support_dir = PathBuf::from("/Library/Application Support/NetGuard");
                let state_dir = app_support_dir.join("state");
                let engines_dir = app_support_dir.join("engines");
                let run_dir = PathBuf::from("/var/run/netguard");
                let bin_dir = PathBuf::from("/usr/local/bin");
                let logs_dir = PathBuf::from("/Library/Logs");

                let bin_dir_preexisted = bin_dir.is_dir();
                for (dir, mode, set_owner_root) in [
                    (&helper_dir, 0o755, false),
                    (&app_support_dir, 0o755, true),
                    (&state_dir, 0o700, true),
                    (&engines_dir, 0o755, true),
                    (&run_dir, 0o755, true),
                    (&logs_dir, 0o755, false),
                ] {
                    fs::create_dir_all(dir)?;
                    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
                    if set_owner_root {
                        if let Ok(c_dir) = std::ffi::CString::new(dir.to_string_lossy().as_bytes())
                        {
                            unsafe {
                                let _ = libc::chown(c_dir.as_ptr(), 0, 0);
                            }
                        }
                    }
                }
                if !bin_dir_preexisted {
                    fs::create_dir_all(&bin_dir)?;
                    let _ = fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755));
                }

                for legacy_file in ["wal_state.json", "mac_network_snapshot.json", "pf_token"] {
                    let old_p = app_support_dir.join(legacy_file);
                    let new_p = state_dir.join(legacy_file);
                    if old_p.is_file() && !new_p.exists() {
                        let _ = fs::rename(&old_p, &new_p);
                    }
                }

                let log_file = logs_dir.join("netguardd.log");
                if let Ok(f) = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_file)
                {
                    use std::os::unix::io::AsRawFd;
                    unsafe {
                        let _ = libc::fchmod(f.as_raw_fd(), 0o600);
                        let _ = libc::fchown(f.as_raw_fd(), 0, 0);
                    }
                }

                let installed_daemon = helper_dir.join("netguardd");
                if daemon_exe != installed_daemon {
                    let tmp_d = helper_dir.join("netguardd.tmp");
                    fs::copy(&daemon_exe, &tmp_d)?;
                    fs::set_permissions(&tmp_d, fs::Permissions::from_mode(0o755))?;
                    if let Ok(c_tmp) = std::ffi::CString::new(tmp_d.to_string_lossy().as_bytes()) {
                        unsafe {
                            let _ = libc::chown(c_tmp.as_ptr(), 0, 0);
                        }
                    }
                    fs::rename(&tmp_d, &installed_daemon)?;
                    let _ = std::process::Command::new("/usr/bin/xattr")
                        .args(["-d", "com.apple.quarantine"])
                        .arg(&installed_daemon)
                        .status();
                }

                if let Ok(self_exe) = std::env::current_exe() {
                    let installed_ctl = bin_dir.join("netguard-ctl");
                    if self_exe != installed_ctl {
                        let tmp_c = bin_dir.join("netguard-ctl.tmp");
                        if fs::copy(&self_exe, &tmp_c).is_ok() {
                            let _ = fs::set_permissions(&tmp_c, fs::Permissions::from_mode(0o755));
                            if let Ok(c_tmp) =
                                std::ffi::CString::new(tmp_c.to_string_lossy().as_bytes())
                            {
                                unsafe {
                                    let _ = libc::chown(c_tmp.as_ptr(), 0, 0);
                                }
                            }
                            let _ = fs::rename(&tmp_c, &installed_ctl);
                            let _ = std::process::Command::new("/usr/bin/xattr")
                                .args(["-d", "com.apple.quarantine"])
                                .arg(&installed_ctl)
                                .status();
                        }
                    }
                }

                let plist_path = PathBuf::from("/Library/LaunchDaemons/org.netguard.daemon.plist");
                let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.netguard.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/PrivilegedHelperTools/netguardd</string>
        <string>serve</string>
        <string>--socket</string>
        <string>/var/run/netguard/daemon.sock</string>
        <string>--state-dir</string>
        <string>/Library/Application Support/NetGuard/state</string>
        <string>--runtime-dir</string>
        <string>/var/run/netguard</string>
    </array>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>/Library/Logs/netguardd.log</string>
    <key>StandardErrorPath</key>
    <string>/Library/Logs/netguardd.log</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"#;
                fs::write(&plist_path, plist_xml)?;
                fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o644))?;
                if let Ok(c_plist) = std::ffi::CString::new(plist_path.to_string_lossy().as_bytes())
                {
                    unsafe {
                        let _ = libc::chown(c_plist.as_ptr(), 0, 0);
                    }
                }

                let _ = std::process::Command::new("/bin/launchctl")
                    .args(["bootout", "system/org.netguard.daemon"])
                    .status();
                let _ = std::process::Command::new("/usr/bin/killall")
                    .arg("netguardd")
                    .status();
                std::thread::sleep(std::time::Duration::from_millis(250));

                let boot_ok = std::process::Command::new("/bin/launchctl")
                    .args(["bootstrap", "system"])
                    .arg(&plist_path)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if boot_ok {
                    let _ = std::process::Command::new("/bin/launchctl")
                        .args(["kickstart", "-k", "system/org.netguard.daemon"])
                        .status();
                } else if !service {
                    std::process::Command::new(&installed_daemon)
                        .args([
                            "serve",
                            "--socket",
                            "/var/run/netguard/daemon.sock",
                            "--state-dir",
                            "/Library/Application Support/NetGuard/state",
                            "--runtime-dir",
                            "/var/run/netguard",
                        ])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .context("无法拉起 macOS netguardd 守护进程")?;
                } else {
                    bail!("通过 launchctl bootstrap 启动 org.netguard.daemon 失败");
                }
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            {
                let _ = (daemon_exe, service);
                bail!("ensure-daemon 仅用于 Windows 与 macOS 平台");
            }
        }
        Commands::InstallEngine { engine, source } => {
            #[cfg(windows)]
            {
                use std::ffi::OsStr;
                use std::io::Read;
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
                use windows_sys::Win32::Security::Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
                    SDDL_REVISION_1, SE_FILE_OBJECT,
                };
                use windows_sys::Win32::Security::{
                    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
                    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
                };

                let kind: EngineKind = engine.into();
                let target_name = match kind {
                    EngineKind::Xray => "xray.exe",
                    EngineKind::V2Ray => "v2ray.exe",
                    EngineKind::Mihomo => "mihomo.exe",
                    EngineKind::SingBox => "sing-box.exe",
                    EngineKind::CustomBinary => bail!("不支持安装 CustomBinary"),
                };
                let meta = fs::metadata(&source)
                    .with_context(|| format!("无法读取待安装文件 {}", source.display()))?;
                if !meta.is_file() || !(64 * 1024..=200 * 1024 * 1024).contains(&meta.len()) {
                    bail!("待安装的核心二进制大小异常");
                }
                let mut hdr = [0u8; 2];
                fs::File::open(&source)?.read_exact(&mut hdr)?;
                if &hdr != b"MZ" {
                    bail!("待安装文件不是有效的 Windows PE 可执行文件");
                }

                let dest_dir = PathBuf::from(r"C:\ProgramData\NetGuard\engines");
                fs::create_dir_all(&dest_dir)?;
                let sddl = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)";
                let sddl_w: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
                let mut dir_w: Vec<u16> =
                    dest_dir.as_os_str().encode_wide().chain(Some(0)).collect();
                unsafe {
                    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
                    if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl_w.as_ptr(),
                        SDDL_REVISION_1,
                        &mut sd,
                        std::ptr::null_mut(),
                    ) != 0
                        && !sd.is_null()
                    {
                        let mut present = 0i32;
                        let mut dacl: *mut ACL = std::ptr::null_mut();
                        let mut defaulted = 0i32;
                        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted)
                            != 0
                            && present != 0
                        {
                            let _ = SetNamedSecurityInfoW(
                                dir_w.as_mut_ptr(),
                                SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                dacl,
                                std::ptr::null_mut(),
                            );
                        }
                        let _ = LocalFree(sd as HLOCAL);
                    }
                }

                let tmp_dest = dest_dir.join(format!("{target_name}.tmp"));
                let final_dest = dest_dir.join(target_name);
                fs::copy(&source, &tmp_dest)?;
                let _ = fs::remove_file(&final_dest);
                fs::rename(&tmp_dest, &final_dest)?;
            }
            #[cfg(target_os = "macos")]
            {
                use std::io::{Read, Seek, SeekFrom};
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                use std::os::unix::io::AsRawFd;

                let kind: EngineKind = engine.into();
                let target_name = match kind {
                    EngineKind::Xray => "xray",
                    EngineKind::V2Ray => "v2ray",
                    EngineKind::Mihomo => "mihomo",
                    EngineKind::SingBox => "sing-box",
                    EngineKind::CustomBinary => bail!("不支持安装 CustomBinary"),
                };
                // Open `source` ONCE with `O_NOFOLLOW` and stream directly from the same file descriptor
                // to eliminate any symlink or file-swap TOCTOU window!
                let mut src_file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&source)
                    .with_context(|| {
                        format!(
                            "无法安全打开待安装核心二进制（拒绝跟随符号链接） {}",
                            source.display()
                        )
                    })?;
                let meta = src_file.metadata()?;
                if !meta.file_type().is_file()
                    || !(64 * 1024..=200 * 1024 * 1024).contains(&meta.len())
                {
                    bail!("待安装的核心二进制大小或文件类型异常");
                }
                let mut magic = [0u8; 4];
                src_file.read_exact(&mut magic)?;
                let is_macho = matches!(
                    magic,
                    [0xCF, 0xFA, 0xED, 0xFE]
                        | [0xFE, 0xED, 0xFA, 0xCF]
                        | [0xCA, 0xFE, 0xBA, 0xBE]
                        | [0xBE, 0xBA, 0xFE, 0xCA]
                );
                if !is_macho {
                    bail!("待安装文件不是有效的 macOS Mach-O / Universal 可执行文件");
                }
                src_file.seek(SeekFrom::Start(0))?;

                let app_support_dir = PathBuf::from("/Library/Application Support/NetGuard");
                let dest_dir = app_support_dir.join("engines");
                fs::create_dir_all(&dest_dir)?;
                fs::set_permissions(&app_support_dir, fs::Permissions::from_mode(0o755))?;
                fs::set_permissions(&dest_dir, fs::Permissions::from_mode(0o755))?;
                for dir in [&app_support_dir, &dest_dir] {
                    if let Ok(c_dir) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) {
                        unsafe {
                            let _ = libc::chown(c_dir.as_ptr(), 0, 0);
                        }
                    }
                }

                let tmp_dest = dest_dir.join(format!("{target_name}.{}.tmp", std::process::id()));
                let final_dest = dest_dir.join(target_name);
                let _ = fs::remove_file(&tmp_dest);
                let mut dst_file = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o755)
                    .open(&tmp_dest)?;
                std::io::copy(&mut src_file, &mut dst_file)?;
                dst_file.sync_all()?;
                unsafe {
                    let _ = libc::fchmod(dst_file.as_raw_fd(), 0o755);
                    let _ = libc::fchown(dst_file.as_raw_fd(), 0, 0);
                }
                drop(dst_file);

                let _ = std::process::Command::new("/usr/bin/xattr")
                    .args(["-d", "com.apple.quarantine"])
                    .arg(&tmp_dest)
                    .status();
                fs::rename(&tmp_dest, &final_dest)?;
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            {
                let _ = (engine, source);
                bail!("install-engine 仅用于 Windows 与 macOS 平台");
            }
        }
    }
    Ok(())
}
