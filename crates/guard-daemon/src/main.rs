#[cfg(target_os = "windows")]
mod win_service;

use anyhow::Result;
use clap::{Parser, Subcommand};
use guard_drivers::discover_engines;
use guard_engine::{GuardEngine, Platform};
use guard_policy::IsolationProfile;
use guard_protocol::{DaemonRequest, DaemonResponse, ErrorCode};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = "netguardd", about = "NetGuard 跨平台多引擎特权守护进程")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Serve {
        #[arg(long, default_value = "/run/netguard/daemon.sock")]
        socket: PathBuf,
        #[arg(long, default_value = "/etc/netguard")]
        state_dir: PathBuf,
        #[arg(long, default_value = "/run/netguard")]
        runtime_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        dialer_uid: u32,
        #[arg(long, default_value_t = 0)]
        dialer_gid: u32,
        /// Allow only root (uid 0) for mutating requests in production.
        #[arg(long, default_value_t = false)]
        allow_non_root_writes_for_test: bool,
        /// Skip host NetworkManager/resolv.conf mutation (used in isolated netns E2E tests).
        #[arg(long, default_value_t = false)]
        no_system_dns: bool,
    },
    /// Windows 系统服务管理（install / uninstall / run）
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    Install,
    Uninstall,
    Run,
}

fn is_mutating(req: &DaemonRequest) -> bool {
    !matches!(
        req,
        DaemonRequest::Status {}
            | DaemonRequest::ListEngines {}
            | DaemonRequest::DiscoverClients {}
            | DaemonRequest::ListConnections {}
            | DaemonRequest::HealthCheck {}
    )
}

pub(crate) fn handle_request<P: Platform>(
    engine: &mut GuardEngine<P>,
    req: DaemonRequest,
    peer_uid: u32,
    allow_non_root_writes: bool,
) -> DaemonResponse {
    let mutating = is_mutating(&req);
    let req_label = match &req {
        DaemonRequest::Status {} => "Status",
        DaemonRequest::ListEngines {} => "ListEngines",
        DaemonRequest::DiscoverClients {} => "DiscoverClients",
        DaemonRequest::ListConnections {} => "ListConnections",
        DaemonRequest::CloseConnection { .. } => "CloseConnection",
        DaemonRequest::CloseAllConnections {} => "CloseAllConnections",
        DaemonRequest::HealthCheck {} => "HealthCheck",
        DaemonRequest::RefreshLan {} => "RefreshLan",
        DaemonRequest::Prepare { .. } => "Prepare",
        DaemonRequest::UpdateLanPolicy { .. } => "UpdateLanPolicy",
        DaemonRequest::Arm { .. } => "Arm",
        DaemonRequest::Activate { .. } => "Activate",
        DaemonRequest::RotateOrSwitch { .. } => "RotateOrSwitch",
        DaemonRequest::BeginDisable { .. } => "BeginDisable",
        DaemonRequest::FinishDisable { .. } => "FinishDisable",
        DaemonRequest::EmergencyDisable { .. } => "EmergencyDisable",
    };

    if mutating && peer_uid != 0 && !allow_non_root_writes {
        return DaemonResponse::Error {
            code: ErrorCode::Unauthorized,
            message: "写操作需要管理员权限（请通过 Polkit / UAC / sudo 授权执行）".into(),
        };
    }

    let result = match req {
        DaemonRequest::Status {} => Ok(DaemonResponse::Status(engine.status())),
        DaemonRequest::ListEngines {} => Ok(DaemonResponse::Engines {
            engines: discover_engines(),
        }),
        DaemonRequest::DiscoverClients {} => {
            let clients = match home_dirs_for_peer(peer_uid) {
                Some(dirs) if dirs.is_empty() => Vec::new(),
                Some(dirs) => tokio::runtime::Handle::current()
                    .block_on(guard_discovery::discover_local_clients(&dirs)),
                None => tokio::runtime::Handle::current()
                    .block_on(guard_discovery::discover_local_clients(&[])),
            };
            Ok(DaemonResponse::Clients { clients })
        }
        DaemonRequest::ListConnections {} => {
            Ok(DaemonResponse::Connections(engine.connections_snapshot()))
        }
        DaemonRequest::CloseConnection { id } => engine
            .close_connection(&id)
            .map(DaemonResponse::Connections),
        DaemonRequest::CloseAllConnections {} => engine
            .close_all_connections()
            .map(DaemonResponse::Connections),
        DaemonRequest::HealthCheck {} => {
            let _ = engine.check_tamper_and_heal();
            Ok(DaemonResponse::Status(engine.status()))
        }
        DaemonRequest::RefreshLan {} => engine.refresh_lan().map(DaemonResponse::Status),
        DaemonRequest::Prepare {
            operation_id,
            engine: kind,
            capture_mode,
            uplink_mode,
            lan_remote_ports,
            lan_policy,
            handover,
            profile_json,
        } => match serde_json::from_str::<IsolationProfile>(&profile_json) {
            Ok(mut profile) => {
                profile.uplink_mode = uplink_mode;
                let effective_lan = lan_policy.or_else(|| {
                    lan_remote_ports.map(|ports| guard_protocol::LanPolicy {
                        inbound_remote_ports: ports,
                        ..guard_protocol::LanPolicy::default()
                    })
                });
                engine.prepare(
                    operation_id,
                    kind,
                    capture_mode,
                    profile,
                    effective_lan,
                    handover,
                )
            }
            Err(_) => Err(guard_engine::EngineError::new(
                ErrorCode::InvalidInput,
                "隔离配置 JSON 格式无效",
            )),
        },
        DaemonRequest::UpdateLanPolicy {
            operation_id,
            expected_version,
            lan_policy,
        } => engine.update_lan_policy(operation_id, expected_version, lan_policy),
        DaemonRequest::Arm {
            operation_id,
            plan_id,
            expected_version,
        } => engine.arm(operation_id, &plan_id, expected_version),
        DaemonRequest::Activate {
            operation_id,
            plan_id,
            expected_version,
        } => engine.activate(operation_id, &plan_id, expected_version),
        DaemonRequest::RotateOrSwitch {
            operation_id,
            expected_version,
            engine: kind,
            capture_mode,
            profile_json,
        } => match serde_json::from_str::<IsolationProfile>(&profile_json) {
            Ok(profile) => {
                engine.rotate_or_switch(operation_id, expected_version, kind, capture_mode, profile)
            }
            Err(_) => Err(guard_engine::EngineError::new(
                ErrorCode::InvalidInput,
                "热切换配置 JSON 格式无效",
            )),
        },
        DaemonRequest::BeginDisable {
            operation_id,
            expected_version,
        } => engine.begin_disable(operation_id, expected_version),
        DaemonRequest::FinishDisable {
            operation_id,
            expected_version,
        } => engine.finish_disable(operation_id, expected_version),
        DaemonRequest::EmergencyDisable { operation_id } => engine.emergency_disable(operation_id),
    };

    match result {
        Ok(resp) => {
            if mutating {
                info!(action = req_label, "守护进程状态变更请求执行成功");
            }
            resp
        }
        Err(err) => {
            warn!(
                action = req_label,
                code = ?err.code,
                message = %err.message,
                "守护进程请求返回错误"
            );
            DaemonResponse::Error {
                code: err.code,
                message: err.message,
            }
        }
    }
}

#[cfg(unix)]
fn home_dirs_for_peer(peer_uid: u32) -> Option<Vec<PathBuf>> {
    if peer_uid == 0 {
        return None;
    }
    // Restrict non-root callers strictly to their own home directory to avoid cross-user disclosure.
    // SAFETY: Standard POSIX getpwuid lookup; copied immediately before returning.
    let pwd = unsafe { libc::getpwuid(peer_uid) };
    if pwd.is_null() {
        return Some(Vec::new());
    }
    // SAFETY: Valid NUL-terminated pw_dir pointer returned by getpwuid.
    let dir_ptr = unsafe { (*pwd).pw_dir };
    if dir_ptr.is_null() {
        return Some(Vec::new());
    }
    // SAFETY: Valid C string pointer from passwd entry.
    let cstr = unsafe { std::ffi::CStr::from_ptr(dir_ptr) };
    Some(vec![PathBuf::from(cstr.to_string_lossy().into_owned())])
}

#[cfg(not(unix))]
fn home_dirs_for_peer(_peer_uid: u32) -> Option<Vec<PathBuf>> {
    None
}

#[cfg(target_os = "linux")]
fn resolve_service_uid_gid(explicit_uid: u32, explicit_gid: u32) -> (u32, u32) {
    if explicit_uid != 0 {
        return (explicit_uid, explicit_gid);
    }
    // Look up dedicated unprivileged service user `netguard-core` if installed.
    let name = std::ffi::CString::new("netguard-core").unwrap();
    // SAFETY: Standard POSIX getpwnam lookup with NUL-terminated string.
    let pwd = unsafe { libc::getpwnam(name.as_ptr()) };
    if !pwd.is_null() {
        // SAFETY: Valid pointer returned by getpwnam.
        let (uid, gid) = unsafe { ((*pwd).pw_uid, (*pwd).pw_gid) };
        if uid != 0 {
            return (uid, gid);
        }
    }
    (0, 0)
}

#[cfg(target_os = "windows")]
struct DaemonLogWriter {
    file: Option<std::sync::Arc<std::sync::Mutex<std::fs::File>>>,
}

#[cfg(target_os = "windows")]
impl std::io::Write for DaemonLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        if let Some(ref lock) = self.file {
            if let Ok(mut f) = lock.lock() {
                let _ = std::io::Write::write_all(&mut *f, buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stderr().flush();
        if let Some(ref lock) = self.file {
            if let Ok(mut f) = lock.lock() {
                let _ = std::io::Write::flush(&mut *f);
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn init_daemon_tracing() {
    let base = std::env::var("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join("NetGuard");
    let _ = std::fs::create_dir_all(&base);
    let log_path = base.join("daemon.log");
    // 超过 2 MiB 时自动轮转备份，防止后台长期运行占用过多磁盘。
    if std::fs::metadata(&log_path)
        .map(|m| m.len() > 2 * 1024 * 1024)
        .unwrap_or(false)
    {
        let bak = base.join("daemon.old.log");
        let _ = std::fs::remove_file(&bak);
        let _ = std::fs::rename(&log_path, &bak);
    }
    let shared_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .ok()
        .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));

    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(move || DaemonLogWriter {
            file: shared_file.clone(),
        })
        .init();
}

#[cfg(not(target_os = "windows"))]
fn init_daemon_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
}

#[tokio::main]
async fn main() -> Result<()> {
    init_daemon_tracing();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            socket,
            state_dir,
            runtime_dir,
            dialer_uid,
            dialer_gid,
            allow_non_root_writes_for_test,
            no_system_dns,
        } => {
            #[cfg(target_os = "linux")]
            {
                use guard_platform_linux::LinuxPlatform;
                use std::os::unix::fs::PermissionsExt;
                use tokio::net::UnixListener;

                let (uid, gid) = resolve_service_uid_gid(dialer_uid, dialer_gid);
                let platform = LinuxPlatform::new(
                    tokio::runtime::Handle::current(),
                    runtime_dir.clone(),
                    uid,
                    gid,
                )
                .with_no_system_dns(no_system_dns);
                let mut engine = GuardEngine::new(platform, &state_dir, &runtime_dir)?;
                let startup = engine.reconcile_on_startup()?;
                info!(phase = ?startup.phase, "netguardd startup WAL reconciliation complete");

                let shared = Arc::new(Mutex::new(engine));

                // Background tamper watchdog (detects ufw/firewalld flushing our nftables table).
                // Runs on `spawn_blocking` with `try_lock` so Tokio async IO/timer workers NEVER block!
                {
                    let shared = Arc::clone(&shared);
                    tokio::spawn(async move {
                        let mut tick = tokio::time::interval(Duration::from_secs(2));
                        loop {
                            tick.tick().await;
                            let shared = Arc::clone(&shared);
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(mut guard) = shared.try_lock() {
                                    if let Ok(true) = guard.check_tamper_and_heal() {
                                        warn!(
                                            "Firewall tamper detected and automatically re-armed!"
                                        );
                                    }
                                }
                            })
                            .await;
                        }
                    });
                }

                if let Some(parent) = socket.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if socket.exists() {
                    let _ = std::fs::remove_file(&socket);
                }
                let listener = UnixListener::bind(&socket)?;
                // Allow desktop UI to connect for read-only status; writes enforced by SO_PEERCRED.
                let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666));
                info!(socket = %socket.display(), dialer_uid = uid, "netguardd listening");

                loop {
                    let (stream, _) = listener.accept().await?;
                    let peer_uid = stream.peer_cred().map(|c| c.uid()).unwrap_or(u32::MAX);
                    let shared = Arc::clone(&shared);
                    tokio::spawn(async move {
                        let (reader, mut writer) = stream.into_split();
                        let mut lines = BufReader::new(reader).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            if line.len() > 512 * 1024 {
                                let resp = DaemonResponse::Error {
                                    code: ErrorCode::InvalidInput,
                                    message: "IPC 请求体过大".into(),
                                };
                                let _ = writer
                                    .write_all(
                                        format!("{}\n", serde_json::to_string(&resp).unwrap())
                                            .as_bytes(),
                                    )
                                    .await;
                                break;
                            }
                            let resp = match serde_json::from_str::<DaemonRequest>(&line) {
                                Ok(req) => {
                                    let shared = Arc::clone(&shared);
                                    tokio::task::spawn_blocking(move || {
                                        let mut guard = shared.lock().unwrap();
                                        handle_request(
                                            &mut guard,
                                            req,
                                            peer_uid,
                                            allow_non_root_writes_for_test,
                                        )
                                    })
                                    .await
                                    .unwrap_or(
                                        DaemonResponse::Error {
                                            code: ErrorCode::InternalError,
                                            message: "守护进程内部任务异常".into(),
                                        },
                                    )
                                }
                                Err(_) => DaemonResponse::Error {
                                    code: ErrorCode::InvalidInput,
                                    message: "非法的 IPC JSON 请求（或含未声明字段）".into(),
                                },
                            };
                            let encoded = serde_json::to_string(&resp).unwrap_or_else(|e| {
                                warn!(error = %e, "IPC 响应序列化失败");
                                serde_json::to_string(&DaemonResponse::Error {
                                    code: ErrorCode::InternalError,
                                    message: format!("守护进程响应序列化失败: {e}"),
                                })
                                .unwrap_or_default()
                            });
                            if writer
                                .write_all(format!("{encoded}\n").as_bytes())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                }
            }
            #[cfg(target_os = "windows")]
            {
                let _ = (socket, dialer_uid, dialer_gid, no_system_dns);
                let (default_state, default_run) = win_service::default_windows_dirs();
                let eff_state = if state_dir.as_os_str() == "/etc/netguard" {
                    default_state
                } else {
                    state_dir
                };
                let eff_run = if runtime_dir.as_os_str() == "/run/netguard" {
                    default_run
                } else {
                    runtime_dir
                };
                let (_tx, rx) = tokio::sync::watch::channel(false);
                win_service::run_windows_daemon(
                    eff_state,
                    eff_run,
                    allow_non_root_writes_for_test,
                    rx,
                )
                .await?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                let _ = (
                    socket,
                    state_dir,
                    runtime_dir,
                    dialer_uid,
                    dialer_gid,
                    allow_non_root_writes_for_test,
                    no_system_dns,
                );
                anyhow::bail!("macOS daemon runtime bindings are scheduled for Phase 3");
            }
        }
        Commands::Service { action } => {
            #[cfg(target_os = "windows")]
            {
                match action {
                    ServiceAction::Install => win_service::install_windows_service()?,
                    ServiceAction::Uninstall => win_service::uninstall_windows_service()?,
                    ServiceAction::Run => win_service::dispatch_windows_service()?,
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = action;
                anyhow::bail!("`service` 子命令仅用于 Windows 服务管理，Linux 请使用 systemd。");
            }
        }
    }
    #[allow(unreachable_code)]
    Ok(())
}
