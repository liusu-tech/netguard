//! Windows Named Pipe IPC server (dual SDDL-hardened pipes) and Windows Service integration
//! (`netguardd.exe service install | uninstall | run` + foreground `serve`).

use crate::handle_request;
use anyhow::{Context, Result};
use guard_engine::GuardEngine;
use guard_platform_windows::{WindowsPlatform, NETGUARD_PIPE_READ_SDDL, NETGUARD_PIPE_WRITE_SDDL};
use guard_protocol::{DaemonRequest, DaemonResponse, ErrorCode};
use std::ffi::{c_void, OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::watch;
use tracing::{info, warn};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

pub const SERVICE_NAME: &str = "NetGuardService";
pub const SERVICE_DISPLAY_NAME: &str = "NetGuard Privileged Isolation Daemon";
pub const PIPE_READ: &str = r"\\.\pipe\netguard-read";
pub const PIPE_ADMIN: &str = r"\\.\pipe\netguard-admin";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn default_windows_dirs() -> (PathBuf, PathBuf) {
    let base = std::env::var("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join("NetGuard");
    (base.join("state"), base.join("run"))
}

fn create_sddl_pipe(pipe_name: &str, sddl: &str, first: bool) -> std::io::Result<NamedPipeServer> {
    let sddl_w = to_wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let mut sd_size: u32 = 0;

    // SAFETY: Standard Win32 SDDL conversion; freed via LocalFree before returning.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_size,
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first);
    // SAFETY: `sa` points to a valid security descriptor for the duration of this call.
    let res = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
        )
    };

    // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(sd);
    }
    res
}

async fn spawn_pipe_loop(
    pipe_name: &'static str,
    sddl: &'static str,
    peer_uid: u32,
    shared: Arc<Mutex<GuardEngine<WindowsPlatform>>>,
    allow_non_root: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut server = {
        let mut bound = None;
        for attempt in 0..15 {
            match create_sddl_pipe(pipe_name, sddl, true) {
                Ok(s) => {
                    bound = Some(s);
                    break;
                }
                Err(e) => {
                    if attempt == 14 {
                        warn!(pipe = pipe_name, error = %e, "Failed to bind initial Windows Named Pipe");
                    } else {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
        match bound {
            Some(s) => s,
            None => return,
        }
    };
    info!(pipe = pipe_name, "netguardd Windows Named Pipe listening");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = server.connect() => {
                if let Err(e) = res {
                    warn!(pipe = pipe_name, error = %e, "Named Pipe connect error");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                let connected = server;
                // Immediately prepare the next pipe instance so concurrent clients never block.
                server = match create_sddl_pipe(pipe_name, sddl, false) {
                    Ok(next) => next,
                    Err(e) => {
                        warn!(pipe = pipe_name, error = %e, "Failed to recreate Named Pipe instance");
                        break;
                    }
                };
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    let (reader, mut writer) = tokio::io::split(connected);
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if line.len() > 512 * 1024 {
                            let resp = DaemonResponse::Error {
                                code: ErrorCode::InvalidInput,
                                message: "IPC 请求体过大".into(),
                            };
                            let _ = writer
                                .write_all(
                                    format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes(),
                                )
                                .await;
                            break;
                        }
                        let resp = match serde_json::from_str::<DaemonRequest>(&line) {
                            Ok(req) => {
                                let shared = Arc::clone(&shared);
                                tokio::task::spawn_blocking(move || {
                                    let mut guard = shared.lock().unwrap();
                                    handle_request(&mut guard, req, peer_uid, allow_non_root)
                                })
                                .await
                                .unwrap_or(DaemonResponse::Error {
                                    code: ErrorCode::InternalError,
                                    message: "守护进程内部任务异常".into(),
                                })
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
    }
}

pub async fn run_windows_daemon(
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    allow_non_root: bool,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let platform = WindowsPlatform::new(tokio::runtime::Handle::current(), runtime_dir.clone());
    let mut engine = GuardEngine::new(platform, &state_dir, &runtime_dir)?;
    let startup = engine.reconcile_on_startup()?;
    info!(phase = ?startup.phase, "netguardd Windows startup WAL reconciliation complete");

    let shared = Arc::new(Mutex::new(engine));

    // Background WFP tamper watchdog (2s cadence).
    // Uses `spawn_blocking` + `try_lock` so Tokio IO/timer workers NEVER block on the engine mutex!
    {
        let shared = Arc::clone(&shared);
        let mut wd_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = wd_rx.changed() => break,
                    _ = tick.tick() => {
                        let shared = Arc::clone(&shared);
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Ok(mut guard) = shared.try_lock() {
                                if let Ok(true) = guard.check_tamper_and_heal() {
                                    warn!("WFP sublayer tamper detected and automatically re-armed!");
                                }
                            }
                        })
                        .await;
                    }
                }
            }
        });
    }

    let read_task = spawn_pipe_loop(
        PIPE_READ,
        NETGUARD_PIPE_READ_SDDL,
        u32::MAX,
        Arc::clone(&shared),
        false,
        shutdown_rx.clone(),
    );
    let admin_task = spawn_pipe_loop(
        PIPE_ADMIN,
        NETGUARD_PIPE_WRITE_SDDL,
        0,
        shared,
        allow_non_root,
        shutdown_rx,
    );

    tokio::join!(read_task, admin_task);
    Ok(())
}

pub fn install_windows_service() -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("打开 Windows SCM 失败（请使用管理员权限执行）")?;

    let exe = std::env::current_exe().context("获取 netguardd.exe 路径失败")?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("service"), OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = match manager.create_service(
        &info,
        ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(s) => s,
        Err(_) => {
            // 覆盖升级场景：更新服务二进制路径并重启旧服务，确保加载最新 netguardd.exe。
            let existing = manager
                .open_service(
                    SERVICE_NAME,
                    ServiceAccess::CHANGE_CONFIG
                        | ServiceAccess::START
                        | ServiceAccess::STOP
                        | ServiceAccess::QUERY_STATUS,
                )
                .context("服务已存在但无法打开")?;
            let _ = existing.change_config(&info);
            if let Ok(st) = existing.query_status() {
                if st.current_state != ServiceState::Stopped {
                    let _ = existing.stop();
                    for _ in 0..25 {
                        std::thread::sleep(Duration::from_millis(200));
                        if existing
                            .query_status()
                            .is_ok_and(|s| s.current_state == ServiceState::Stopped)
                        {
                            break;
                        }
                    }
                }
            }
            existing
        }
    };
    // 清理可能由便携版 `netguardd.exe serve` 遗留且占用命名管道的非服务态守护进程（排除当前安装器子进程自身）。
    let self_pid = std::process::id();
    let taskkill = std::env::var("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("taskkill.exe"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32\taskkill.exe"));
    let _ = std::process::Command::new(taskkill)
        .args([
            "/F",
            "/FI",
            &format!("PID ne {self_pid}"),
            "/IM",
            "netguardd.exe",
        ])
        .output();
    std::thread::sleep(Duration::from_millis(300));

    let _ = service.start(&[] as &[&OsStr]);
    info!("NetGuardService installed and started");
    Ok(())
}

pub fn uninstall_windows_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("打开 Windows SCM 失败")?;
    let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    ) else {
        return Ok(());
    };
    let _ = service.stop();
    let _ = service.delete();
    info!("NetGuardService uninstalled");
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let _ = run_service_inner();
}

fn run_service_inner() -> Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tx_handler = shutdown_tx.clone();

    let status_handle =
        service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = tx_handler.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    let rt = tokio::runtime::Runtime::new()?;
    let (state_dir, runtime_dir) = default_windows_dirs();
    let res = rt.block_on(run_windows_daemon(
        state_dir,
        runtime_dir,
        false,
        shutdown_rx,
    ));

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(if res.is_ok() { 0 } else { 1 }),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
    res
}

pub fn dispatch_windows_service() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("启动 Windows Service Dispatcher 失败")
}
