use crate::parse_net::{
    detect_conflicting_tunnel_route, extract_onlink_kernel_routes,
    extract_physical_gateway_from_routes, is_synthetic_or_loopback_dns_server,
    is_virtual_tunnel_interface_name, is_virtual_tunnel_ipv4, parse_ifconfig_interfaces,
    parse_netstat_established_tcp, parse_netstat_routes_ipv4, parse_network_service_order,
    parse_networksetup_dns_servers, parse_networksetup_proxy_state, parse_route_get_default,
    MacProxyState,
};
use crate::pf::{
    parse_pf_rule_counters, parse_pf_token, render_pf_anchor_with_group, MacHostRoute,
    PF_ANCHOR_NAME, PF_LAN_TABLE,
};
use guard_drivers::CoreLaunchSpec;
use guard_engine::{EngineError, NetworkSnapshot, Platform};
use guard_policy::{
    compute_lan_subnets, evaluate_remote_sessions, sha256_file, DialerIdentity, FirewallPolicy,
};
use guard_protocol::{
    CapabilityMatrix, CapabilitySupport, CaptureMode, ConnectionAction, ConnectionState,
    ConnectionsSnapshot, EngineKind, ErrorCode, ExternalHandoverSpec, FirewallCounters, LanPolicy,
    LiveConnection, ProbeState, ProxyProbeResult, RemoteSessionWarning, UplinkMode,
    DEFAULT_DNS_LISTEN_IPV4, DEFAULT_MACOS_TUN_NAME,
};
use guard_tun::dns::{spawn_dns_proxy, DnsProxyHandle, DnsReverseMap};
use guard_tun::socks5::{probe_socks5, Socks5Config, Socks5Target};
use guard_tun::tun_macos::{pick_available_utun_name, spawn_macos_tun_forwarder, MacosTunHandle};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::warn;

const PFCTL_BIN: &str = "/sbin/pfctl";
const IFCONFIG_BIN: &str = "/sbin/ifconfig";
const ROUTE_BIN: &str = "/sbin/route";
const NETSTAT_BIN: &str = "/usr/sbin/netstat";
const NETWORKSETUP_BIN: &str = "/usr/sbin/networksetup";
const DSCACHEUTIL_BIN: &str = "/usr/bin/dscacheutil";
const KILLALL_BIN: &str = "/usr/bin/killall";

pub const NG_MAC_TUN_IPV4: &str = "198.19.247.1";
pub const NG_MAC_TUN_PEER: &str = "198.19.247.2";
pub const NG_MAC_TUN_ROUTES: &[&str] = &[
    "0.0.0.0/2",
    "64.0.0.0/2",
    "128.0.0.0/2",
    "192.0.0.0/2",
    "198.19.0.0/17",
    "198.18.0.0/16",
    "172.19.0.0/16",
];

const PF_TOKEN_FILE: &str = "pf_token";
const SNAPSHOT_FILE: &str = "mac_network_snapshot.json";
const HOST_ROUTES_FILE: &str = "host_routes.json";
const CORE_PID_FILE: &str = "core.pid";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacServiceSnapshot {
    pub service_name: String,
    pub device: String,
    pub dns_servers: Vec<String>,
    pub web_proxy: MacProxyState,
    pub secure_web_proxy: MacProxyState,
    pub socks_proxy: MacProxyState,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MacNetworkOpaqueSnapshot {
    pub primary_interface: Option<String>,
    pub primary_gateway: Option<Ipv4Addr>,
    pub tun_interface: Option<String>,
    pub services: Vec<MacServiceSnapshot>,
}

struct RunningRuntime {
    selected_tun_name: String,
    pf_token: Option<String>,
    last_opaque_snapshot: Option<MacNetworkOpaqueSnapshot>,
    installed_host_routes: Vec<MacHostRoute>,
    child: Option<Child>,
    active_spec: Option<CoreLaunchSpec>,
    tun_handle: Option<MacosTunHandle>,
    dns_handle: Option<DnsProxyHandle>,
    socks_cfg: Option<Arc<RwLock<Socks5Config>>>,
}

pub struct MacPlatform {
    rt: tokio::runtime::Handle,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    dialer_uid: u32,
    dialer_gid: u32,
    no_system_dns: bool,
    inner: Mutex<RunningRuntime>,
}

fn run_cmd_raw(
    bin: &str,
    args: &[&str],
    stdin_data: Option<&str>,
) -> Result<(bool, String, String), EngineError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| EngineError::new(ErrorCode::InternalError, format!("无法执行 {bin}: {e}")))?;
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data.as_bytes()).map_err(|e| {
                EngineError::new(ErrorCode::InternalError, format!("写入 {bin} 失败: {e}"))
            })?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| EngineError::new(ErrorCode::InternalError, format!("等待 {bin} 失败: {e}")))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_cmd_checked(
    bin: &str,
    args: &[&str],
    stdin_data: Option<&str>,
    code: ErrorCode,
) -> Result<(String, String), EngineError> {
    let (ok, stdout, stderr) = run_cmd_raw(bin, args, stdin_data)?;
    if !ok {
        return Err(EngineError::new(
            code,
            format!(
                "{bin} {} 执行失败: {}",
                args.join(" "),
                stderr.lines().next().unwrap_or("未知错误")
            ),
        ));
    }
    Ok((stdout, stderr))
}

fn write_private_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
    {
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        let _ = f.write_all(contents);
        let _ = f.sync_all();
    }
}

fn scrub_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_file() {
            let len = meta.len().min(4 * 1024 * 1024) as usize;
            if len > 0 {
                if let Ok(mut f) = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                {
                    let zeros = vec![0u8; len];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                }
            }
        }
    }
    let _ = fs::remove_file(path);
}

fn scrub_runtime_configs(runtime_dir: &Path) {
    for dir in [runtime_dir.to_path_buf(), runtime_dir.join("core-cfg")] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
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
                scrub_file(&p);
            }
        }
    }
}

/// Verify via XNU `proc_pidpath` that `pid` is actually a managed proxy core binary before sending signals,
/// preventing accidental `SIGTERM`/`SIGKILL` against unrelated processes if PID was recycled after a crash.
fn pid_looks_like_managed_proxy_core(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    let mut buf = [0u8; 4096];
    // SAFETY: `proc_pidpath` writes at most `buffersize` bytes into `buf`.
    let len = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return false;
    }
    let path_str = String::from_utf8_lossy(&buf[..len as usize]).to_ascii_lowercase();
    path_str.ends_with("/xray")
        || path_str.ends_with("/v2ray")
        || path_str.ends_with("/mihomo")
        || path_str.ends_with("/verge-mihomo")
        || path_str.ends_with("/sing-box")
        || path_str.contains("/netguard/engines/")
}

fn terminate_stale_core_pid_file(runtime_dir: &Path) {
    let pid_file = runtime_dir.join(CORE_PID_FILE);
    if let Ok(raw_pid) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw_pid.trim().parse::<i32>() {
            if pid_looks_like_managed_proxy_core(pid) {
                // SAFETY: Verified via `proc_pidpath` that `pid` is an orphaned proxy core binary.
                unsafe {
                    let _ = libc::kill(pid, libc::SIGTERM);
                }
                std::thread::sleep(Duration::from_millis(80));
                if pid_looks_like_managed_proxy_core(pid) {
                    unsafe {
                        let _ = libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }
    }
    let _ = fs::remove_file(&pid_file);
}

/// Check that the root PF ruleset (`pfctl -sr`) still evaluates `anchor "com.apple/*"`
/// without an earlier unconditional `pass [out] quick` bypass rule.
pub fn root_pf_has_apple_anchor(sr_out: &str) -> bool {
    for line in sr_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("anchor \"com.apple/*\"")
            || trimmed.starts_with("anchor 'com.apple/*'")
        {
            return true;
        }
        if (trimmed.starts_with("pass out quick") || trimmed.starts_with("pass quick"))
            && !trimmed.contains(" on lo0")
        {
            return false;
        }
    }
    false
}

fn is_untrusted_macos_engine_path(path: &Path) -> bool {
    if guard_drivers::is_untrusted_engine_dir(path) {
        return true;
    }
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    lower.starts_with("/tmp/")
        || lower.starts_with("/private/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/private/var/tmp/")
        || lower.starts_with("/users/shared/")
        || lower.contains("/downloads/")
        || lower.contains("/caches/")
}

fn is_loopback_proxy_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

fn is_local_port_listening(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

fn flush_macos_dns_cache() {
    let _ = run_cmd_raw(DSCACHEUTIL_BIN, &["-flushcache"], None);
    let _ = run_cmd_raw(KILLALL_BIN, &["-HUP", "mDNSResponder"], None);
}

fn restore_services_from_opaque(snap: &MacNetworkOpaqueSnapshot) -> Result<(), EngineError> {
    let existing_services: Option<BTreeSet<String>> =
        run_cmd_raw(NETWORKSETUP_BIN, &["-listnetworkserviceorder"], None)
            .ok()
            .filter(|(ok, _, _)| *ok)
            .map(|(_, out, _)| {
                parse_network_service_order(&out)
                    .into_iter()
                    .map(|(svc, _)| svc)
                    .collect()
            });

    for svc in &snap.services {
        if let Some(ref live_set) = existing_services {
            if !live_set.contains(&svc.service_name) {
                continue;
            }
        }
        let cleaned_dns: Vec<&str> = svc
            .dns_servers
            .iter()
            .map(String::as_str)
            .filter(|ip| !is_synthetic_or_loopback_dns_server(ip))
            .collect();
        let dns_res = if cleaned_dns.is_empty() {
            run_cmd_raw(
                NETWORKSETUP_BIN,
                &["-setdnsservers", &svc.service_name, "Empty"],
                None,
            )
        } else {
            let mut args = vec!["-setdnsservers", svc.service_name.as_str()];
            args.extend(cleaned_dns);
            run_cmd_raw(NETWORKSETUP_BIN, &args, None)
        };
        if let Ok((false, _, stderr)) = dns_res {
            warn!(
                service = %svc.service_name,
                err = %stderr.trim(),
                "还原 macOS 网络服务 DNS 时该接口不可用，已跳过并继续解除防火墙"
            );
        }

        for (state, set_state_flag) in [
            (&svc.web_proxy, "-setwebproxystate"),
            (&svc.secure_web_proxy, "-setsecurewebproxystate"),
            (&svc.socks_proxy, "-setsocksfirewallproxystate"),
        ] {
            if state.enabled {
                let should_reenable = if is_loopback_proxy_host(&state.server) {
                    is_local_port_listening(state.port)
                } else {
                    true
                };
                if should_reenable {
                    let _ = run_cmd_raw(
                        NETWORKSETUP_BIN,
                        &[set_state_flag, &svc.service_name, "on"],
                        None,
                    );
                }
            }
        }
    }
    let _ = run_cmd_raw(
        IFCONFIG_BIN,
        &["lo0", "-alias", DEFAULT_DNS_LISTEN_IPV4],
        None,
    );
    flush_macos_dns_cache();
    Ok(())
}

/// Standalone offline emergency cleanup for `sudo netguard-ctl disable --emergency` on macOS
/// when `netguardd` is unreachable or crashed.
pub fn emergency_cleanup_offline(state_dir: &Path, runtime_dir: &Path) -> Result<(), String> {
    // 1. Terminate any orphaned sandboxed proxy core recorded in `core.pid` (verified via `proc_pidpath`) and scrub configs.
    terminate_stale_core_pid_file(runtime_dir);
    scrub_runtime_configs(runtime_dir);

    let mut candidate_state_dirs = vec![state_dir.to_path_buf()];
    if state_dir.file_name().is_some_and(|n| n != "state") {
        candidate_state_dirs.insert(0, state_dir.join("state"));
    } else if let Some(parent) = state_dir.parent() {
        candidate_state_dirs.push(parent.to_path_buf());
    }

    // 2. Remove `/2` tunnel routes (strictly scoped to `-interface <tun_name>` so external VPN routes are never clobbered) & `/32` host routes.
    let saved_snap: Option<MacNetworkOpaqueSnapshot> = candidate_state_dirs
        .iter()
        .find_map(|d| fs::read_to_string(d.join(SNAPSHOT_FILE)).ok())
        .and_then(|s| serde_json::from_str(&s).ok());
    let tun_name = saved_snap
        .as_ref()
        .and_then(|s| s.tun_interface.clone())
        .unwrap_or_else(|| DEFAULT_MACOS_TUN_NAME.to_string());

    for cidr in NG_MAC_TUN_ROUTES {
        let _ = run_cmd_raw(
            ROUTE_BIN,
            &["-n", "delete", "-net", cidr, "-interface", &tun_name],
            None,
        );
    }

    let routes_file = runtime_dir.join(HOST_ROUTES_FILE);
    if let Ok(raw_routes) = fs::read_to_string(&routes_file) {
        if let Ok(host_routes) = serde_json::from_str::<Vec<MacHostRoute>>(&raw_routes) {
            for hr in host_routes {
                let _ = run_cmd_raw(
                    ROUTE_BIN,
                    &[
                        "-n",
                        "delete",
                        "-host",
                        &hr.destination_ipv4,
                        &hr.gateway_ipv4,
                    ],
                    None,
                );
            }
        }
    }
    let _ = fs::remove_file(&routes_file);

    // 3. Restore DNS & system proxy settings from snapshot (or fallback to DHCP Empty on active services).
    if let Some(ref snap) = saved_snap {
        let _ = restore_services_from_opaque(snap);
    } else {
        if let Ok((true, order_out, _)) =
            run_cmd_raw(NETWORKSETUP_BIN, &["-listnetworkserviceorder"], None)
        {
            for (svc, _) in parse_network_service_order(&order_out) {
                if let Ok((true, dns_out, _)) =
                    run_cmd_raw(NETWORKSETUP_BIN, &["-getdnsservers", &svc], None)
                {
                    let servers = parse_networksetup_dns_servers(&dns_out);
                    if servers.len() == 1 && servers[0] == DEFAULT_DNS_LISTEN_IPV4 {
                        let _ =
                            run_cmd_raw(NETWORKSETUP_BIN, &["-setdnsservers", &svc, "Empty"], None);
                    }
                }
            }
        }
        let _ = run_cmd_raw(
            IFCONFIG_BIN,
            &["lo0", "-alias", DEFAULT_DNS_LISTEN_IPV4],
            None,
        );
        flush_macos_dns_cache();
    }

    // 4. Flush private PF sub-anchor, release reference-counted `pfctl -X <token>`, and clear persisted WAL/snapshots
    //    so `launchd` restarting `netguardd` starts cleanly in `Phase::Normal` instead of re-arming `Phase::Faulted`.
    let _ = run_cmd_raw(PFCTL_BIN, &["-a", PF_ANCHOR_NAME, "-F", "all"], None);
    for d in &candidate_state_dirs {
        let token_path = d.join(PF_TOKEN_FILE);
        if let Ok(tok) = fs::read_to_string(&token_path) {
            let clean = tok.trim();
            if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) {
                let _ = run_cmd_raw(PFCTL_BIN, &["-X", clean], None);
            }
        }
        let _ = fs::remove_file(&token_path);
        let _ = fs::remove_file(d.join(SNAPSHOT_FILE));
        let _ = fs::remove_file(d.join("wal_state.json"));
    }
    flush_macos_dns_cache();

    Ok(())
}

fn mihomo_http_exchange(
    port: u16,
    secret: Option<&str>,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, String), String> {
    if secret.is_some_and(|s| s.contains('\r') || s.contains('\n')) {
        return Err("控制器密钥含非法换行符".into());
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|e| format!("连接本地 Mihomo 控制器失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let auth_hdr = match secret {
        Some(s) if !s.is_empty() => format!("Authorization: Bearer {s}\r\n"),
        _ => String::new(),
    };
    let body = json_body.unwrap_or("");
    let content_hdr = if json_body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_hdr}{content_hdr}Connection: close\r\n\r\n{body}"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("写入控制器请求失败: {e}"))?;

    let mut resp_bytes = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp_bytes.extend_from_slice(&buf[..n]);
                if resp_bytes.len() > 4 * 1024 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let raw = String::from_utf8_lossy(&resp_bytes);
    let (hdr_part, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = hdr_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body_part.to_string()))
}

fn parse_mihomo_connections(body: &str) -> ConnectionsSnapshot {
    let Ok(doc) = serde_json::from_str::<Value>(body) else {
        return ConnectionsSnapshot::default();
    };
    let Some(arr) = doc.get("connections").and_then(Value::as_array) else {
        return ConnectionsSnapshot::default();
    };
    let mut conns = Vec::with_capacity(arr.len());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        let meta = item.get("metadata");
        let host_str = meta
            .and_then(|m| {
                m.get("host")
                    .and_then(Value::as_str)
                    .filter(|h| !h.is_empty())
                    .or_else(|| m.get("destinationIP").and_then(Value::as_str))
            })
            .unwrap_or("unknown");
        let dst_port = meta
            .and_then(|m| m.get("destinationPort"))
            .and_then(|v| {
                v.as_str()
                    .map(ToString::to_string)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .unwrap_or_else(|| "443".into());
        let process = meta
            .and_then(|m| m.get("process").and_then(Value::as_str))
            .filter(|p| !p.is_empty())
            .unwrap_or("macOS App")
            .to_string();
        let net = meta
            .and_then(|m| m.get("network").and_then(Value::as_str))
            .unwrap_or("tcp")
            .to_ascii_uppercase();
        let rule = item
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("MATCH")
            .to_string();
        let outbound = item
            .get("chains")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let dl = item.get("download").and_then(Value::as_u64).unwrap_or(0);
        let ul = item.get("upload").and_then(Value::as_u64).unwrap_or(0);

        conns.push(LiveConnection {
            id,
            host: format!("{host_str}:{dst_port}"),
            process,
            pid: None,
            protocol: net,
            rule,
            outbound,
            outbound_kind: ConnectionAction::Proxied,
            state: ConnectionState::Active,
            download_bps: 0,
            upload_bps: 0,
            download_bytes: dl,
            upload_bytes: ul,
            started_at_unix: now_unix,
            duration_secs: 1,
        });
    }

    ConnectionsSnapshot {
        total_download_bps: 0,
        total_upload_bps: 0,
        active_count: conns.len(),
        closed_count: 0,
        blocked_count: 0,
        connections: conns,
    }
}

impl MacPlatform {
    pub fn new(
        rt: tokio::runtime::Handle,
        state_dir: PathBuf,
        runtime_dir: PathBuf,
        dialer_uid: u32,
        dialer_gid: u32,
    ) -> Self {
        terminate_stale_core_pid_file(&runtime_dir);
        scrub_runtime_configs(&runtime_dir);
        let existing_token = fs::read_to_string(state_dir.join(PF_TOKEN_FILE))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        let existing_snap = fs::read_to_string(state_dir.join(SNAPSHOT_FILE))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let existing_routes = fs::read_to_string(runtime_dir.join(HOST_ROUTES_FILE))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        Self {
            rt,
            state_dir,
            runtime_dir,
            dialer_uid,
            dialer_gid,
            no_system_dns: false,
            inner: Mutex::new(RunningRuntime {
                selected_tun_name: pick_available_utun_name(99),
                pf_token: existing_token,
                last_opaque_snapshot: existing_snap,
                installed_host_routes: existing_routes,
                child: None,
                active_spec: None,
                tun_handle: None,
                dns_handle: None,
                socks_cfg: None,
            }),
        }
    }

    pub fn with_no_system_dns(mut self, skip: bool) -> Self {
        self.no_system_dns = skip;
        self
    }

    fn verify_engine_binary(spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        if !spec.binary_path.is_file() {
            return Err(EngineError::new(
                ErrorCode::BinaryIntegrityFailed,
                format!("代理核心二进制不存在: {}", spec.binary_path.display()),
            ));
        }
        if is_untrusted_macos_engine_path(&spec.binary_path) {
            return Err(EngineError::new(
                ErrorCode::BinaryIntegrityFailed,
                format!(
                    "拒绝执行不受信任目录中的代理核心: {}",
                    spec.binary_path.display()
                ),
            ));
        }
        // SAFETY: Standard POSIX geteuid check.
        if unsafe { libc::geteuid() } == 0
            && !guard_drivers::is_root_owned_trusted_unix_binary(&spec.binary_path)
        {
            return Err(EngineError::new(
                ErrorCode::BinaryIntegrityFailed,
                format!(
                    "安全拒绝：macOS 代理核心或其上级目录非 root 受控只读权限: {}",
                    spec.binary_path.display()
                ),
            ));
        }
        if let Some(ref expected) = spec.expected_sha256 {
            if !expected.is_empty() {
                let actual = sha256_file(&spec.binary_path).map_err(|e| {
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

    fn prepare_isolated_core_home(&self) -> Result<PathBuf, EngineError> {
        let core_home = self.runtime_dir.join("core-home");
        fs::create_dir_all(&core_home)
            .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
        let _ = fs::set_permissions(&core_home, fs::Permissions::from_mode(0o700));
        if self.dialer_uid != 0 || self.dialer_gid != 0 {
            if let Ok(c_home) = std::ffi::CString::new(core_home.to_string_lossy().as_bytes()) {
                // SAFETY: Standard POSIX chown on isolated core home directory.
                unsafe {
                    let _ = libc::chown(c_home.as_ptr(), self.dialer_uid, self.dialer_gid);
                }
            }
        }
        Ok(core_home)
    }

    fn write_runtime_config(&self, spec: &CoreLaunchSpec) -> Result<Option<PathBuf>, EngineError> {
        let (Some(content), Some(path)) = (&spec.rendered_config, &spec.config_path) else {
            return Ok(None);
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o710));
            if self.dialer_gid != 0 {
                if let Ok(c_dir) = std::ffi::CString::new(parent.to_string_lossy().as_bytes()) {
                    // SAFETY: Standard POSIX chown on `core-cfg` directory (`root:_netguard`, `0710`).
                    unsafe {
                        let _ = libc::chown(c_dir.as_ptr(), 0, self.dialer_gid);
                    }
                }
            }
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o640)
            .open(path)
            .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
        f.write_all(content.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| EngineError::new(ErrorCode::CoreStartFailed, e.to_string()))?;
        // SAFETY: `fchmod` + `fchown` operate directly on the open descriptor (zero symlink TOCTOU).
        unsafe {
            let _ = libc::fchmod(f.as_raw_fd(), 0o640);
            if self.dialer_gid != 0 {
                let _ = libc::fchown(f.as_raw_fd(), 0, self.dialer_gid);
            }
        }
        Ok(Some(path.clone()))
    }

    fn spawn_sandboxed_core(&self, spec: &CoreLaunchSpec) -> Result<Child, EngineError> {
        Self::verify_engine_binary(spec)?;
        let _ = self.write_runtime_config(spec)?;
        let core_home = self.prepare_isolated_core_home()?;

        let mut cmd = Command::new(&spec.binary_path);
        cmd.args(&spec.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", &core_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let target_uid = if spec.needs_tun_privilege {
            0
        } else {
            self.dialer_uid
        };
        let target_gid = self.dialer_gid;

        // SAFETY: pre_exec invokes only async-signal-safe POSIX credential syscalls.
        unsafe {
            cmd.pre_exec(move || {
                if libc::geteuid() == 0 {
                    if target_gid != 0 || target_uid != 0 {
                        let groups = [target_gid as libc::gid_t];
                        if libc::setgroups(1, groups.as_ptr()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if target_gid != 0 && libc::setgid(target_gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if target_uid != 0 && libc::setuid(target_uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child = cmd.spawn().map_err(|e| {
            if let Some(ref p) = spec.config_path {
                scrub_file(p);
            }
            EngineError::new(
                ErrorCode::CoreStartFailed,
                format!("无法启动 macOS 沙箱代理核心 {}: {e}", spec.engine.as_str()),
            )
        })?;
        write_private_file(
            &self.runtime_dir.join(CORE_PID_FILE),
            child.id().to_string().as_bytes(),
        );
        Ok(child)
    }

    fn wait_for_loopback_port(port: u16, timeout: Duration) -> Result<(), EngineError> {
        let deadline = std::time::Instant::now() + timeout;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        while std::time::Instant::now() < deadline {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(90));
        }
        Err(EngineError::new(
            ErrorCode::CoreStartFailed,
            format!("代理核心未在限定时间内监听 127.0.0.1:{port}"),
        ))
    }

    fn wait_for_utun_ready(tun_name: &str, timeout: Duration) -> Result<(), EngineError> {
        let Ok(c_name) = std::ffi::CString::new(tun_name) else {
            return Err(EngineError::new(ErrorCode::InvalidInput, "非法 utun 名称"));
        };
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            // SAFETY: Valid NUL-terminated string.
            if unsafe { libc::if_nametoindex(c_name.as_ptr()) } != 0 {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        Err(EngineError::new(
            ErrorCode::CoreStartFailed,
            format!("虚拟网卡 {tun_name} 未在限定时间内就绪"),
        ))
    }

    fn kill_child_and_scrub(&self, g: &mut RunningRuntime) {
        if let Some(mut c) = g.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_file(self.runtime_dir.join(CORE_PID_FILE));
        if let Some(prev_spec) = g.active_spec.take() {
            if let Some(ref cfg) = prev_spec.config_path {
                scrub_file(cfg);
            }
        }
        scrub_runtime_configs(&self.runtime_dir);
    }

    fn detect_live_physical_default() -> Option<(String, Ipv4Addr)> {
        if let Ok((_, route_out, _)) = run_cmd_raw(ROUTE_BIN, &["-n", "get", "default"], None) {
            if let Some((iface, Some(gw))) = parse_route_get_default(&route_out) {
                if !is_virtual_tunnel_interface_name(&iface) && !is_virtual_tunnel_ipv4(gw) {
                    return Some((iface, gw));
                }
            }
        }
        if let Ok((_, rn_out, _)) = run_cmd_raw(NETSTAT_BIN, &["-rn", "-f", "inet"], None) {
            let routes = parse_netstat_routes_ipv4(&rn_out);
            if let Some(found) = extract_physical_gateway_from_routes(&routes) {
                return Some(found);
            }
        }
        None
    }

    fn resolve_primary_gateway(&self, g: &RunningRuntime) -> Result<Ipv4Addr, EngineError> {
        if let Some((_, live_gw)) = Self::detect_live_physical_default() {
            return Ok(live_gw);
        }
        if let Some(gw) = g
            .last_opaque_snapshot
            .as_ref()
            .and_then(|s| s.primary_gateway)
            .filter(|gw| !is_virtual_tunnel_ipv4(*gw))
        {
            return Ok(gw);
        }
        Err(EngineError::new(
            ErrorCode::RouteApplyFailed,
            "无法识别当前 macOS 物理网络默认网关 IPv4（已自动排除虚拟隧道网关）",
        ))
    }

    /// Synchronize `/32` physical gateway host routes for all approved proxy entry IPs
    /// (crucial during `rotate_or_switch` so newly rotated proxy endpoints never loop into `/2` `utun` routes),
    /// persisting `host_routes.json` incrementally and flushing PF states for removed endpoints.
    fn sync_endpoint_host_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        if policy.deny_all_mode {
            return Ok(());
        }
        let (gw, previous) = {
            let g = self.inner.lock().unwrap();
            (
                self.resolve_primary_gateway(&g)?,
                g.installed_host_routes.clone(),
            )
        };
        let gw_str = gw.to_string();

        let mut desired_ips = BTreeSet::new();
        for ep in &policy.approved_endpoints {
            if let IpAddr::V4(v4) = ep.ip {
                if !is_virtual_tunnel_ipv4(v4) {
                    desired_ips.insert(v4);
                }
            }
        }

        let mut active_routes: Vec<MacHostRoute> = previous
            .iter()
            .filter(|hr| {
                hr.destination_ipv4
                    .parse::<Ipv4Addr>()
                    .is_ok_and(|ip| desired_ips.contains(&ip))
                    && hr.gateway_ipv4 == gw_str
            })
            .cloned()
            .collect();

        for v4 in &desired_ips {
            let ip_str = v4.to_string();
            if active_routes.iter().any(|r| r.destination_ipv4 == ip_str) {
                continue;
            }
            // Persist before adding so a crash or mid-loop error never leaves an untracked `/32` route.
            active_routes.push(MacHostRoute {
                destination_ipv4: ip_str.clone(),
                gateway_ipv4: gw_str.clone(),
            });
            if let Ok(serialized) = serde_json::to_string(&active_routes) {
                write_private_file(
                    &self.runtime_dir.join(HOST_ROUTES_FILE),
                    serialized.as_bytes(),
                );
            }
            let _ = run_cmd_raw(ROUTE_BIN, &["-n", "delete", "-host", &ip_str], None);
            run_cmd_checked(
                ROUTE_BIN,
                &["-n", "add", "-host", &ip_str, &gw_str],
                None,
                ErrorCode::RouteApplyFailed,
            )?;
        }

        // Remove stale `/32` routes & kill lingering PF states to old proxy endpoints on Phase C tightening.
        for old in &previous {
            let still_wanted = old
                .destination_ipv4
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| desired_ips.contains(&ip))
                && old.gateway_ipv4 == gw_str;
            if !still_wanted {
                let _ = run_cmd_raw(
                    ROUTE_BIN,
                    &[
                        "-n",
                        "delete",
                        "-host",
                        &old.destination_ipv4,
                        &old.gateway_ipv4,
                    ],
                    None,
                );
                let _ = run_cmd_raw(
                    PFCTL_BIN,
                    &["-k", "0.0.0.0/0", "-k", &old.destination_ipv4],
                    None,
                );
                let _ = run_cmd_raw(PFCTL_BIN, &["-k", &old.destination_ipv4], None);
            }
        }

        if let Ok(serialized) = serde_json::to_string(&active_routes) {
            write_private_file(
                &self.runtime_dir.join(HOST_ROUTES_FILE),
                serialized.as_bytes(),
            );
        }
        self.inner.lock().unwrap().installed_host_routes = active_routes;
        Ok(())
    }
}

impl Platform for MacPlatform {
    fn capabilities(&self) -> CapabilityMatrix {
        CapabilityMatrix {
            platform: "macos".into(),
            runtime_block: CapabilitySupport::Verified,
            crash_fail_closed: CapabilitySupport::Verified,
            boot_pre_login: CapabilitySupport::Verified,
            lan_remote_preserve: CapabilitySupport::Verified,
            hot_engine_switch: CapabilitySupport::Verified,
            container_isolation: CapabilitySupport::BestEffort,
        }
    }

    fn tun_interface_name(&self) -> String {
        let mut g = self.inner.lock().unwrap();
        if g.tun_handle.is_none() && g.child.is_none() {
            g.selected_tun_name = pick_available_utun_name(99);
        }
        g.selected_tun_name.clone()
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
        let (stdout, _) = run_cmd_checked(IFCONFIG_BIN, &[], None, ErrorCode::InternalError)?;
        let ifaces = parse_ifconfig_interfaces(&stdout);

        let mut auto_uplinks: Vec<String> = ifaces
            .iter()
            .filter(|i| i.is_active_physical_uplink())
            .map(|i| i.name.clone())
            .collect();

        if let Some((def_if, _)) = Self::detect_live_physical_default() {
            if !auto_uplinks.contains(&def_if) {
                auto_uplinks.insert(0, def_if);
            }
        }

        let auto_bridges: Vec<String> = ifaces
            .iter()
            .filter(|i| {
                i.name.starts_with("bridge")
                    && !auto_uplinks.contains(&i.name)
                    && i.is_up
                    && !i.ipv4_addrs.is_empty()
            })
            .map(|i| i.name.clone())
            .collect();

        let uplinks = match mode {
            UplinkMode::AutoPhysical => {
                if auto_uplinks.is_empty() {
                    return Err(EngineError::new(
                        ErrorCode::ConflictDetected,
                        "未检测到已连接 IPv4 的活动物理网卡（Wi-Fi / Ethernet）",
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
        _bridges: &[String],
        allow_own_tun: bool,
    ) -> Result<(), EngineError> {
        let own_tun = if allow_own_tun {
            Some(self.inner.lock().unwrap().selected_tun_name.clone())
        } else {
            None
        };

        let (if_out, _) = run_cmd_checked(IFCONFIG_BIN, &[], None, ErrorCode::InternalError)?;
        let ifaces = parse_ifconfig_interfaces(&if_out);
        for iface in &ifaces {
            if iface.is_active_ipv4_tunnel(own_tun.as_deref()) {
                return Err(EngineError::new(
                    ErrorCode::ConflictDetected,
                    format!(
                        "检测到活动的外部虚拟网卡 {}（建议使用客户端自动无缝接管或先关闭外部 VPN TUN）",
                        iface.name
                    ),
                ));
            }
        }

        if let Ok((true, rn_out, _)) = run_cmd_raw(NETSTAT_BIN, &["-rn", "-f", "inet"], None) {
            let routes = parse_netstat_routes_ipv4(&rn_out);
            if let Some(conflict) = detect_conflicting_tunnel_route(&routes, own_tun.as_deref()) {
                return Err(EngineError::new(
                    ErrorCode::ConflictDetected,
                    format!("检测到冲突的全局/分流虚拟路由: {conflict}"),
                ));
            }
        }
        Ok(())
    }

    fn snapshot_normal_network(&self) -> Result<NetworkSnapshot, EngineError> {
        let (primary_interface, primary_gateway) = match Self::detect_live_physical_default() {
            Some((iface, gw)) => (Some(iface), Some(gw)),
            None => (None, None),
        };

        let mut services = Vec::new();
        let mut had_system_proxy = false;
        if !self.no_system_dns {
            if let Ok((true, order_out, _)) =
                run_cmd_raw(NETWORKSETUP_BIN, &["-listnetworkserviceorder"], None)
            {
                for (svc_name, dev) in parse_network_service_order(&order_out) {
                    // Snapshot all enabled non-tunnel hardware services (Wi-Fi, Ethernet, USB LAN, Thunderbolt Bridge)
                    // so plugging in a higher-priority wired adapter mid-isolation also routes DNS to `127.77.0.1`.
                    if is_virtual_tunnel_interface_name(&dev) {
                        continue;
                    }
                    let dns_servers =
                        run_cmd_raw(NETWORKSETUP_BIN, &["-getdnsservers", &svc_name], None)
                            .ok()
                            .filter(|(ok, _, _)| *ok)
                            .map(|(_, out, _)| parse_networksetup_dns_servers(&out))
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|ip| !is_synthetic_or_loopback_dns_server(ip))
                            .collect();

                    let web_proxy =
                        run_cmd_raw(NETWORKSETUP_BIN, &["-getwebproxy", &svc_name], None)
                            .ok()
                            .map(|(_, out, _)| parse_networksetup_proxy_state(&out))
                            .unwrap_or(MacProxyState {
                                enabled: false,
                                server: String::new(),
                                port: 0,
                            });
                    let secure_web_proxy =
                        run_cmd_raw(NETWORKSETUP_BIN, &["-getsecurewebproxy", &svc_name], None)
                            .ok()
                            .map(|(_, out, _)| parse_networksetup_proxy_state(&out))
                            .unwrap_or(MacProxyState {
                                enabled: false,
                                server: String::new(),
                                port: 0,
                            });
                    let socks_proxy = run_cmd_raw(
                        NETWORKSETUP_BIN,
                        &["-getsocksfirewallproxy", &svc_name],
                        None,
                    )
                    .ok()
                    .map(|(_, out, _)| parse_networksetup_proxy_state(&out))
                    .unwrap_or(MacProxyState {
                        enabled: false,
                        server: String::new(),
                        port: 0,
                    });

                    if web_proxy.enabled || secure_web_proxy.enabled || socks_proxy.enabled {
                        had_system_proxy = true;
                    }
                    services.push(MacServiceSnapshot {
                        service_name: svc_name,
                        device: dev,
                        dns_servers,
                        web_proxy,
                        secure_web_proxy,
                        socks_proxy,
                    });
                }
            }
        }

        let mut g = self.inner.lock().unwrap();
        let opaque = MacNetworkOpaqueSnapshot {
            primary_interface,
            primary_gateway,
            tun_interface: Some(g.selected_tun_name.clone()),
            services,
        };
        let opaque_json = serde_json::to_string(&opaque).ok();
        if let Some(ref raw) = opaque_json {
            write_private_file(&self.state_dir.join(SNAPSHOT_FILE), raw.as_bytes());
        }
        g.last_opaque_snapshot = Some(opaque);

        Ok(NetworkSnapshot {
            captured_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            dns_backend: "macos-networksetup".into(),
            original_resolv_conf: fs::read_to_string("/etc/resolv.conf").ok(),
            had_system_proxy,
            platform_opaque: opaque_json,
        })
    }

    fn restore_normal_network(&self, snapshot: &NetworkSnapshot) -> Result<(), EngineError> {
        if self.no_system_dns {
            return Ok(());
        }
        let parsed: Option<MacNetworkOpaqueSnapshot> = snapshot
            .platform_opaque
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .or_else(|| self.inner.lock().unwrap().last_opaque_snapshot.clone());

        if let Some(ref snap) = parsed {
            restore_services_from_opaque(snap)?;
        }
        let _ = fs::remove_file(self.state_dir.join(SNAPSHOT_FILE));
        Ok(())
    }

    fn compute_lan_and_sessions(
        &self,
        uplinks: &[String],
        lan_policy: &LanPolicy,
    ) -> Result<(Vec<(String, Ipv4Net)>, Vec<RemoteSessionWarning>), EngineError> {
        let (if_out, _) = run_cmd_checked(IFCONFIG_BIN, &[], None, ErrorCode::InternalError)?;
        let ifaces = parse_ifconfig_interfaces(&if_out);
        let rn_out = run_cmd_raw(NETSTAT_BIN, &["-rn", "-f", "inet"], None)
            .map(|(_, out, _)| out)
            .unwrap_or_default();
        let routes = parse_netstat_routes_ipv4(&rn_out);
        let kernel_routes = extract_onlink_kernel_routes(&ifaces, &routes);
        let lan_subnets = compute_lan_subnets(uplinks, &kernel_routes);

        let tcp_out = run_cmd_raw(NETSTAT_BIN, &["-an", "-p", "tcp", "-f", "inet"], None)
            .map(|(_, out, _)| out)
            .unwrap_or_default();
        let sockets = parse_netstat_established_tcp(&tcp_out);
        let warnings = evaluate_remote_sessions(&sockets, &lan_subnets, lan_policy);
        Ok((lan_subnets, warnings))
    }

    fn apply_firewall(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        // When `dialer_gid != 0`, matching by dedicated group ID works identically across
        // Mode A (`uid=_netguard, gid=_netguard`) and Mode B NativeTun (`uid=0, gid=_netguard`)!
        let effective_policy = if self.dialer_gid != 0 {
            let mut p = policy.clone();
            p.dialer_identity = DialerIdentity::UnixUid {
                uid: 0,
                cgroup_path: None,
            };
            p
        } else {
            policy.clone()
        };
        let fallback_user = if self.dialer_uid == 0 && self.dialer_gid == 0 {
            "root"
        } else {
            "_netguard"
        };
        let ruleset = render_pf_anchor_with_group(
            &effective_policy,
            fallback_user,
            (self.dialer_gid != 0).then_some(self.dialer_gid),
        );

        // 1. Pre-validate PF syntax before touching kernel state.
        run_cmd_checked(
            PFCTL_BIN,
            &["-a", PF_ANCHOR_NAME, "-vnf", "-"],
            Some(&ruleset),
            ErrorCode::FirewallApplyFailed,
        )?;

        // 1b. Ensure the root PF ruleset still evaluates `anchor "com.apple/*"` (reload `/etc/pf.conf` if flushed).
        if let Ok((true, root_sr, _)) = run_cmd_raw(PFCTL_BIN, &["-sr"], None) {
            if !root_pf_has_apple_anchor(&root_sr) && Path::new("/etc/pf.conf").is_file() {
                let _ = run_cmd_raw(PFCTL_BIN, &["-f", "/etc/pf.conf"], None);
            }
        }

        // 2. Acquire or verify PF enable reference count (`pfctl -E`).
        let routes_already_active = {
            let mut g = self.inner.lock().unwrap();
            if !policy.deny_all_mode && policy.tun_interface.starts_with("utun") {
                g.selected_tun_name = policy.tun_interface.clone();
            }
            let need_enable = match run_cmd_raw(PFCTL_BIN, &["-s", "info"], None) {
                Ok((true, info_out, _)) => {
                    !info_out.contains("Status: Enabled") || g.pf_token.is_none()
                }
                _ => true,
            };
            if need_enable {
                let (ok, stdout, stderr) = run_cmd_raw(PFCTL_BIN, &["-E"], None)?;
                let combined = format!("{stdout}\n{stderr}");
                if !ok
                    && !combined.contains("PF enabled")
                    && !combined.contains("pf already enabled")
                {
                    return Err(EngineError::new(
                        ErrorCode::FirewallApplyFailed,
                        format!(
                            "启用 macOS PF 内核防火墙失败: {}",
                            stderr.lines().next().unwrap_or("需 root 权限")
                        ),
                    ));
                }
                if g.pf_token.is_none() {
                    if let Some(tok) = parse_pf_token(&combined) {
                        write_private_file(&self.state_dir.join(PF_TOKEN_FILE), tok.as_bytes());
                        g.pf_token = Some(tok);
                    }
                }
            }
            !g.installed_host_routes.is_empty() || g.tun_handle.is_some() || g.child.is_some()
        };

        // 3. Atomically load NetGuard's sub-anchor under `com.apple/000.netguard.isolation`.
        run_cmd_checked(
            PFCTL_BIN,
            &["-a", PF_ANCHOR_NAME, "-f", "-"],
            Some(&ruleset),
            ErrorCode::FirewallApplyFailed,
        )?;

        // 4. Keep `/32` physical gateway host routes synchronized across live rotations (`rotate_or_switch`).
        if routes_already_active && !policy.deny_all_mode {
            self.sync_endpoint_host_routes(policy)?;
        }
        Ok(())
    }

    fn update_lan_allowlist(&self, subnets: &[(String, Ipv4Net)]) -> Result<(), EngineError> {
        let cidrs: Vec<String> = subnets.iter().map(|(_, net)| net.to_string()).collect();
        if cidrs.is_empty() {
            let _ = run_cmd_raw(
                PFCTL_BIN,
                &["-a", PF_ANCHOR_NAME, "-t", PF_LAN_TABLE, "-T", "flush"],
                None,
            );
        } else {
            let mut args = vec!["-a", PF_ANCHOR_NAME, "-t", PF_LAN_TABLE, "-T", "replace"];
            for c in &cidrs {
                args.push(c.as_str());
            }
            run_cmd_checked(PFCTL_BIN, &args, None, ErrorCode::FirewallApplyFailed)?;
        }
        Ok(())
    }

    fn remove_firewall(&self) -> Result<(), EngineError> {
        run_cmd_checked(
            PFCTL_BIN,
            &["-a", PF_ANCHOR_NAME, "-F", "all"],
            None,
            ErrorCode::FirewallApplyFailed,
        )?;
        let tok = self.inner.lock().unwrap().pf_token.take();
        if let Some(tok) = tok {
            let _ = run_cmd_raw(PFCTL_BIN, &["-X", &tok], None);
        }
        let _ = fs::remove_file(self.state_dir.join(PF_TOKEN_FILE));
        // Nudge `mDNSResponder` after PF unlocks so any external proxy core waiting to reconnect
        // immediately resolves fresh upstream DNS without backoff stall.
        flush_macos_dns_cache();
        Ok(())
    }

    fn is_firewall_active(&self) -> Result<bool, EngineError> {
        let (ok_info, info_out, _) = run_cmd_raw(PFCTL_BIN, &["-s", "info"], None)?;
        if !ok_info || !info_out.contains("Status: Enabled") {
            return Ok(false);
        }
        let (ok_root, root_sr, _) = run_cmd_raw(PFCTL_BIN, &["-sr"], None)?;
        if !ok_root || !root_pf_has_apple_anchor(&root_sr) {
            return Ok(false);
        }
        let (ok_sr, sr_out, _) = run_cmd_raw(PFCTL_BIN, &["-a", PF_ANCHOR_NAME, "-sr"], None)?;
        Ok(ok_sr && sr_out.contains("block drop out"))
    }

    fn firewall_counters(&self) -> FirewallCounters {
        match run_cmd_raw(PFCTL_BIN, &["-a", PF_ANCHOR_NAME, "-v", "-sr"], None) {
            Ok((true, out, _)) => parse_pf_rule_counters(&out),
            _ => FirewallCounters::default(),
        }
    }

    fn validate_core_config(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        Self::verify_engine_binary(spec)?;
        let Some(ref vargs) = spec.validate_args else {
            return Ok(());
        };
        let cfg_written = self.write_runtime_config(spec)?;
        let core_home = self.prepare_isolated_core_home()?;
        let target_uid = self.dialer_uid;
        let target_gid = self.dialer_gid;
        let mut cmd = Command::new(&spec.binary_path);
        cmd.args(vargs)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", &core_home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: Always drop privileges to `_netguard` during dry-run config validation!
        unsafe {
            cmd.pre_exec(move || {
                if libc::geteuid() == 0 {
                    if target_gid != 0 || target_uid != 0 {
                        let groups = [target_gid as libc::gid_t];
                        if libc::setgroups(1, groups.as_ptr()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if target_gid != 0 && libc::setgid(target_gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if target_uid != 0 && libc::setuid(target_uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let out = cmd.output();
        if let Some(ref p) = cfg_written {
            scrub_file(p);
        }
        match out {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                let stdout = String::from_utf8_lossy(&o.stdout);
                let detail = stderr
                    .lines()
                    .chain(stdout.lines())
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("配置干跑校验未通过");
                Err(EngineError::new(
                    ErrorCode::CoreValidationFailed,
                    format!("{} 配置校验失败: {detail}", spec.engine.as_str()),
                ))
            }
            Err(e) => Err(EngineError::new(
                ErrorCode::CoreValidationFailed,
                format!("无法执行代理核心配置校验: {e}"),
            )),
        }
    }

    fn start_capture_and_core(
        &self,
        spec: &CoreLaunchSpec,
        policy: &FirewallPolicy,
    ) -> Result<(), EngineError> {
        self.stop_capture_and_core()?;

        // Ensure `lo0` binds `127.77.0.1` BEFORE DNS proxy or Mihomo NativeTun binds `127.77.0.1:53`!
        let dns_ip_str = policy.dns_listen_addr.to_string();
        if policy.dns_listen_addr != Ipv4Addr::LOCALHOST && policy.dns_listen_addr.is_loopback() {
            run_cmd_checked(
                IFCONFIG_BIN,
                &["lo0", "alias", &dns_ip_str, "up"],
                None,
                ErrorCode::DnsApplyFailed,
            )?;
        }

        let mut child = self.spawn_sandboxed_core(spec)?;
        if let Err(err) =
            Self::wait_for_loopback_port(spec.local_socks_port, Duration::from_secs(6))
        {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(ref p) = spec.config_path {
                scrub_file(p);
            }
            return Err(err);
        }

        match spec.capture_mode {
            CaptureMode::UnifiedTunSocks5 => {
                let socks = Socks5Config {
                    addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
                    auth: spec.socks_auth.clone(),
                };
                let shared_socks = Arc::new(RwLock::new(socks));
                let reverse_map = DnsReverseMap::new();
                let upstreams = vec![
                    (Ipv4Addr::new(1, 1, 1, 1), 53),
                    (Ipv4Addr::new(8, 8, 8, 8), 53),
                ];

                let dns_listen = SocketAddr::from((policy.dns_listen_addr, 53));
                let dns_socks = Arc::clone(&shared_socks);
                let dns_map = reverse_map.clone();
                let dns_up = upstreams.clone();
                let dns_handle = self
                    .rt
                    .block_on(async move {
                        spawn_dns_proxy(dns_listen, dns_socks, dns_up, dns_map).await
                    })
                    .map_err(|e| {
                        let _ = child.kill();
                        let _ = child.wait();
                        EngineError::new(ErrorCode::DnsApplyFailed, e.to_string())
                    })?;

                let tun_socks = Arc::clone(&shared_socks);
                let tun_name = policy.tun_interface.clone();
                let tun_handle = {
                    let _enter = self.rt.enter();
                    spawn_macos_tun_forwarder(&tun_name, tun_socks, upstreams, reverse_map)
                }
                .map_err(|e| {
                    dns_handle.shutdown();
                    let _ = child.kill();
                    let _ = child.wait();
                    EngineError::new(ErrorCode::CoreStartFailed, e.to_string())
                })?;

                let actual_tun = tun_handle.assigned_name.clone();
                if let Err(err) = run_cmd_checked(
                    IFCONFIG_BIN,
                    &[
                        &actual_tun,
                        "inet",
                        NG_MAC_TUN_IPV4,
                        NG_MAC_TUN_PEER,
                        "netmask",
                        "255.255.255.252",
                        "mtu",
                        "1400",
                        "up",
                    ],
                    None,
                    ErrorCode::RouteApplyFailed,
                ) {
                    tun_handle.shutdown();
                    dns_handle.shutdown();
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }

                let mut g = self.inner.lock().unwrap();
                g.selected_tun_name = actual_tun;
                g.child = Some(child);
                g.active_spec = Some(spec.clone());
                g.tun_handle = Some(tun_handle);
                g.dns_handle = Some(dns_handle);
                g.socks_cfg = Some(shared_socks);
                Ok(())
            }
            CaptureMode::NativeTun => {
                if let Err(err) =
                    Self::wait_for_utun_ready(&policy.tun_interface, Duration::from_secs(6))
                {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(ref p) = spec.config_path {
                        scrub_file(p);
                    }
                    return Err(err);
                }
                let mut g = self.inner.lock().unwrap();
                g.selected_tun_name = policy.tun_interface.clone();
                g.child = Some(child);
                g.active_spec = Some(spec.clone());
                Ok(())
            }
        }
    }

    fn swap_core_backend(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        let current_mode = self.inner.lock().unwrap().active_spec.as_ref().map(|s| {
            (
                s.engine,
                s.capture_mode,
                s.controller_port,
                s.controller_secret.clone(),
            )
        });

        // Fast-path: in-memory Mihomo NativeTun -> Mihomo NativeTun controller reload (0ms utun drop).
        if spec.capture_mode == CaptureMode::NativeTun
            && spec.engine == EngineKind::Mihomo
            && matches!(
                current_mode,
                Some((EngineKind::Mihomo, CaptureMode::NativeTun, Some(_), _))
            )
        {
            if let Some((_, _, Some(ctrl_port), ctrl_secret)) = current_mode {
                // Mihomo `PUT /configs?force=true` preserves the running controller port & secret;
                // pin them into the reloaded config so `active_spec` never desyncs!
                let mut adjusted = spec.clone();
                adjusted.controller_port = Some(ctrl_port);
                adjusted.controller_secret = ctrl_secret.clone();
                if let Some(ref raw_cfg) = adjusted.rendered_config {
                    if let Ok(mut doc) = serde_json::from_str::<Value>(raw_cfg) {
                        doc["external-controller"] =
                            serde_json::json!(format!("127.0.0.1:{ctrl_port}"));
                        if let Some(ref sec) = ctrl_secret {
                            doc["secret"] = serde_json::json!(sec);
                        }
                        if let Ok(re_rendered) = serde_json::to_string_pretty(&doc) {
                            adjusted.rendered_config = Some(re_rendered);
                        }
                    }
                }
                let cfg_path = self.write_runtime_config(&adjusted)?.ok_or_else(|| {
                    EngineError::new(ErrorCode::CoreStartFailed, "缺少 Mihomo 热重载配置路径")
                })?;
                let payload =
                    serde_json::json!({ "path": cfg_path.display().to_string() }).to_string();
                if let Ok((status, _)) = mihomo_http_exchange(
                    ctrl_port,
                    ctrl_secret.as_deref(),
                    "PUT",
                    "/configs?force=true",
                    Some(&payload),
                ) {
                    if (200..300).contains(&status) {
                        let mut g = self.inner.lock().unwrap();
                        if let Some(prev) = g.active_spec.replace(adjusted) {
                            if let Some(ref old_cfg) = prev.config_path {
                                if old_cfg != &cfg_path {
                                    scrub_file(old_cfg);
                                }
                            }
                        }
                        return Ok(());
                    }
                }
                warn!("Mihomo 控制器内存热重载未响应 2xx，回退进程无缝热切");
            }
        }

        // Seamless Mode-A (`UnifiedTunSocks5`) backend swap while keeping XNU `utun` & `smoltcp` alive!
        if spec.capture_mode == CaptureMode::UnifiedTunSocks5
            && self.inner.lock().unwrap().tun_handle.is_some()
        {
            let mut new_child = self.spawn_sandboxed_core(spec)?;
            if let Err(err) =
                Self::wait_for_loopback_port(spec.local_socks_port, Duration::from_secs(6))
            {
                let _ = new_child.kill();
                let _ = new_child.wait();
                if let Some(ref p) = spec.config_path {
                    scrub_file(p);
                }
                return Err(err);
            }

            let new_socks = Socks5Config {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
                auth: spec.socks_auth.clone(),
            };
            let shared = self.inner.lock().unwrap().socks_cfg.clone();
            if let Some(lock) = shared {
                self.rt.block_on(async move {
                    *lock.write().await = new_socks;
                });
            }

            let mut g = self.inner.lock().unwrap();
            if let Some(mut old_child) = g.child.replace(new_child) {
                let _ = old_child.kill();
                let _ = old_child.wait();
            }
            if let Some(prev) = g.active_spec.replace(spec.clone()) {
                if let Some(ref old_cfg) = prev.config_path {
                    if Some(old_cfg) != spec.config_path.as_ref() {
                        scrub_file(old_cfg);
                    }
                }
            }
            return Ok(());
        }

        // Cross-mode swap (`NativeTun` <-> `UnifiedTunSocks5`) while PF firewall stays locked!
        let old_tun = self.inner.lock().unwrap().selected_tun_name.clone();
        self.stop_capture_and_core()?;
        if let Ok(c_old) = std::ffi::CString::new(old_tun.as_str()) {
            let deadline = std::time::Instant::now() + Duration::from_millis(1500);
            while std::time::Instant::now() < deadline {
                if unsafe { libc::if_nametoindex(c_old.as_ptr()) } == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }
        let dummy_policy = FirewallPolicy {
            tun_interface: old_tun.clone(),
            dns_listen_addr: DEFAULT_DNS_LISTEN_IPV4.parse().unwrap(),
            uplinks: Vec::new(),
            bridges: Vec::new(),
            approved_endpoints: Vec::new(),
            dialer_identity: DialerIdentity::UnixUid {
                uid: self.dialer_uid,
                cgroup_path: None,
            },
            lan_policy: LanPolicy::default(),
            lan_subnets: Vec::new(),
            block_ipv6: true,
            deny_all_mode: false,
        };
        self.start_capture_and_core(spec, &dummy_policy)?;
        let active_tun = self.inner.lock().unwrap().selected_tun_name.clone();
        for cidr in NG_MAC_TUN_ROUTES {
            if old_tun != active_tun {
                let _ = run_cmd_raw(
                    ROUTE_BIN,
                    &["-n", "delete", "-net", cidr, "-interface", &old_tun],
                    None,
                );
            }
            let (ok, _, _) = run_cmd_raw(
                ROUTE_BIN,
                &["-n", "add", "-net", cidr, "-interface", &active_tun],
                None,
            )?;
            if !ok {
                run_cmd_checked(
                    ROUTE_BIN,
                    &["-n", "change", "-net", cidr, "-interface", &active_tun],
                    None,
                    ErrorCode::RouteApplyFailed,
                )?;
            }
        }
        Ok(())
    }

    fn stop_capture_and_core(&self) -> Result<(), EngineError> {
        let (tun_h, dns_h) = {
            let mut g = self.inner.lock().unwrap();
            g.socks_cfg = None;
            self.kill_child_and_scrub(&mut g);
            (g.tun_handle.take(), g.dns_handle.take())
        };
        if let Some(t) = tun_h {
            t.shutdown();
        }
        if let Some(d) = dns_h {
            d.shutdown();
        }
        Ok(())
    }

    fn is_capture_ready(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        let child_alive = match g.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        };
        if !child_alive {
            return false;
        }
        if g.tun_handle.is_some() {
            return true;
        }
        if let Ok(c_name) = std::ffi::CString::new(g.selected_tun_name.as_str()) {
            // SAFETY: Valid NUL-terminated string.
            return unsafe { libc::if_nametoindex(c_name.as_ptr()) } != 0;
        }
        false
    }

    fn apply_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        // 1. Pin `/32` host routes for approved proxy entry IPs to the physical gateway.
        self.sync_endpoint_host_routes(policy)?;

        // 2. Install `/2` longest-prefix suppression routes + Fake-IP blocks onto `utun`.
        for cidr in NG_MAC_TUN_ROUTES {
            let (ok, _, _) = run_cmd_raw(
                ROUTE_BIN,
                &[
                    "-n",
                    "add",
                    "-net",
                    cidr,
                    "-interface",
                    &policy.tun_interface,
                ],
                None,
            )?;
            if !ok {
                run_cmd_checked(
                    ROUTE_BIN,
                    &[
                        "-n",
                        "change",
                        "-net",
                        cidr,
                        "-interface",
                        &policy.tun_interface,
                    ],
                    None,
                    ErrorCode::RouteApplyFailed,
                )?;
            }
        }
        Ok(())
    }

    fn remove_routes(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        for cidr in NG_MAC_TUN_ROUTES {
            let _ = run_cmd_raw(
                ROUTE_BIN,
                &[
                    "-n",
                    "delete",
                    "-net",
                    cidr,
                    "-interface",
                    &policy.tun_interface,
                ],
                None,
            );
        }

        let host_routes = {
            let mut g = self.inner.lock().unwrap();
            std::mem::take(&mut g.installed_host_routes)
        };
        for hr in host_routes {
            let _ = run_cmd_raw(
                ROUTE_BIN,
                &[
                    "-n",
                    "delete",
                    "-host",
                    &hr.destination_ipv4,
                    &hr.gateway_ipv4,
                ],
                None,
            );
        }
        let _ = fs::remove_file(self.runtime_dir.join(HOST_ROUTES_FILE));
        Ok(())
    }

    fn apply_dns(&self, dns_ip: Ipv4Addr) -> Result<(), EngineError> {
        let dns_str = dns_ip.to_string();
        if dns_ip != Ipv4Addr::LOCALHOST && dns_ip.is_loopback() {
            run_cmd_checked(
                IFCONFIG_BIN,
                &["lo0", "alias", &dns_str, "up"],
                None,
                ErrorCode::DnsApplyFailed,
            )?;
        }
        if self.no_system_dns {
            return Ok(());
        }

        let services = self
            .inner
            .lock()
            .unwrap()
            .last_opaque_snapshot
            .as_ref()
            .map(|s| s.services.clone())
            .unwrap_or_default();

        for svc in &services {
            run_cmd_checked(
                NETWORKSETUP_BIN,
                &["-setdnsservers", &svc.service_name, &dns_str],
                None,
                ErrorCode::DnsApplyFailed,
            )?;

            // Suspend conflicting loopback system proxies so macOS apps route cleanly via `utun`.
            for (state, flag) in [
                (&svc.web_proxy, "-setwebproxystate"),
                (&svc.secure_web_proxy, "-setsecurewebproxystate"),
                (&svc.socks_proxy, "-setsocksfirewallproxystate"),
            ] {
                if state.enabled && is_loopback_proxy_host(&state.server) {
                    let _ = run_cmd_raw(NETWORKSETUP_BIN, &[flag, &svc.service_name, "off"], None);
                }
            }
        }
        flush_macos_dns_cache();
        Ok(())
    }

    fn restore_dns(&self) -> Result<(), EngineError> {
        if self.no_system_dns {
            return Ok(());
        }
        let snap = self.inner.lock().unwrap().last_opaque_snapshot.clone();
        if let Some(ref s) = snap {
            restore_services_from_opaque(s)?;
        }
        Ok(())
    }

    fn probe_proxy(&self, spec: &CoreLaunchSpec) -> ProxyProbeResult {
        let cfg = Socks5Config {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, spec.local_socks_port)),
            auth: spec.socks_auth.clone(),
        };
        let target = Socks5Target::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443);
        match self
            .rt
            .block_on(probe_socks5(&cfg, &target, Duration::from_secs(5)))
        {
            Ok(ms) => ProxyProbeResult {
                state: ProbeState::Reachable,
                latency_ms: Some(ms),
                active_node_id: Some("guard-1".into()),
            },
            Err(_) => ProxyProbeResult {
                state: ProbeState::Unreachable,
                latency_ms: None,
                active_node_id: None,
            },
        }
    }

    fn yield_external_proxy(&self, spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        let yielded = self
            .rt
            .block_on(guard_discovery::yield_external_tun(spec))
            .map_err(|e| EngineError::new(ErrorCode::ConflictDetected, e.to_string()))?;
        if !yielded {
            return Ok(());
        }
        // Poll `check_conflicts` up to 5s (matching Linux) so XNU finishes tearing down external `utun` & `/1../8` routes.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if self.check_conflicts(&[], &[], false).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Ok(())
    }

    fn restore_external_proxy(&self, spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        self.rt
            .block_on(guard_discovery::restore_external_tun(spec))
            .map(|_| ())
            .map_err(|e| EngineError::new(ErrorCode::RestoreFailed, e.to_string()))
    }

    fn connections_snapshot(&self) -> ConnectionsSnapshot {
        let (tun_snap, ctrl_info) = {
            let g = self.inner.lock().unwrap();
            let ts = g
                .tun_handle
                .as_ref()
                .map(|h| h.inner.connections_snapshot());
            let ci = g.active_spec.as_ref().and_then(|s| {
                if s.capture_mode == CaptureMode::NativeTun {
                    s.controller_port.map(|p| (p, s.controller_secret.clone()))
                } else {
                    None
                }
            });
            (ts, ci)
        };
        if let Some(snap) = tun_snap {
            return snap;
        }
        if let Some((port, secret)) = ctrl_info {
            if let Ok((200, body)) =
                mihomo_http_exchange(port, secret.as_deref(), "GET", "/connections", None)
            {
                return parse_mihomo_connections(&body);
            }
        }
        ConnectionsSnapshot::default()
    }

    fn close_connection(&self, id: &str) -> Result<(), EngineError> {
        let (closed_in_tun, ctrl_info) = {
            let g = self.inner.lock().unwrap();
            if let Some(ref h) = g.tun_handle {
                h.inner.close_connection(id);
                (true, None)
            } else {
                let ci = g
                    .active_spec
                    .as_ref()
                    .and_then(|s| s.controller_port.map(|p| (p, s.controller_secret.clone())));
                (false, ci)
            }
        };
        if !closed_in_tun {
            if let Some((port, secret)) = ctrl_info {
                if id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    let _ = mihomo_http_exchange(
                        port,
                        secret.as_deref(),
                        "DELETE",
                        &format!("/connections/{id}"),
                        None,
                    );
                }
            }
        }
        Ok(())
    }

    fn close_all_connections(&self) -> Result<(), EngineError> {
        let (closed_in_tun, ctrl_info) = {
            let g = self.inner.lock().unwrap();
            if let Some(ref h) = g.tun_handle {
                h.inner.close_all_connections();
                (true, None)
            } else {
                let ci = g
                    .active_spec
                    .as_ref()
                    .and_then(|s| s.controller_port.map(|p| (p, s.controller_secret.clone())));
                (false, ci)
            }
        };
        if !closed_in_tun {
            if let Some((port, secret)) = ctrl_info {
                let _ =
                    mihomo_http_exchange(port, secret.as_deref(), "DELETE", "/connections", None);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_root_pf_apple_anchor_and_rejects_flushed_or_bypassed_rulesets() {
        let std_macos_pf = "\
scrub-anchor \"com.apple/*\" all fragment reassemble
anchor \"com.apple/*\" all
";
        assert!(root_pf_has_apple_anchor(std_macos_pf));
        assert!(!root_pf_has_apple_anchor(""));

        let bypassed = "\
pass out quick all
anchor \"com.apple/*\" all
";
        assert!(!root_pf_has_apple_anchor(bypassed));

        let lo_only_ahead = "\
pass quick on lo0 all no state
anchor \"com.apple/*\" all
";
        assert!(root_pf_has_apple_anchor(lo_only_ahead));
    }
}
