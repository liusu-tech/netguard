//! Cross-platform installed proxy client auto-discovery (Clash Verge Rev, Mihomo Party,
//! Clash Nyanpasu, FlClash, ClashX Meta, v2rayN, Nekoray, Hiddify), dual-DNS consensus
//! resolution over local SOCKS5, and zero-leak TUN handover controller.

pub mod controller;
pub mod paths;
pub mod resolve;

use controller::{parse_controller_endpoint, query_clash_controller, set_clash_tun_enabled};
use guard_policy::{import_clash_yaml, import_singbox_json, import_xray_json, NodeSpec};
use guard_protocol::{
    DiscoveredClient, DiscoveredNodeItem, ExternalClientKind, ExternalHandoverSpec,
};
use paths::{candidates_for_home, default_home_dirs, ClientConfigFormat};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("控制器交互失败: {0}")]
    Controller(String),
    #[error("安全策略拒绝: {0}")]
    SecurityRejected(String),
    #[error("双 DNS 解析失败: {0}")]
    Resolve(String),
    #[error("配置读取失败: {0}")]
    Io(String),
}

fn placeholder_ip() -> IpAddr {
    // Used only during metadata listing before domain resolution / pinning.
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))
}

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

fn read_bounded_config(path: &Path) -> Result<String, DiscoveryError> {
    let meta = fs::metadata(path).map_err(|e| DiscoveryError::Io(e.to_string()))?;
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(DiscoveryError::SecurityRejected(format!(
            "配置文件超过 4 MiB 安全上限: {}",
            path.display()
        )));
    }
    fs::read_to_string(path).map_err(|e| DiscoveryError::Io(e.to_string()))
}

/// Inspect a single Clash/Mihomo YAML config file and optionally query its local loopback controller.
/// Resolve the live Clash / Clash Verge Rev controller endpoint, accounting for macOS/Linux
/// `clash-verge-service` which overrides `-ext-ctl-unix` to `/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`.
pub fn resolve_effective_clash_controller(
    configured: Option<String>,
    config_path: Option<&Path>,
) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let mut trusted_uids = vec![0u32];
        if let Some(p) = config_path {
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if !trusted_uids.contains(&meta.uid()) {
                    trusted_uids.push(meta.uid());
                }
            }
        }
        // SAFETY: Standard POSIX geteuid call.
        let euid = unsafe { libc::geteuid() };
        if !trusted_uids.contains(&euid) {
            trusted_uids.push(euid);
        }

        let is_trusted_unix_socket = |sock_path: &Path| -> bool {
            let Ok(meta) = std::fs::symlink_metadata(sock_path) else {
                return false;
            };
            if !meta.file_type().is_socket() || !trusted_uids.contains(&meta.uid()) {
                return false;
            }
            // Reject sockets placed inside world-writable directories (`/tmp`, `/var/tmp`) to prevent
            // local unprivileged users from spoofing Clash controllers and harvesting Bearer tokens.
            let lower = sock_path.to_string_lossy().to_ascii_lowercase();
            !(lower.starts_with("/tmp/")
                || lower.starts_with("/private/tmp/")
                || lower.starts_with("/var/tmp/")
                || lower.starts_with("/private/var/tmp/"))
        };

        if let Some(ref ctrl) = configured {
            if let Some(unix_path) = ctrl.strip_prefix("unix://") {
                if is_trusted_unix_socket(Path::new(unix_path)) {
                    return configured;
                }
            } else if !ctrl.starts_with('/') {
                return configured;
            } else if is_trusted_unix_socket(Path::new(ctrl)) {
                return Some(format!("unix://{ctrl}"));
            }
        }

        for &uid in &trusted_uids {
            if uid == 0 {
                continue;
            }
            let candidates = [
                format!("/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
                format!("/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
            ];
            for cand in candidates {
                if is_trusted_unix_socket(Path::new(&cand)) {
                    return Some(format!("unix://{cand}"));
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = config_path;

    configured
}

pub async fn inspect_clash_file(
    kind: ExternalClientKind,
    path: &Path,
) -> Result<DiscoveredClient, DiscoveryError> {
    let raw = read_bounded_config(path)?;
    let doc: YamlValue =
        serde_yaml::from_str(&raw).map_err(|e| DiscoveryError::Io(e.to_string()))?;

    let local_socks_port = doc
        .get("mixed-port")
        .or_else(|| doc.get("socks-port"))
        .and_then(YamlValue::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);

    let config_tun_enabled = doc
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(YamlValue::as_bool)
        .unwrap_or(false);

    let controller_raw = resolve_effective_clash_controller(
        doc.get("external-controller")
            .and_then(YamlValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                doc.get("external-controller-unix")
                    .and_then(YamlValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|p| {
                        if p.starts_with("unix://") {
                            p.to_string()
                        } else {
                            format!("unix://{p}")
                        }
                    })
            })
            .or_else(|| {
                doc.get("external-controller-pipe")
                    .and_then(YamlValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            }),
        Some(path),
    );
    let secret = doc
        .get("secret")
        .and_then(YamlValue::as_str)
        .map(ToString::to_string);

    let mut tun_currently_enabled = config_tun_enabled;
    let mut can_auto_handover = false;
    let mut active_node_name = None;
    let mut latencies = std::collections::HashMap::new();

    if let Some(ref ctrl) = controller_raw {
        if let Ok(endpoint) = parse_controller_endpoint(ctrl) {
            if let Ok(rt) = query_clash_controller(endpoint, secret.as_deref()).await {
                tun_currently_enabled = rt.tun_enabled;
                can_auto_handover = true;
                active_node_name = rt.active_node_name;
                latencies = rt.latencies_ms;
            }
        }
    }

    let parsed_nodes: Vec<NodeSpec> =
        import_clash_yaml(&raw, |_| Ok(placeholder_ip())).unwrap_or_default();

    let mut nodes: Vec<DiscoveredNodeItem> = parsed_nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let is_active = active_node_name.as_deref() == Some(node.name.as_str());
            DiscoveredNodeItem {
                index: idx + 1,
                name: node.name.clone(),
                protocol: node.protocol.as_str().to_string(),
                is_active,
                latency_ms: latencies.get(&node.name).copied(),
                hop_count: node.hop_count(),
                supported: true,
                reject_reason: None,
            }
        })
        .collect();

    // Sort active node first so user immediately sees their selected node at the top!
    nodes.sort_by_key(|n| (!n.is_active, n.index));

    Ok(DiscoveredClient {
        client_id: format!("{:?}:{}", kind, path.display()),
        client_kind: kind,
        display_name: kind.display_name().to_string(),
        config_path: path.display().to_string(),
        local_socks_port,
        tun_currently_enabled,
        can_auto_handover,
        active_node_name,
        nodes,
    })
}

/// Inspect a v2rayN / Xray / sing-box JSON runtime config file.
pub fn inspect_json_client_file(
    kind: ExternalClientKind,
    path: &Path,
    format: ClientConfigFormat,
) -> Result<DiscoveredClient, DiscoveryError> {
    let raw = read_bounded_config(path)?;
    let doc: JsonValue =
        serde_json::from_str(&raw).map_err(|e| DiscoveryError::Io(e.to_string()))?;

    let local_socks_port = doc
        .get("inbounds")
        .and_then(JsonValue::as_array)
        .and_then(|arr| {
            arr.iter().find_map(|inb| {
                let proto = inb
                    .get("protocol")
                    .or_else(|| inb.get("type"))
                    .and_then(JsonValue::as_str)?;
                if proto == "socks" || proto == "mixed" {
                    inb.get("port")
                        .or_else(|| inb.get("listen_port"))
                        .and_then(JsonValue::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                } else {
                    None
                }
            })
        });

    let parsed_nodes = match format {
        ClientConfigFormat::XrayJson => import_xray_json(&raw, |_| Ok(placeholder_ip())),
        ClientConfigFormat::SingBoxJson => import_singbox_json(&raw, |_| Ok(placeholder_ip())),
        ClientConfigFormat::ClashYaml => Ok(vec![]),
    }
    .unwrap_or_default();

    let active_node_name = parsed_nodes.first().map(|n| n.name.clone());
    let nodes = parsed_nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| DiscoveredNodeItem {
            index: idx + 1,
            name: node.name.clone(),
            protocol: node.protocol.as_str().to_string(),
            is_active: idx == 0,
            latency_ms: None,
            hop_count: node.hop_count(),
            supported: true,
            reject_reason: None,
        })
        .collect();

    Ok(DiscoveredClient {
        client_id: format!("{:?}:{}", kind, path.display()),
        client_kind: kind,
        display_name: kind.display_name().to_string(),
        config_path: path.display().to_string(),
        local_socks_port,
        tun_currently_enabled: false,
        can_auto_handover: false,
        active_node_name,
        nodes,
    })
}

#[cfg(target_os = "windows")]
#[derive(Debug, Default)]
struct WindowsRuntimeSignals {
    running_procs_lower: Vec<String>,
    connected_ifaces_lower: Vec<String>,
    portable_candidates: Vec<paths::ClientCandidate>,
    established_remotes: std::collections::HashSet<(String, u16)>,
}

/// 当外部代理客户端未暴露本地 Controller API（如便携版 FlClash / v2rayN）时，
/// 通过比对系统实时 ESTABLISHED 远端连接 `(server_ip, port)` 自动推断当前正在使用的活跃节点名。
#[cfg(target_os = "windows")]
fn infer_active_node_from_sockets(
    config_path: &Path,
    remotes: &std::collections::HashSet<(String, u16)>,
) -> Option<String> {
    if remotes.is_empty() {
        return None;
    }
    let raw = read_bounded_config(config_path).ok()?;
    if let Ok(doc) = serde_yaml::from_str::<YamlValue>(&raw) {
        if let Some(seq) = doc
            .get("proxies")
            .or_else(|| doc.get("Proxy"))
            .and_then(YamlValue::as_sequence)
        {
            for item in seq {
                let Some(name) = item.get("name").and_then(YamlValue::as_str) else {
                    continue;
                };
                let Some(server) = item.get("server").and_then(YamlValue::as_str) else {
                    continue;
                };
                let port = item
                    .get("port")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .and_then(|p| u16::try_from(p).ok());
                if let Some(p) = port {
                    if remotes.contains(&(server.trim().to_string(), p)) {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn enumerate_running_proxy_processes() -> (Vec<String>, Vec<(String, PathBuf)>) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut names = Vec::new();
    let mut proxy_exes = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == (-1isize as *mut _) {
            return (names, proxy_exes);
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name_lower =
                    String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
                if !name_lower.is_empty() {
                    let is_proxy_proc = name_lower.contains("flclash")
                        || name_lower.contains("clash")
                        || name_lower.contains("mihomo")
                        || name_lower.contains("v2rayn")
                        || name_lower.contains("nekobox")
                        || name_lower.contains("nekoray")
                        || name_lower.contains("hiddify")
                        || name_lower.contains("auraclash");
                    if is_proxy_proc {
                        let hproc =
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                        if !hproc.is_null() {
                            let mut buf = [0u16; 1024];
                            let mut size = buf.len() as u32;
                            if QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut size)
                                != 0
                            {
                                let full_path =
                                    PathBuf::from(String::from_utf16_lossy(&buf[..size as usize]));
                                proxy_exes.push((name_lower.clone(), full_path));
                            }
                            let _ = CloseHandle(hproc);
                        }
                    }
                    names.push(name_lower);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    (names, proxy_exes)
}

#[cfg(target_os = "windows")]
fn detect_windows_runtime_signals() -> WindowsRuntimeSignals {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let mut sig = WindowsRuntimeSignals::default();
    let sys32 = std::env::var("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32"));

    // 1. 纯原生 Win32 Toolhelp32 快照枚举进程名与便携版路径（耗时 < 1ms，零 PowerShell/WMI 子进程开销）。
    let (proc_names, proxy_exes) = enumerate_running_proxy_processes();
    sig.running_procs_lower = proc_names;

    // 2. 快速检查处于 Connected / 已连接 状态的外部虚拟网卡名（排除 NetGuard 自身的 ng0）。
    if let Ok(out) = Command::new(sys32.join("netsh.exe"))
        .args(["interface", "show", "interface"])
        .creation_flags(0x0800_0000)
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                continue;
            }
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() >= 4 {
                let state = cols[1].to_ascii_lowercase();
                // 英文 Windows 为 Connected，中文 Windows 经 UTF-8 兜底也可能出现非 Disconnected 的已连接状态。
                let is_connected = state == "connected"
                    || trimmed.contains("已连接")
                    || (!state.contains("dis") && cols[0].eq_ignore_ascii_case("enabled"));
                if is_connected {
                    let iface_name = cols[3..].join(" ").to_ascii_lowercase();
                    if iface_name != "ng0" {
                        sig.connected_ifaces_lower.push(iface_name);
                    }
                }
            }
        }
    }

    // 3. 若发现便携版代理客户端进程正在运行，额外探测其所在目录的便携配置文件（不依赖固定 AppData）。
    let has_portable_proxy_proc = sig.running_procs_lower.iter().any(|p| {
        p.contains("flclash")
            || p.contains("clash")
            || p.contains("mihomo")
            || p.contains("v2rayn")
            || p.contains("nekobox")
            || p.contains("nekoray")
            || p.contains("hiddify")
    });
    if has_portable_proxy_proc {
        for (pname, exe_path) in proxy_exes {
            let Some(dir) = exe_path.parent() else {
                continue;
            };
            if pname.contains("v2rayn") {
                for (rel, fmt) in [
                    (r"binConfigs\config.json", ClientConfigFormat::XrayJson),
                    (
                        r"binConfigs\sing_box_config.json",
                        ClientConfigFormat::SingBoxJson,
                    ),
                    ("config.json", ClientConfigFormat::XrayJson),
                ] {
                    sig.portable_candidates.push(paths::ClientCandidate {
                        kind: ExternalClientKind::V2RayN,
                        config_path: dir.join(rel),
                        format: fmt,
                    });
                }
            } else if pname.contains("nekobox") || pname.contains("nekoray") {
                for rel in [
                    r"config\sing-box-vpn.json",
                    r"config\sing-box.json",
                    "sing-box.json",
                ] {
                    sig.portable_candidates.push(paths::ClientCandidate {
                        kind: ExternalClientKind::Nekoray,
                        config_path: dir.join(rel),
                        format: ClientConfigFormat::SingBoxJson,
                    });
                }
            } else if pname.contains("hiddify") {
                for rel in [r"data\current-config.json", "current-config.json"] {
                    sig.portable_candidates.push(paths::ClientCandidate {
                        kind: ExternalClientKind::Hiddify,
                        config_path: dir.join(rel),
                        format: ClientConfigFormat::SingBoxJson,
                    });
                }
            } else if pname.contains("flclash") {
                for rel in ["config.yaml", r"data\config.yaml"] {
                    sig.portable_candidates.push(paths::ClientCandidate {
                        kind: ExternalClientKind::FlClash,
                        config_path: dir.join(rel),
                        format: ClientConfigFormat::ClashYaml,
                    });
                }
            } else {
                let kind = if pname.contains("party") {
                    ExternalClientKind::MihomoParty
                } else if pname.contains("verge") {
                    ExternalClientKind::ClashVergeRev
                } else {
                    ExternalClientKind::ClashXMeta
                };
                for rel in ["config.yaml", r"data\config.yaml", r"core\config.yaml"] {
                    sig.portable_candidates.push(paths::ClientCandidate {
                        kind,
                        config_path: dir.join(rel),
                        format: ClientConfigFormat::ClashYaml,
                    });
                }
            }
        }
        // 4. 采集当前系统 ESTABLISHED 公网 TCP 连接的远端 (ip, port)，免 API 自动定位正在使用的真实节点。
        if let Ok(out) = Command::new(sys32.join("netstat.exe"))
            .args(["-ano", "-p", "tcp"])
            .creation_flags(0x0800_0000)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4
                    && cols[0].eq_ignore_ascii_case("TCP")
                    && cols[3].eq_ignore_ascii_case("ESTABLISHED")
                {
                    if let Some((ip_str, port_str)) = cols[2].rsplit_once(':') {
                        if !ip_str.starts_with("127.") && !ip_str.starts_with("192.168.") {
                            if let Ok(p) = port_str.parse::<u16>() {
                                sig.established_remotes.insert((ip_str.to_string(), p));
                            }
                        }
                    }
                }
            }
        }
    }

    sig
}

#[cfg(target_os = "windows")]
fn client_matches_active_windows_vpn(
    client: &DiscoveredClient,
    sig: &WindowsRuntimeSignals,
) -> (bool, bool) {
    let proc_hit = match client.client_kind {
        ExternalClientKind::FlClash => sig
            .running_procs_lower
            .iter()
            .any(|p| p.contains("flclash")),
        ExternalClientKind::ClashVergeRev => sig
            .running_procs_lower
            .iter()
            .any(|p| p.contains("clash-verge") || p.contains("verge-mihomo")),
        ExternalClientKind::MihomoParty => sig
            .running_procs_lower
            .iter()
            .any(|p| p.contains("mihomo-party") || p.contains("clash-party")),
        ExternalClientKind::ClashNyanpasu => sig
            .running_procs_lower
            .iter()
            .any(|p| p.contains("nyanpasu")),
        ExternalClientKind::V2RayN => sig.running_procs_lower.iter().any(|p| p.contains("v2rayn")),
        ExternalClientKind::Nekoray => sig
            .running_procs_lower
            .iter()
            .any(|p| p.contains("nekobox") || p.contains("nekoray")),
        ExternalClientKind::Hiddify => sig
            .running_procs_lower
            .iter()
            .any(|p| p.contains("hiddify")),
        ExternalClientKind::ClashXMeta => {
            let is_aura = client
                .config_path
                .to_ascii_lowercase()
                .contains("auraclash");
            if is_aura {
                sig.running_procs_lower.iter().any(|p| p.contains("aura"))
            } else {
                sig.running_procs_lower
                    .iter()
                    .any(|p| p == "clash.exe" || p == "mihomo.exe" || p == "clash-meta.exe")
            }
        }
    };
    let tun_hit = sig
        .connected_ifaces_lower
        .iter()
        .any(|iface| match client.client_kind {
            ExternalClientKind::FlClash => iface.contains("flclash") || iface.contains("meta"),
            ExternalClientKind::ClashVergeRev => {
                iface.contains("mihomo") || iface.contains("clash")
            }
            ExternalClientKind::MihomoParty => iface.contains("mihomo") || iface.contains("party"),
            ExternalClientKind::ClashNyanpasu => {
                iface.contains("nyanpasu") || iface.contains("clash")
            }
            ExternalClientKind::V2RayN => iface.contains("sing") || iface.contains("wintun"),
            ExternalClientKind::Nekoray => iface.contains("neko") || iface.contains("sing"),
            ExternalClientKind::Hiddify => iface.contains("hiddify") || iface.contains("sing"),
            ExternalClientKind::ClashXMeta => iface.contains("aura"),
        });
    (proc_hit, tun_hit)
}

/// Scan standard Linux/Windows/macOS user directories for installed proxy clients.
pub async fn discover_local_clients(home_dirs: &[PathBuf]) -> Vec<DiscoveredClient> {
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let homes = if home_dirs.is_empty() {
        default_home_dirs()
    } else {
        home_dirs.to_vec()
    };

    #[cfg(target_os = "windows")]
    let rt_signals = detect_windows_runtime_signals();

    let mut all_candidates = Vec::new();
    #[cfg(target_os = "windows")]
    all_candidates.extend(rt_signals.portable_candidates.iter().cloned());
    for home in homes {
        all_candidates.extend(candidates_for_home(&home));
    }

    for cand in all_candidates {
        if !cand.config_path.is_file() || !seen.insert(cand.config_path.clone()) {
            continue;
        }
        let inspected = match cand.format {
            ClientConfigFormat::ClashYaml => inspect_clash_file(cand.kind, &cand.config_path).await,
            ClientConfigFormat::XrayJson | ClientConfigFormat::SingBoxJson => {
                inspect_json_client_file(cand.kind, &cand.config_path, cand.format)
            }
        };
        if let Ok(mut client) = inspected {
            if client
                .config_path
                .to_ascii_lowercase()
                .contains("auraclash")
            {
                client.display_name = "AuraClash".to_string();
            }
            #[cfg(target_os = "windows")]
            {
                let (mut proc_running, tun_up) =
                    client_matches_active_windows_vpn(&client, &rt_signals);
                if !proc_running && !client.can_auto_handover {
                    if let Some(port) = client.local_socks_port {
                        let sock_addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                        if tokio::time::timeout(
                            std::time::Duration::from_millis(60),
                            tokio::net::TcpStream::connect(sock_addr),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok())
                        {
                            proc_running = true;
                        }
                    }
                }
                // 仅保留当前实际打开运行中（进程存活、控制器在线、本地代理端口监听或虚拟网卡已连接）的客户端，
                // 自动剔除已关闭或已卸载软件在 AppData 遗留的历史死文件（如旧版残留的 AuraClash 等）。
                if !proc_running && !tun_up && !client.can_auto_handover {
                    continue;
                }
                if proc_running && tun_up {
                    client.tun_currently_enabled = true;
                }
                if proc_running && client.active_node_name.is_none() {
                    if let Some(inferred) = infer_active_node_from_sockets(
                        &cand.config_path,
                        &rt_signals.established_remotes,
                    ) {
                        for n in &mut client.nodes {
                            n.is_active = n.name == inferred;
                        }
                        client.nodes.sort_by_key(|n| (!n.is_active, n.index));
                        client.active_node_name = Some(inferred);
                    }
                }
                if proc_running && !client.display_name.contains("运行中") {
                    client.display_name = format!("{}（运行中）", client.display_name);
                }
            }
            #[cfg(target_os = "macos")]
            {
                let mut is_live = client.can_auto_handover;
                if !is_live {
                    if let Some(port) = client.local_socks_port {
                        let sock_addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                        if tokio::time::timeout(
                            std::time::Duration::from_millis(60),
                            tokio::net::TcpStream::connect(sock_addr),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok())
                        {
                            is_live = true;
                        }
                    }
                }
                if is_live {
                    if !client.display_name.contains("运行中") {
                        client.display_name = format!("{}（运行中）", client.display_name);
                    }
                } else {
                    // Static `tun.enable: true` in an offline YAML file must not pretend TUN is currently active.
                    client.tun_currently_enabled = false;
                }
            }
            found.push(client);
        }
    }

    // 优先将正在运行 TUN 或可自动交接的客户端排在最前，方便用户一眼看到正在使用的便携 VPN。
    found.sort_by_key(|c| {
        (
            !c.tun_currently_enabled,
            !c.can_auto_handover,
            c.nodes.is_empty(),
        )
    });
    found
}

/// Called AFTER `arm` has already locked the Fail-Closed OS firewall:
/// cleanly disables external proxy TUN via its local loopback TCP or Unix socket controller (zero leak gap!).
pub async fn yield_external_tun(spec: &ExternalHandoverSpec) -> Result<bool, DiscoveryError> {
    let Some(ref raw_addr) = spec.controller_addr else {
        return Ok(false);
    };
    let endpoint = parse_controller_endpoint(raw_addr)?;
    set_clash_tun_enabled(endpoint, spec.controller_secret.as_deref(), false).await?;
    Ok(true)
}

/// Called during `finish_disable` if the user opted in to restore their previous proxy TUN.
pub async fn restore_external_tun(spec: &ExternalHandoverSpec) -> Result<(), DiscoveryError> {
    if !spec.restore_on_disable {
        return Ok(());
    }
    let Some(ref raw_addr) = spec.controller_addr else {
        return Ok(());
    };
    let endpoint = parse_controller_endpoint(raw_addr)?;
    set_clash_tun_enabled(endpoint, spec.controller_secret.as_deref(), true).await
}
