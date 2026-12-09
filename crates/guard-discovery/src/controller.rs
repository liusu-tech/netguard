use crate::DiscoveryError;
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::{Component, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Default)]
pub struct ClashRuntimeState {
    pub tun_enabled: bool,
    pub active_node_name: Option<String>,
    pub latencies_ms: HashMap<String, u32>,
}

/// Strict local-only controller endpoint: loopback TCP (`127.0.0.1` / `::1`),
/// local Unix domain socket (`external-controller-unix`), or local Windows Named Pipe (`external-controller-pipe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerEndpoint {
    LoopbackTcp(SocketAddr),
    #[cfg(unix)]
    UnixSocket(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

impl From<SocketAddr> for ControllerEndpoint {
    fn from(addr: SocketAddr) -> Self {
        Self::LoopbackTcp(addr)
    }
}

/// Strictly validate that a TCP controller address resolves to loopback (127.0.0.1 / ::1)
/// so credentials and PATCH commands NEVER leave the local machine!
pub fn parse_loopback_controller(raw: &str) -> Result<SocketAddr, DiscoveryError> {
    let trimmed = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let normalized = if let Some(rest) = trimmed.strip_prefix("localhost:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(':') {
        format!("127.0.0.1:{rest}")
    } else {
        trimmed.to_string()
    };
    let addr: SocketAddr = normalized
        .parse()
        .map_err(|_| DiscoveryError::Controller(format!("控制接口地址无效: {raw}")))?;
    if !addr.ip().is_loopback() {
        return Err(DiscoveryError::SecurityRejected(format!(
            "安全拒绝：外部代理控制器必须位于回环地址 ({addr})"
        )));
    }
    Ok(addr)
}

/// Parse either a loopback TCP controller (`127.0.0.1:9097`) or a local Unix socket (`unix:///path/to.sock`).
pub fn parse_controller_endpoint(raw: &str) -> Result<ControllerEndpoint, DiscoveryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DiscoveryError::Controller("控制接口地址为空".into()));
    }
    #[cfg(unix)]
    if let Some(sock_str) = trimmed.strip_prefix("unix://").or_else(|| {
        if trimmed.starts_with('/') {
            Some(trimmed)
        } else {
            None
        }
    }) {
        if sock_str.contains('\0') || sock_str.contains('\r') || sock_str.contains('\n') {
            return Err(DiscoveryError::SecurityRejected(
                "Unix 控制器路径包含非法控制字符".into(),
            ));
        }
        let path = PathBuf::from(sock_str);
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(DiscoveryError::SecurityRejected(format!(
                "安全拒绝：Unix 控制器路径必须为不含 .. 的绝对路径 ({sock_str})"
            )));
        }
        let lower = sock_str.to_ascii_lowercase();
        if lower.starts_with("/tmp/")
            || lower.starts_with("/private/tmp/")
            || lower.starts_with("/var/tmp/")
            || lower.starts_with("/private/var/tmp/")
            || lower.contains("/netguard/")
        {
            return Err(DiscoveryError::SecurityRejected(format!(
                "安全拒绝：禁止连接不受信任或受保护的守护进程套接字 ({sock_str})"
            )));
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let looks_like_proxy_ctl = file_name.ends_with(".sock")
            && (file_name.contains("mihomo")
                || file_name.contains("clash")
                || file_name.contains("verge")
                || file_name.contains("flclash")
                || file_name.contains("party")
                || file_name.contains("nyanpasu"));
        if !looks_like_proxy_ctl {
            return Err(DiscoveryError::SecurityRejected(format!(
                "安全拒绝：非受支持的代理控制器 Unix 套接字名称 ({sock_str})"
            )));
        }
        return Ok(ControllerEndpoint::UnixSocket(path));
    }

    #[cfg(windows)]
    {
        let normalized_pipe = trimmed.strip_prefix("pipe://").unwrap_or(trimmed).trim();
        let lower = normalized_pipe.to_ascii_lowercase();
        if lower.starts_with(r"\\.\pipe\") || trimmed.starts_with("pipe://") {
            if normalized_pipe.contains('\0')
                || normalized_pipe.contains('\r')
                || normalized_pipe.contains('\n')
                || normalized_pipe.contains("..")
            {
                return Err(DiscoveryError::SecurityRejected(
                    "Windows 命名管道控制器路径包含非法字符".into(),
                ));
            }
            let pipe_leaf = if lower.starts_with(r"\\.\pipe\") {
                &normalized_pipe[r"\\.\pipe\".len()..]
            } else {
                normalized_pipe
            };
            if pipe_leaf.is_empty() || pipe_leaf.contains('\\') || pipe_leaf.contains('/') {
                return Err(DiscoveryError::SecurityRejected(format!(
                    "安全拒绝：仅允许连接本机 \\\\.\\pipe\\ 控制器 ({trimmed})"
                )));
            }
            return Ok(ControllerEndpoint::NamedPipe(format!(
                r"\\.\pipe\{pipe_leaf}"
            )));
        }
    }

    Ok(ControllerEndpoint::LoopbackTcp(parse_loopback_controller(
        trimmed,
    )?))
}

fn decode_chunked_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let after_size = &rest[pos + 2..];
        if after_size.len() < size {
            out.extend_from_slice(after_size);
            break;
        }
        out.extend_from_slice(&after_size[..size]);
        rest = after_size[size..]
            .strip_prefix(b"\r\n")
            .unwrap_or(&after_size[size..]);
    }
    out
}

async fn exchange_http<S>(
    mut stream: S,
    host_header: &str,
    method: &str,
    path: &str,
    secret: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), DiscoveryError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let payload = body.unwrap_or("");
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        if sec.contains('\r') || sec.contains('\n') {
            return Err(DiscoveryError::SecurityRejected(
                "控制器认证密钥包含非法换行符".into(),
            ));
        }
        req.push_str(&format!("Authorization: Bearer {sec}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| DiscoveryError::Controller(e.to_string()))?;

    let mut resp_bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut resp_bytes))
        .await
        .map_err(|_| DiscoveryError::Controller("读取代理控制器响应超时".into()))?;

    let Some(header_end) = resp_bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(DiscoveryError::Controller("无效的 HTTP 响应".into()));
    };
    let head = String::from_utf8_lossy(&resp_bytes[..header_end]);
    let body_bytes = &resp_bytes[header_end + 4..];

    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded = if is_chunked {
        String::from_utf8_lossy(&decode_chunked_bytes(body_bytes)).into_owned()
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    Ok((status_code, decoded))
}

async fn controller_http(
    endpoint: &ControllerEndpoint,
    method: &str,
    path: &str,
    secret: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), DiscoveryError> {
    match endpoint {
        ControllerEndpoint::LoopbackTcp(addr) => {
            if !addr.ip().is_loopback() {
                return Err(DiscoveryError::SecurityRejected(
                    "仅允许向 127.0.0.1/::1 发送控制器请求".into(),
                ));
            }
            let stream = tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(addr))
                .await
                .map_err(|_| DiscoveryError::Controller("连接本机代理控制器超时".into()))?
                .map_err(|e| DiscoveryError::Controller(format!("无法连接本机代理控制器: {e}")))?;
            exchange_http(stream, &addr.to_string(), method, path, secret, body).await
        }
        #[cfg(unix)]
        ControllerEndpoint::UnixSocket(sock_path) => {
            let stream = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::UnixStream::connect(sock_path),
            )
            .await
            .map_err(|_| DiscoveryError::Controller("连接 Unix 代理控制器超时".into()))?
            .map_err(|e| DiscoveryError::Controller(format!("无法连接 Unix 代理控制器: {e}")))?;
            exchange_http(stream, "localhost", method, path, secret, body).await
        }
        #[cfg(windows)]
        ControllerEndpoint::NamedPipe(pipe_path) => {
            let stream = tokio::net::windows::named_pipe::ClientOptions::new()
                .open(pipe_path)
                .map_err(|e| {
                    DiscoveryError::Controller(format!("无法连接 Windows 管道代理控制器: {e}"))
                })?;
            exchange_http(stream, "localhost", method, path, secret, body).await
        }
    }
}

/// Query running Clash / Mihomo controller for active TUN state, active selected node, and latencies.
pub async fn query_clash_controller<E: Into<ControllerEndpoint>>(
    endpoint: E,
    secret: Option<&str>,
) -> Result<ClashRuntimeState, DiscoveryError> {
    let ep = endpoint.into();
    let mut state = ClashRuntimeState::default();
    let mut contacted = false;

    let (cfg_status, cfg_body) = controller_http(&ep, "GET", "/configs", secret, None).await?;
    if cfg_status == 200 {
        contacted = true;
        if let Ok(v) = serde_json::from_str::<Value>(&cfg_body) {
            state.tun_enabled = v
                .pointer("/tun/enable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        }
    }

    if let Ok((200, proxies_body)) = controller_http(&ep, "GET", "/proxies", secret, None).await {
        contacted = true;
        if let Ok(v) = serde_json::from_str::<Value>(&proxies_body) {
            if let Some(map) = v.get("proxies").and_then(Value::as_object) {
                for (name, entry) in map {
                    if let Some(delay) = entry
                        .pointer("/history")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.last())
                        .and_then(|h| h.get("delay"))
                        .and_then(Value::as_u64)
                        .filter(|&d| d > 0)
                    {
                        state
                            .latencies_ms
                            .insert(name.clone(), delay.min(u32::MAX as u64) as u32);
                    }
                }
                // Follow Selector chain from primary selector or GLOBAL to find the exact active node!
                let mut cursor = map
                    .get("GLOBAL")
                    .and_then(|g| g.get("now"))
                    .and_then(Value::as_str)
                    .filter(|n| *n != "DIRECT" && *n != "REJECT")
                    .map(ToString::to_string)
                    .or_else(|| {
                        map.iter()
                            .find(|(k, e)| {
                                k.as_str() != "GLOBAL"
                                    && e.get("type").and_then(Value::as_str) == Some("Selector")
                                    && e.get("now")
                                        .and_then(Value::as_str)
                                        .is_some_and(|n| n != "DIRECT" && n != "REJECT")
                            })
                            .and_then(|(_, e)| e.get("now"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                    });
                for _ in 0..5 {
                    let Some(ref curr) = cursor else { break };
                    let Some(entry) = map.get(curr) else { break };
                    let kind = entry.get("type").and_then(Value::as_str).unwrap_or("");
                    if matches!(kind, "Selector" | "URLTest" | "Fallback" | "LoadBalance") {
                        if let Some(next) = entry.get("now").and_then(Value::as_str) {
                            cursor = Some(next.to_string());
                            continue;
                        }
                    }
                    break;
                }
                state.active_node_name = cursor;
            }
        }
    }

    if !contacted {
        return Err(DiscoveryError::Controller(
            "本机代理控制器未响应或认证失败".into(),
        ));
    }
    Ok(state)
}

/// Zero-Leak Handover action: disable or re-enable Clash/Mihomo TUN cleanly via local API.
pub async fn set_clash_tun_enabled<E: Into<ControllerEndpoint>>(
    endpoint: E,
    secret: Option<&str>,
    enabled: bool,
) -> Result<(), DiscoveryError> {
    let ep = endpoint.into();
    let body = format!(r#"{{"tun":{{"enable":{enabled}}}}}"#);
    let (status, _) = controller_http(&ep, "PATCH", "/configs", secret, Some(&body)).await?;
    if !(200..300).contains(&status) {
        return Err(DiscoveryError::Controller(format!(
            "代理控制器拒绝修改 TUN 状态 (HTTP {status})"
        )));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn restricts_unix_controller_endpoints_to_safe_proxy_sockets() {
        assert!(parse_controller_endpoint(
            "unix:///var/run/clash-verge-service/users/501/verge-mihomo.sock"
        )
        .is_ok());
        // Reject world-writable /tmp spoofing, NetGuard own daemon sockets, and arbitrary system sockets
        assert!(parse_controller_endpoint("unix:///tmp/verge-mihomo.sock").is_err());
        assert!(parse_controller_endpoint("unix:///var/run/netguard/admin.sock").is_err());
        assert!(parse_controller_endpoint("unix:///var/run/docker.sock").is_err());
        assert!(parse_controller_endpoint("unix:///var/run/../tmp/verge.sock").is_err());
    }
}
