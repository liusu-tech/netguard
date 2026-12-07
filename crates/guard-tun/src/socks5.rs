use crate::TunError;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Target {
    Ipv4(Ipv4Addr, u16),
    Domain(String, u16),
}

#[derive(Clone)]
pub struct Socks5Config {
    pub addr: SocketAddr,
    pub auth: Option<(String, String)>,
}

impl std::fmt::Debug for Socks5Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Config")
            .field("addr", &self.addr)
            .field("has_auth", &self.auth.is_some())
            .finish()
    }
}

/// Establish an RFC 1928 / RFC 1929 authenticated TCP tunnel through a local SOCKS5 proxy.
pub async fn connect(cfg: &Socks5Config, target: &Socks5Target) -> Result<TcpStream, TunError> {
    let mut stream = TcpStream::connect(cfg.addr)
        .await
        .map_err(|e| TunError::Socks5(format!("无法连接本地 SOCKS5 {}: {e}", cfg.addr)))?;
    let _ = stream.set_nodelay(true);

    // 1. Greeting
    let methods: &[u8] = if cfg.auth.is_some() {
        &[0x05, 0x01, 0x02] // username/password only
    } else {
        &[0x05, 0x01, 0x00] // no auth
    };
    stream.write_all(methods).await?;

    let mut greeting_resp = [0u8; 2];
    stream.read_exact(&mut greeting_resp).await?;
    if greeting_resp[0] != 0x05 {
        return Err(TunError::Socks5("非 SOCKS5 协议响应".into()));
    }
    match greeting_resp[1] {
        0x00 if cfg.auth.is_none() => {}
        0x02 => {
            let Some((user, pass)) = &cfg.auth else {
                return Err(TunError::Socks5("代理要求鉴权但未提供凭据".into()));
            };
            let ubytes = user.as_bytes();
            let pbytes = pass.as_bytes();
            if ubytes.len() > 255 || pbytes.len() > 255 {
                return Err(TunError::Socks5("SOCKS5 凭据长度超限".into()));
            }
            let mut auth_req = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
            auth_req.push(0x01);
            auth_req.push(ubytes.len() as u8);
            auth_req.extend_from_slice(ubytes);
            auth_req.push(pbytes.len() as u8);
            auth_req.extend_from_slice(pbytes);
            stream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(TunError::Socks5("SOCKS5 用户名/密码鉴权被拒绝".into()));
            }
        }
        code => {
            return Err(TunError::Socks5(format!(
                "SOCKS5 鉴权方法协商失败: 0x{code:02x}"
            )));
        }
    }

    // 2. CONNECT request
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    match target {
        Socks5Target::Ipv4(ip, port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        Socks5Target::Domain(domain, port) => {
            let dbytes = domain.as_bytes();
            if dbytes.is_empty() || dbytes.len() > 255 {
                return Err(TunError::Socks5("目标域名长度无效".into()));
            }
            req.push(0x03);
            req.push(dbytes.len() as u8);
            req.extend_from_slice(dbytes);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    // 3. CONNECT reply
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(TunError::Socks5(format!(
            "SOCKS5 CONNECT 被拒绝 (REP=0x{:02x})",
            hdr[1]
        )));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(TunError::Socks5(format!("未知的 SOCKS5 ATYP: {other}")));
        }
    }

    Ok(stream)
}

/// Probe proxy reachability through the local SOCKS5 port and return latency in ms.
pub async fn probe_socks5(
    cfg: &Socks5Config,
    target: &Socks5Target,
    timeout: Duration,
) -> Result<u32, TunError> {
    let started = Instant::now();
    tokio::time::timeout(timeout, connect(cfg, target))
        .await
        .map_err(|_| TunError::Socks5("代理连通性探测超时".into()))??;
    Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}
