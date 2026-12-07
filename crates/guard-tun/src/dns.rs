use crate::socks5::{connect, Socks5Config, Socks5Target};
use crate::TunError;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch, RwLock as AsyncRwLock};
use tokio::task::{AbortHandle, JoinSet};

const MAX_CACHE_ENTRIES: usize = 4096;
const ENTRY_TTL: Duration = Duration::from_secs(300);
const MAX_DNS_PACKET_CACHE: usize = 2048;
const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(120);

/// Bounded IPv4 -> Domain reverse lookup cache populated by the unified DNS proxy so that
/// `guard-tun` can forward SOCKS5 TCP connections using `ATYP=0x03` (domain name).
#[derive(Debug, Default, Clone)]
pub struct DnsReverseMap {
    inner: Arc<RwLock<HashMap<Ipv4Addr, (String, Instant)>>>,
}

impl DnsReverseMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, ip: Ipv4Addr, domain: String) {
        if let Ok(mut guard) = self.inner.write() {
            if guard.len() >= MAX_CACHE_ENTRIES {
                let now = Instant::now();
                guard.retain(|_, (_, exp)| *exp > now);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(ip, (domain, Instant::now() + ENTRY_TTL));
        }
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        let guard = self.inner.read().ok()?;
        let (name, exp) = guard.get(&ip)?;
        if *exp > Instant::now() {
            Some(name.clone())
        } else {
            None
        }
    }
}

type DnsPacketCacheMap = HashMap<(String, u16), (Vec<u8>, Instant)>;

/// 内存级 DNS 报文响应缓存（重写前 2 字节 Transaction ID 复用），消除同一域名重复跨洋 TCP 查询延迟。
#[derive(Debug, Default, Clone)]
pub struct DnsResponseCache {
    inner: Arc<RwLock<DnsPacketCacheMap>>,
}

impl DnsResponseCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, qname_lower: &str, qtype: u16, tx_id: [u8; 2]) -> Option<Vec<u8>> {
        let guard = self.inner.read().ok()?;
        let (cached, exp) = guard.get(&(qname_lower.to_string(), qtype))?;
        if *exp <= Instant::now() || cached.len() < 12 {
            return None;
        }
        let mut out = cached.clone();
        out[0] = tx_id[0];
        out[1] = tx_id[1];
        Some(out)
    }

    pub fn put(&self, qname_lower: String, qtype: u16, resp: &[u8]) {
        if resp.len() < 12 {
            return;
        }
        // 仅缓存 RCODE == 0 (NOERROR) 的标准响应。
        if (resp[3] & 0x0f) != 0 {
            return;
        }
        if let Ok(mut guard) = self.inner.write() {
            if guard.len() >= MAX_DNS_PACKET_CACHE {
                let now = Instant::now();
                guard.retain(|_, (_, exp)| *exp > now);
                if guard.len() >= MAX_DNS_PACKET_CACHE {
                    guard.clear();
                }
            }
            guard.insert(
                (qname_lower, qtype),
                (resp.to_vec(), Instant::now() + DEFAULT_DNS_CACHE_TTL),
            );
        }
    }
}

/// 解析首条 DNS Question 的 `(小写域名, QTYPE, QCLASS, Question结束偏移)`。
pub fn parse_first_question(packet: &[u8]) -> Option<(String, u16, u16, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, offset) = decode_dns_name(packet, 12, 0)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    Some((qname.to_ascii_lowercase(), qtype, qclass, offset + 4))
}

/// 在严格阻断 IPv6 模式下，对 `AAAA` (QTYPE=28) 查询立即在本地合成标准 RFC 4074 空 `NOERROR` 响应，
/// 省去一半无效跨洋 DNS 查询并防止浏览器/应用尝试连接被 WFP 阻断的 IPv6 地址。
pub fn synthesize_empty_aaaa_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount != 1 {
        return None;
    }
    let (_, qtype, qclass, q_end) = parse_first_question(query)?;
    if qtype != 28 || qclass != 1 {
        return None;
    }
    let mut resp = Vec::with_capacity(q_end);
    resp.push(query[0]);
    resp.push(query[1]);
    // QR=1, Opcode=原样保留, AA=0, TC=0, RD=原样保留
    resp.push(0x80 | (query[2] & 0x79));
    // RA=1, Z=0, RCODE=0 (NOERROR)
    resp.push(0x80);
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    resp.extend_from_slice(&query[12..q_end]);
    Some(resp)
}

/// Parse first question QNAME and any IPv4 `A` record answers from a DNS wire message.
pub fn parse_dns_a_answers(packet: &[u8]) -> Option<(String, Vec<Ipv4Addr>)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    if qdcount == 0 {
        return None;
    }

    let (qname, mut offset) = decode_dns_name(packet, 12, 0)?;
    if offset + 4 > packet.len() {
        return None;
    }
    offset += 4; // QTYPE + QCLASS

    // Skip any additional questions.
    for _ in 1..qdcount {
        let (_, next) = decode_dns_name(packet, offset, 0)?;
        if next + 4 > packet.len() {
            return None;
        }
        offset = next + 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(packet, offset, 0)?;
        if next + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            ));
        }
        offset = rdata_end;
    }

    Some((qname, ips))
}

fn decode_dns_name(packet: &[u8], mut offset: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 16 || offset >= packet.len() {
        return None;
    }
    let mut labels = Vec::new();

    loop {
        if offset >= packet.len() {
            return None;
        }
        let len = packet[offset];
        if len == 0 {
            return Some((labels.join("."), offset + 1));
        }
        if (len & 0b1100_0000) == 0b1100_0000 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3f, packet[offset + 1]]));
            let (suffix, _) = decode_dns_name(packet, ptr, depth + 1)?;
            if !suffix.is_empty() {
                labels.push(suffix);
            }
            return Some((labels.join("."), offset + 2));
        }
        let label_len = usize::from(len);
        let start = offset + 1;
        let end = start + label_len;
        if end > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[start..end]).ok()?;
        labels.push(label.to_string());
        offset = end;
    }
}

/// Forward a raw DNS query over TCP through the authenticated loopback SOCKS5 proxy
/// (works identically even for TCP-only proxy engines with zero UDP support!).
pub async fn forward_dns_over_socks5(
    socks: &Socks5Config,
    upstream_dns: (Ipv4Addr, u16),
    query: &[u8],
    reverse_map: Option<&DnsReverseMap>,
) -> Result<Vec<u8>, TunError> {
    if query.len() < 12 || query.len() > 4096 {
        return Err(TunError::Dns("DNS 查询长度非法".into()));
    }
    let mut stream = tokio::time::timeout(
        Duration::from_secs(4),
        connect(socks, &Socks5Target::Ipv4(upstream_dns.0, upstream_dns.1)),
    )
    .await
    .map_err(|_| TunError::Dns("经代理连接上游 DNS 超时".into()))??;

    let len_prefix = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_prefix).await?;
    stream.write_all(query).await?;

    let mut resp_len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut resp_len_buf))
        .await
        .map_err(|_| TunError::Dns("等待上游 DNS 响应超时".into()))??;
    let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
    if !(12..=16384).contains(&resp_len) {
        return Err(TunError::Dns("上游 DNS 响应长度非法".into()));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut resp))
        .await
        .map_err(|_| TunError::Dns("读取上游 DNS 响应超时".into()))??;

    if let Some(map) = reverse_map {
        if let Some((qname, ips)) = parse_dns_a_answers(&resp) {
            for ip in ips {
                map.insert(ip, qname.clone());
            }
        }
    }
    Ok(resp)
}

/// 统一智能 DNS 解析入口：AAAA 本地快速空应答 -> 内存 TTL 缓存命中 -> 150ms 错峰双上游竞速查询。
pub async fn resolve_dns_query_smart(
    socks: &Socks5Config,
    upstreams: &[(Ipv4Addr, u16)],
    query: &[u8],
    reverse_map: Option<&DnsReverseMap>,
    cache: &DnsResponseCache,
) -> Result<Vec<u8>, TunError> {
    if query.len() < 12 || query.len() > 4096 {
        return Err(TunError::Dns("DNS 查询长度非法".into()));
    }
    if let Some(empty_aaaa) = synthesize_empty_aaaa_response(query) {
        return Ok(empty_aaaa);
    }

    let qinfo = parse_first_question(query);
    if let Some((ref qname, qtype, 1, _)) = qinfo {
        if let Some(hit) = cache.get(qname, qtype, [query[0], query[1]]) {
            if let Some(map) = reverse_map {
                if let Some((name, ips)) = parse_dns_a_answers(&hit) {
                    for ip in ips {
                        map.insert(ip, name.clone());
                    }
                }
            }
            return Ok(hit);
        }
    }

    let resp = match upstreams {
        [] => return Err(TunError::Dns("未配置上游 DNS 服务器".into())),
        [only] => forward_dns_over_socks5(socks, *only, query, reverse_map).await?,
        [first, second, ..] => {
            // Happy Eyeballs 错峰竞速：首选上游 150ms 未返回时自动并发拉起备用上游，谁先成功用谁。
            let f1 = forward_dns_over_socks5(socks, *first, query, reverse_map);
            tokio::pin!(f1);
            tokio::select! {
                r1 = &mut f1 => match r1 {
                    Ok(v) => v,
                    Err(_) => forward_dns_over_socks5(socks, *second, query, reverse_map).await?,
                },
                _ = tokio::time::sleep(Duration::from_millis(150)) => {
                    let f2 = forward_dns_over_socks5(socks, *second, query, reverse_map);
                    tokio::pin!(f2);
                    tokio::select! {
                        r1 = &mut f1 => match r1 {
                            Ok(v) => v,
                            Err(_) => f2.await?,
                        },
                        r2 = &mut f2 => match r2 {
                            Ok(v) => v,
                            Err(_) => f1.await?,
                        },
                    }
                }
            }
        }
    };

    if let Some((qname, qtype, 1, _)) = qinfo {
        cache.put(qname, qtype, &resp);
    }
    Ok(resp)
}

pub struct DnsProxyHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    udp_abort: AbortHandle,
    tcp_abort: AbortHandle,
    active_listeners: Arc<(Mutex<usize>, Condvar)>,
}

struct ListenerDropGuard {
    active_listeners: Arc<(Mutex<usize>, Condvar)>,
    remaining: Arc<AtomicUsize>,
}

impl Drop for ListenerDropGuard {
    fn drop(&mut self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            let (lock, cvar) = &*self.active_listeners;
            if let Ok(mut guard) = lock.lock() {
                *guard = 0;
                cvar.notify_all();
            }
        }
    }
}

impl DnsProxyHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.udp_abort.abort();
        self.tcp_abort.abort();

        // 若调用方不在单线程 Tokio 执行器内部，同步等待 UDP/TCP 监听器及 JoinSet 子任务彻底析构释放端口。
        let in_current_thread_rt = tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread);
        if !in_current_thread_rt {
            let (lock, cvar) = &*self.active_listeners;
            if let Ok(mut guard) = lock.lock() {
                let deadline = Instant::now() + Duration::from_millis(500);
                while *guard > 0 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match cvar.wait_timeout(guard, rem) {
                        Ok((g, _)) => guard = g,
                        Err(_) => break,
                    }
                }
            }
        }
    }

    pub async fn shutdown_async(&self) {
        let _ = self.shutdown_tx.send(true);
        self.udp_abort.abort();
        self.tcp_abort.abort();
        for _ in 0..50 {
            if self
                .active_listeners
                .0
                .lock()
                .map(|g| *g == 0)
                .unwrap_or(true)
            {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

impl Drop for DnsProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.udp_abort.abort();
        self.tcp_abort.abort();
    }
}

/// Start unified loopback UDP + TCP DNS server forwarding all queries through `socks_cfg`.
pub async fn spawn_dns_proxy(
    listen_addr: SocketAddr,
    socks_cfg: Arc<AsyncRwLock<Socks5Config>>,
    upstream_dns: Vec<(Ipv4Addr, u16)>,
    reverse_map: DnsReverseMap,
) -> Result<DnsProxyHandle, TunError> {
    if !listen_addr.ip().is_loopback() {
        return Err(TunError::Dns(
            "安全约束：DNS 监听地址必须绑定到回环地址 (127.0.0.0/8)".into(),
        ));
    }
    let udp = UdpSocket::bind(listen_addr).await?;
    let actual_addr = udp.local_addr()?;
    let tcp = TcpListener::bind(actual_addr).await?;
    let (shutdown_tx, mut shutdown_rx_udp) = watch::channel(false);
    let mut shutdown_rx_tcp = shutdown_tx.subscribe();
    let upstreams = Arc::new(if upstream_dns.is_empty() {
        vec![
            (Ipv4Addr::new(1, 1, 1, 1), 53),
            (Ipv4Addr::new(8, 8, 8, 8), 53),
        ]
    } else {
        upstream_dns
    });
    let cache = DnsResponseCache::new();
    let active_listeners = Arc::new((Mutex::new(2usize), Condvar::new()));
    let remaining = Arc::new(AtomicUsize::new(2));

    // UDP server loop（通过 mpsc 发送回包，使 UdpSocket 由监听任务独占并在取消时立即 Drop 释放端口；子任务统一由 JoinSet 托管并在退出时自动 abort）
    let udp_abort = {
        let socks_cfg = Arc::clone(&socks_cfg);
        let upstreams = Arc::clone(&upstreams);
        let reverse_map = reverse_map.clone();
        let cache = cache.clone();
        let drop_guard = ListenerDropGuard {
            active_listeners: Arc::clone(&active_listeners),
            remaining: Arc::clone(&remaining),
        };
        tokio::spawn(async move {
            let _guard = drop_guard;
            let mut subtasks = JoinSet::new();
            let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(512);
            let mut buf = [0u8; 4096];
            loop {
                while subtasks.try_join_next().is_some() {}
                tokio::select! {
                    _ = shutdown_rx_udp.changed() => break,
                    Some((reply, peer)) = reply_rx.recv() => {
                        let _ = udp.send_to(&reply, peer).await;
                    }
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { break };
                        let query = buf[..n].to_vec();
                        let reply_tx = reply_tx.clone();
                        let socks_cfg = Arc::clone(&socks_cfg);
                        let upstreams = Arc::clone(&upstreams);
                        let reverse_map = reverse_map.clone();
                        let cache = cache.clone();
                        subtasks.spawn(async move {
                            let cfg = socks_cfg.read().await.clone();
                            if let Ok(reply) = resolve_dns_query_smart(
                                &cfg,
                                &upstreams,
                                &query,
                                Some(&reverse_map),
                                &cache,
                            )
                            .await
                            {
                                let _ = reply_tx.send((reply, peer)).await;
                            }
                        });
                    }
                }
            }
            subtasks.abort_all();
        })
        .abort_handle()
    };

    // TCP server loop（TcpListener 由监听任务独占，子连接任务全部由 JoinSet 托管）
    let tcp_abort = {
        let drop_guard = ListenerDropGuard {
            active_listeners: Arc::clone(&active_listeners),
            remaining: Arc::clone(&remaining),
        };
        tokio::spawn(async move {
            let _guard = drop_guard;
            let mut subtasks = JoinSet::new();
            loop {
                while subtasks.try_join_next().is_some() {}
                tokio::select! {
                    _ = shutdown_rx_tcp.changed() => break,
                    res = tcp.accept() => {
                        let Ok((mut conn, _)) = res else { break };
                        let socks_cfg = Arc::clone(&socks_cfg);
                        let upstreams = Arc::clone(&upstreams);
                        let reverse_map = reverse_map.clone();
                        let cache = cache.clone();
                        subtasks.spawn(async move {
                            let mut len_buf = [0u8; 2];
                            if conn.read_exact(&mut len_buf).await.is_err() {
                                return;
                            }
                            let qlen = usize::from(u16::from_be_bytes(len_buf));
                            if !(12..=4096).contains(&qlen) {
                                return;
                            }
                            let mut query = vec![0u8; qlen];
                            if conn.read_exact(&mut query).await.is_err() {
                                return;
                            }
                            let cfg = socks_cfg.read().await.clone();
                            if let Ok(reply) = resolve_dns_query_smart(
                                &cfg,
                                &upstreams,
                                &query,
                                Some(&reverse_map),
                                &cache,
                            )
                            .await
                            {
                                let rlen = (reply.len() as u16).to_be_bytes();
                                let _ = conn.write_all(&rlen).await;
                                let _ = conn.write_all(&reply).await;
                            }
                        });
                    }
                }
            }
            subtasks.abort_all();
        })
        .abort_handle()
    };

    Ok(DnsProxyHandle {
        local_addr: actual_addr,
        shutdown_tx,
        udp_abort,
        tcp_abort,
        active_listeners,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_fast_empty_noerror_for_aaaa_queries() {
        let aaaa_query: Vec<u8> = vec![
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // hdr
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, // google.com
            0x00, 0x1c, 0x00, 0x01, // QTYPE=28 (AAAA), QCLASS=1 (IN)
        ];
        let resp = synthesize_empty_aaaa_response(&aaaa_query).expect("must synthesize AAAA");
        assert_eq!(&resp[0..2], &[0xab, 0xcd]);
        assert_eq!(resp[2] & 0x80, 0x80); // QR=1
        assert_eq!(resp[3] & 0x0f, 0); // RCODE=NOERROR
        assert_eq!(&resp[6..8], &[0, 0]); // ANCOUNT=0

        // Standard A query (QTYPE=1) must NOT be intercepted as empty AAAA.
        let mut a_query = aaaa_query.clone();
        let qtype_pos = a_query.len() - 4;
        a_query[qtype_pos + 1] = 0x01;
        assert!(synthesize_empty_aaaa_response(&a_query).is_none());
    }

    #[test]
    fn caches_and_rewrites_transaction_id_on_hit() {
        let cache = DnsResponseCache::new();
        let fake_resp = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        cache.put("claude.ai".into(), 1, &fake_resp);
        let hit = cache.get("claude.ai", 1, [0x99, 0x88]).unwrap();
        assert_eq!(&hit[0..2], &[0x99, 0x88]);
        assert_eq!(&hit[2..], &fake_resp[2..]);
    }

    #[tokio::test]
    async fn shutdown_cancels_subtasks_and_releases_listeners_for_rebind() {
        // 创建一个只接收连接但不回包的慢 SOCKS5 模拟端，制造阻塞中的 DNS 子任务。
        let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bh_addr = blackhole.local_addr().unwrap();
        let _bh_accept = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((conn, _)) = blackhole.accept().await {
                held.push(conn);
            }
        });

        let socks = Arc::new(AsyncRwLock::new(Socks5Config {
            addr: bh_addr,
            auth: None,
        }));
        let handle = spawn_dns_proxy(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&socks),
            vec![(Ipv4Addr::new(1, 1, 1, 1), 53)],
            DnsReverseMap::new(),
        )
        .await
        .expect("spawn dns proxy");
        let bound_addr = handle.local_addr;

        // 发送一条标准 A 查询触发挂起的 UDP 子任务与一条挂起的半包 TCP 连接。
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a_query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        client_udp.send_to(&a_query, bound_addr).await.unwrap();
        let _stalled_tcp = tokio::net::TcpStream::connect(bound_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 关闭 DNS 代理后，同一回环端口必须立即可被重新绑定（UDP + TCP 均已释放）。
        handle.shutdown_async().await;
        let rebound = spawn_dns_proxy(bound_addr, socks, vec![], DnsReverseMap::new())
            .await
            .expect("must immediately rebind same UDP/TCP port after shutdown");
        rebound.shutdown_async().await;
    }
}
