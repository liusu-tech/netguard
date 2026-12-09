use crate::dns::{resolve_dns_query_smart, DnsResponseCache, DnsReverseMap};
use crate::socks5::{connect, Socks5Config, Socks5Target};
use guard_protocol::{ConnectionAction, ConnectionState, ConnectionsSnapshot, LiveConnection};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify, RwLock};
use tokio::task::{AbortHandle, JoinSet};
use tracing::debug;

pub const TUN_MTU: usize = 1400;
/// 每个透明代理 TCP 会话的收发滑动窗口缓冲区（256 KiB），保障跨洋高延迟链路的满速吞吐。
const TCP_SOCKET_BUF_BYTES: usize = 262_144;
/// 单个 TCP 流在 smoltcp 与 SOCKS5 协程之间的异步块队列深度。
const STREAM_CHANNEL_CAPACITY: usize = 512;

pub struct QueueDevice {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

impl QueueDevice {
    pub fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

impl Default for QueueDevice {
    fn default() -> Self {
        Self::new()
    }
}

pub struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

pub struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = TUN_MTU;
        caps
    }
}

pub struct ConnCounters {
    pub download_bytes: AtomicU64,
    pub upload_bytes: AtomicU64,
    pub force_close: AtomicBool,
    pub close_notify: Notify,
}

struct TrackedConn {
    id: String,
    host: String,
    process: String,
    pid: Option<u32>,
    protocol: String,
    rule: String,
    outbound_kind: ConnectionAction,
    state: ConnectionState,
    counters: Arc<ConnCounters>,
    prev_download: u64,
    prev_upload: u64,
    started_at_unix: u64,
    started_inst: Instant,
    closed_duration_secs: Option<u64>,
}

pub struct ConnectionRegistry {
    next_id: u64,
    last_sampled: Instant,
    entries: HashMap<String, TrackedConn>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            last_sampled: Instant::now(),
            entries: HashMap::new(),
        }
    }

    pub fn register(
        &mut self,
        host: String,
        process: String,
        pid: Option<u32>,
        protocol: &str,
        rule: &str,
        outbound_kind: ConnectionAction,
    ) -> (String, Arc<ConnCounters>) {
        let id = format!("ng-conn-{}", self.next_id);
        self.next_id += 1;
        let counters = Arc::new(ConnCounters {
            download_bytes: AtomicU64::new(0),
            upload_bytes: AtomicU64::new(0),
            force_close: AtomicBool::new(false),
            close_notify: Notify::new(),
        });
        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.entries.insert(
            id.clone(),
            TrackedConn {
                id: id.clone(),
                host,
                process,
                pid,
                protocol: protocol.to_string(),
                rule: rule.to_string(),
                outbound_kind,
                state: ConnectionState::Active,
                counters: Arc::clone(&counters),
                prev_download: 0,
                prev_upload: 0,
                started_at_unix,
                started_inst: Instant::now(),
                closed_duration_secs: None,
            },
        );
        self.prune_closed();
        (id, counters)
    }

    pub fn mark_closed(&mut self, id: &str) {
        if let Some(entry) = self.entries.get_mut(id) {
            if entry.state == ConnectionState::Active {
                entry.state = ConnectionState::Closed;
                entry.closed_duration_secs = Some(entry.started_inst.elapsed().as_secs());
            }
        }
        self.prune_closed();
    }

    pub fn update_host(&mut self, id: &str, new_host: String) {
        if let Some(entry) = self.entries.get_mut(id) {
            entry.host = new_host;
        }
    }

    fn prune_closed(&mut self) {
        let closed_ids: Vec<(String, u64)> = self
            .entries
            .values()
            .filter(|e| e.state != ConnectionState::Active)
            .map(|e| (e.id.clone(), e.started_at_unix))
            .collect();
        if closed_ids.len() > 200 {
            let mut sorted = closed_ids;
            sorted.sort_by_key(|(_, ts)| *ts);
            let excess = sorted.len() - 200;
            for (id, _) in sorted.into_iter().take(excess) {
                self.entries.remove(&id);
            }
        }
    }

    pub fn close_one(&mut self, id: &str) {
        if let Some(entry) = self.entries.get_mut(id) {
            entry.counters.force_close.store(true, Ordering::Relaxed);
            entry.counters.close_notify.notify_waiters();
            entry.state = ConnectionState::Closed;
            entry.closed_duration_secs = Some(entry.started_inst.elapsed().as_secs());
        }
    }

    pub fn close_all(&mut self) {
        for entry in self.entries.values_mut() {
            if entry.state == ConnectionState::Active {
                entry.counters.force_close.store(true, Ordering::Relaxed);
                entry.counters.close_notify.notify_waiters();
                entry.state = ConnectionState::Closed;
                entry.closed_duration_secs = Some(entry.started_inst.elapsed().as_secs());
            }
        }
    }

    pub fn snapshot(&mut self) -> ConnectionsSnapshot {
        let elapsed_secs = self.last_sampled.elapsed().as_secs_f64().max(0.25);
        self.last_sampled = Instant::now();

        let mut total_download_bps = 0u64;
        let mut total_upload_bps = 0u64;
        let mut active_count = 0usize;
        let mut closed_count = 0usize;
        let mut blocked_count = 0usize;
        let mut connections = Vec::with_capacity(self.entries.len());

        for entry in self.entries.values_mut() {
            let dl = entry.counters.download_bytes.load(Ordering::Relaxed);
            let ul = entry.counters.upload_bytes.load(Ordering::Relaxed);
            let dl_bps = if entry.state == ConnectionState::Active {
                ((dl.saturating_sub(entry.prev_download)) as f64 / elapsed_secs) as u64
            } else {
                0
            };
            let ul_bps = if entry.state == ConnectionState::Active {
                ((ul.saturating_sub(entry.prev_upload)) as f64 / elapsed_secs) as u64
            } else {
                0
            };
            entry.prev_download = dl;
            entry.prev_upload = ul;

            match entry.state {
                ConnectionState::Active => {
                    active_count += 1;
                    total_download_bps = total_download_bps.saturating_add(dl_bps);
                    total_upload_bps = total_upload_bps.saturating_add(ul_bps);
                }
                ConnectionState::Closed => closed_count += 1,
                ConnectionState::Blocked => blocked_count += 1,
            }

            connections.push(LiveConnection {
                id: entry.id.clone(),
                host: entry.host.clone(),
                process: entry.process.clone(),
                pid: entry.pid,
                protocol: entry.protocol.clone(),
                rule: entry.rule.clone(),
                outbound: String::new(),
                outbound_kind: entry.outbound_kind,
                state: entry.state,
                download_bps: dl_bps,
                upload_bps: ul_bps,
                download_bytes: dl,
                upload_bytes: ul,
                started_at_unix: entry.started_at_unix,
                duration_secs: entry
                    .closed_duration_secs
                    .unwrap_or_else(|| entry.started_inst.elapsed().as_secs()),
            });
        }

        connections.sort_by(|a, b| {
            (b.download_bps + b.upload_bps)
                .cmp(&(a.download_bps + a.upload_bps))
                .then_with(|| {
                    (b.download_bytes + b.upload_bytes).cmp(&(a.download_bytes + a.upload_bytes))
                })
        });

        ConnectionsSnapshot {
            total_download_bps,
            total_upload_bps,
            active_count,
            closed_count,
            blocked_count,
            connections,
        }
    }
}

impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ActiveStream {
    pub conn_id: String,
    pub counters: Arc<ConnCounters>,
    pub to_remote: mpsc::Sender<Vec<u8>>,
    pub from_remote: mpsc::Receiver<Vec<u8>>,
    pub pending_write: Vec<u8>,
    pub remote_closed: bool,
    pub local_closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpTuple {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

pub fn parse_ipv4_tcp_tuple(pkt: &[u8]) -> Option<(TcpTuple, u8)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let flags = pkt[ihl + 13];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some((
        TcpTuple {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        flags,
    ))
}

pub fn parse_ipv4_tcp_syn(pkt: &[u8]) -> Option<TcpTuple> {
    let (tuple, flags) = parse_ipv4_tcp_tuple(pkt)?;
    let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    is_syn.then_some(tuple)
}

pub fn parse_ipv4_udp(pkt: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, Vec<u8>)> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]));
    if udp_len < 8 || pkt.len() < ihl + udp_len {
        return None;
    }
    Some((
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        pkt[ihl + 8..ihl + udp_len].to_vec(),
    ))
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_ipv4_udp_reply(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + usize::from(udp_len));
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let mut udp_csum = internet_checksum(&pseudo);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

/// 构造 RFC 792 IPv4 ICMP Port Unreachable (Type 3, Code 3) 响应包。
/// 用于非 DNS 的 UDP 流量（如 Chrome/Edge 的 UDP 443 QUIC），使客户端 0 毫秒立即回退至 TCP HTTPS，杜绝黑洞卡顿。
pub fn build_ipv4_icmp_port_unreachable(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 28 || (orig_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(orig_pkt[0] & 0x0f) * 4;
    if ihl < 20 || orig_pkt.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(orig_pkt[12], orig_pkt[13], orig_pkt[14], orig_pkt[15]);
    let dst_ip = Ipv4Addr::new(orig_pkt[16], orig_pkt[17], orig_pkt[18], orig_pkt[19]);
    // 忽略多播与广播包，避免产生 ICMP 广播风暴。
    if dst_ip.is_multicast() || dst_ip.is_broadcast() || dst_ip.octets()[3] == 255 {
        return None;
    }

    let quoted = &orig_pkt[..ihl + 8];
    let icmp_len = 8 + quoted.len();
    let total_len = (20 + icmp_len) as u16;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&dst_ip.octets());
    pkt[16..20].copy_from_slice(&src_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20] = 3; // Destination Unreachable
    pkt[21] = 3; // Port Unreachable
    pkt[28..].copy_from_slice(quoted);
    let icmp_csum = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

/// 构造 RFC 793 标准 IPv4 TCP RST 响应包。
/// 用于开启隔离瞬间浏览器/桌面应用在历史 ESTABLISHED 长连接上发来的非 SYN 孤儿报文（如 PSH+ACK），
/// 让客户端在 0.1ms 内立即重置死连接并建立新连接，彻底消除 30~60 秒超时假死。
pub fn build_ipv4_tcp_rst(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 40 || (orig_pkt[0] >> 4) != 4 || orig_pkt[9] != 6 {
        return None;
    }
    let ihl = usize::from(orig_pkt[0] & 0x0f) * 4;
    if ihl < 20 || orig_pkt.len() < ihl + 20 {
        return None;
    }
    let flags = orig_pkt[ihl + 13];
    // RFC 793：绝不对已带 RST 标志的报文回复 RST。
    if (flags & 0x04) != 0 {
        return None;
    }
    let src_ip = Ipv4Addr::new(orig_pkt[12], orig_pkt[13], orig_pkt[14], orig_pkt[15]);
    let dst_ip = Ipv4Addr::new(orig_pkt[16], orig_pkt[17], orig_pkt[18], orig_pkt[19]);
    let src_port = u16::from_be_bytes([orig_pkt[ihl], orig_pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([orig_pkt[ihl + 2], orig_pkt[ihl + 3]]);
    let seq = u32::from_be_bytes([
        orig_pkt[ihl + 4],
        orig_pkt[ihl + 5],
        orig_pkt[ihl + 6],
        orig_pkt[ihl + 7],
    ]);
    let ack = u32::from_be_bytes([
        orig_pkt[ihl + 8],
        orig_pkt[ihl + 9],
        orig_pkt[ihl + 10],
        orig_pkt[ihl + 11],
    ]);
    let data_offset = usize::from(orig_pkt[ihl + 12] >> 4) * 4;
    let ip_total_len =
        usize::from(u16::from_be_bytes([orig_pkt[2], orig_pkt[3]])).min(orig_pkt.len());
    let payload_len = ip_total_len.saturating_sub(ihl.saturating_add(data_offset.max(20))) as u32;
    let syn_fin = u32::from((flags & 0x02) != 0) + u32::from((flags & 0x01) != 0);
    let seg_len = payload_len.wrapping_add(syn_fin);

    let (rst_seq, rst_ack, rst_flags) = if (flags & 0x10) != 0 {
        (ack, 0u32, 0x04u8) // RST
    } else {
        (0u32, seq.wrapping_add(seg_len.max(1)), 0x14u8) // RST | ACK
    };

    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&dst_ip.octets());
    pkt[16..20].copy_from_slice(&src_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&dst_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&src_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&rst_seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&rst_ack.to_be_bytes());
    pkt[32] = 5 << 4; // 20-byte TCP header
    pkt[33] = rst_flags;

    let mut pseudo = Vec::with_capacity(32);
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&20u16.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..40]);
    let tcp_csum = internet_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    Some(pkt)
}

/// 判断目标 IPv4 是否属于虚拟 Fake-IP（覆盖 FlClash / Clash Verge `198.18.0.0/16`、NetGuard Mihomo `198.19.0.0/17`、Sing-Box / Hiddify `172.19.0.0/16`）。
pub fn is_synthetic_fake_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 198 && (o[1] == 18 || (o[1] == 19 && o[2] < 128))) || (o[0] == 172 && o[1] == 19)
}

fn is_valid_sniffed_hostname(raw: &str) -> bool {
    let s = raw.trim().trim_end_matches('.');
    if s.len() < 3 || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// 从 TCP 首包载荷中纯安全（零 unsafe）嗅探提取 TLS ClientHello SNI 或 HTTP Host 域名。
/// 用于当浏览器持有 FlClash / Clash 历史缓存的 `198.18.x.x` Fake-IP 或裸 IP 发起连接时，无损还原真实目标域名！
pub fn sniff_domain_from_payload(data: &[u8]) -> Option<String> {
    if data.len() < 16 {
        return None;
    }
    // 1. TLS Handshake (ContentType = 0x16, MajorVersion = 0x03, HandshakeType = 0x01 ClientHello)
    if data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 {
        let rec_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
        // 兼容超过单个 TCP MSS 分片的超长后量子 ClientHello：在当前已到达字节边界内解析前部扩展即可提取 SNI。
        let avail_end = data.len().min(5usize.saturating_add(rec_len));
        if avail_end > 43 {
            let mut pos = 43usize; // 5 (record) + 4 (hs hdr) + 2 (ver) + 32 (random)
            if pos < avail_end {
                let sid_len = usize::from(data[pos]);
                pos += 1 + sid_len;
                if pos + 2 <= avail_end {
                    let cs_len = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
                    pos += 2 + cs_len;
                    if pos < avail_end {
                        let comp_len = usize::from(data[pos]);
                        pos += 1 + comp_len;
                        if pos + 2 <= avail_end {
                            let ext_total =
                                usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
                            pos += 2;
                            let ext_end = avail_end.min(pos.saturating_add(ext_total));
                            while pos + 4 <= ext_end {
                                let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
                                let ext_len =
                                    usize::from(u16::from_be_bytes([data[pos + 2], data[pos + 3]]));
                                pos += 4;
                                if ext_type == 0x0000 {
                                    // server_name extension
                                    let sni_end = ext_end.min(pos.saturating_add(ext_len));
                                    if pos + 2 <= sni_end {
                                        let mut sp = pos + 2; // skip server_name_list_length
                                        while sp + 3 <= sni_end {
                                            let name_type = data[sp];
                                            let name_len = usize::from(u16::from_be_bytes([
                                                data[sp + 1],
                                                data[sp + 2],
                                            ]));
                                            sp += 3;
                                            if sp + name_len <= sni_end {
                                                if name_type == 0 {
                                                    if let Ok(host) = std::str::from_utf8(
                                                        &data[sp..sp + name_len],
                                                    ) {
                                                        let clean = host
                                                            .trim()
                                                            .trim_end_matches('.')
                                                            .to_ascii_lowercase();
                                                        if is_valid_sniffed_hostname(&clean) {
                                                            return Some(clean);
                                                        }
                                                    }
                                                }
                                                sp += name_len;
                                            } else {
                                                break;
                                            }
                                        }
                                    }
                                    break;
                                }
                                pos = pos.saturating_add(ext_len);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. 明文 HTTP Host 请求头嗅探
    let head_slice = &data[..data.len().min(2048)];
    if head_slice.starts_with(b"GET ")
        || head_slice.starts_with(b"POST ")
        || head_slice.starts_with(b"HEAD ")
        || head_slice.starts_with(b"PUT ")
        || head_slice.starts_with(b"DELETE ")
        || head_slice.starts_with(b"OPTIONS ")
        || head_slice.starts_with(b"PATCH ")
    {
        if let Ok(text) = std::str::from_utf8(head_slice) {
            for line in text.lines().skip(1).take(24) {
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("host") {
                        let raw_host = v.trim();
                        let host_only = raw_host
                            .rsplit_once(':')
                            .map(|(h, p)| {
                                if p.bytes().all(|b| b.is_ascii_digit()) {
                                    h
                                } else {
                                    raw_host
                                }
                            })
                            .unwrap_or(raw_host)
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if is_valid_sniffed_hostname(&host_only) {
                            return Some(host_only);
                        }
                    }
                }
            }
        }
    }
    None
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct TaskStoppedGuard(Arc<(StdMutex<bool>, Condvar)>);

impl Drop for TaskStoppedGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
    }
}

pub struct TunForwarderHandle {
    pub tun_name: String,
    pub shutdown_tx: watch::Sender<bool>,
    pub registry: Arc<StdMutex<ConnectionRegistry>>,
    task_abort: AbortHandle,
    stopped: Arc<(StdMutex<bool>, Condvar)>,
}

impl TunForwarderHandle {
    pub fn shutdown(&self) {
        self.close_all_connections();
        let _ = self.shutdown_tx.send(true);
        self.task_abort.abort();

        let in_current_thread_rt = tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread);
        if !in_current_thread_rt {
            let (lock, cvar) = &*self.stopped;
            if let Ok(mut done) = lock.lock() {
                let deadline = Instant::now() + Duration::from_millis(500);
                while !*done {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match cvar.wait_timeout(done, rem) {
                        Ok((g, _)) => done = g,
                        Err(_) => break,
                    }
                }
            }
        }
    }

    pub fn connections_snapshot(&self) -> ConnectionsSnapshot {
        self.registry
            .lock()
            .map(|mut reg| reg.snapshot())
            .unwrap_or_default()
    }

    pub fn close_connection(&self, id: &str) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.close_one(id);
        }
    }

    pub fn close_all_connections(&self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.close_all();
        }
    }
}

/// Cross-platform pure-Rust userspace IPv4 TUN-to-SOCKS5 forwarder over packet channels.
/// Used by Windows Wintun (`tun_windows`) and future macOS `utun` backends.
pub fn spawn_channel_tun_forwarder(
    tun_name: &str,
    mut rx_from_os: mpsc::Receiver<Vec<u8>>,
    tx_to_os: mpsc::Sender<Vec<u8>>,
    socks_cfg: Arc<RwLock<Socks5Config>>,
    upstream_dns: Vec<(Ipv4Addr, u16)>,
    reverse_map: DnsReverseMap,
) -> TunForwarderHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (dns_tx_reply, mut dns_rx_reply) = mpsc::channel::<Vec<u8>>(512);
    let wake_notify = Arc::new(Notify::new());
    let dns_cache = DnsResponseCache::new();
    let upstreams = Arc::new(if upstream_dns.is_empty() {
        vec![
            (Ipv4Addr::new(1, 1, 1, 1), 53),
            (Ipv4Addr::new(8, 8, 8, 8), 53),
        ]
    } else {
        upstream_dns
    });
    let registry = Arc::new(StdMutex::new(ConnectionRegistry::new()));
    let registry_task = Arc::clone(&registry);
    let stopped = Arc::new((StdMutex::new(false), Condvar::new()));
    let stopped_guard = TaskStoppedGuard(Arc::clone(&stopped));

    let task_abort = tokio::spawn(async move {
        let _stopped_guard = stopped_guard;
        let mut child_tasks = JoinSet::new();
        let start = Instant::now();
        let mut dev = QueueDevice::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::from_millis(0),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            // 将 smoltcp 接口地址配置为虚拟对端网关 (198.19.247.2/30 与 198.18.0.2/30)，与 OS 网卡本机 IP .1 严格配对。
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 19, 247, 2)),
                30,
            ));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 2)),
                30,
            ));
        });
        // smoltcp any_ip 规范要求默认路由 via_router 指向接口自身地址 (.2)，以激活全网段透明接管。
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 19, 247, 2));

        let mut sockets = SocketSet::new(vec![]);
        let mut streams: HashMap<SocketHandle, ActiveStream> = HashMap::new();
        let mut seen_tuples: HashMap<TcpTuple, SocketHandle> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            while child_tasks.try_join_next().is_some() {}
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = wake_notify.notified() => {}
                Some(dns_pkt) = dns_rx_reply.recv() => {
                    dev.tx.push_back(dns_pkt);
                }
                _ = tick.tick() => {}
                maybe_pkt = rx_from_os.recv() => {
                    let Some(first_pkt) = maybe_pkt else { break };
                    let mut batch = Vec::with_capacity(64);
                    batch.push(first_pkt);
                    while batch.len() < 128 {
                        match rx_from_os.try_recv() {
                            Ok(p) => batch.push(p),
                            Err(_) => break,
                        }
                    }
                    for pkt in batch {
                        if let Some((src_ip, src_port, dst_ip, dst_port, payload)) = parse_ipv4_udp(&pkt) {
                            if dst_port == 53 {
                                let socks_cfg = Arc::clone(&socks_cfg);
                                let upstreams = Arc::clone(&upstreams);
                                let reverse_map = reverse_map.clone();
                                let dns_cache = dns_cache.clone();
                                let dns_tx = dns_tx_reply.clone();
                                child_tasks.spawn(async move {
                                    let cfg = socks_cfg.read().await.clone();
                                    if let Ok(reply) = resolve_dns_query_smart(
                                        &cfg,
                                        &upstreams,
                                        &payload,
                                        Some(&reverse_map),
                                        &dns_cache,
                                    )
                                    .await
                                    {
                                        let wire = build_ipv4_udp_reply(dst_ip, 53, src_ip, src_port, &reply);
                                        let _ = dns_tx.send(wire).await;
                                    }
                                });
                            } else if let Some(icmp_unreach) = build_ipv4_icmp_port_unreachable(&pkt) {
                                // 对非 53 的 UDP（如 QUIC 443）瞬时回送 ICMP Port Unreachable，触发浏览器秒切 TCP。
                                dev.tx.push_back(icmp_unreach);
                            }
                            continue;
                        }

                        let mut is_new_syn = false;
                        if let Some((tuple, tcp_flags)) = parse_ipv4_tcp_tuple(&pkt) {
                            let is_pure_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
                            if !is_pure_syn && !seen_tuples.contains_key(&tuple) {
                                // 切换前残留的旧连接（PSH+ACK / ACK / FIN）：立即回送精确 TCP RST 触发客户端 0ms 重连！
                                if let Some(rst_pkt) = build_ipv4_tcp_rst(&pkt) {
                                    dev.tx.push_back(rst_pkt);
                                }
                                continue;
                            }
                            if is_pure_syn {
                                if let std::collections::hash_map::Entry::Vacant(entry) = seen_tuples.entry(tuple) {
                                    let mut sock = TcpSocket::new(
                                        SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]),
                                        SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]),
                                    );
                                    sock.set_nagle_enabled(false);
                                    let dst_addr = Ipv4Address::from_bytes(&tuple.dst_ip.octets());
                                    let ep = IpListenEndpoint {
                                        addr: Some(IpAddress::Ipv4(dst_addr)),
                                        port: tuple.dst_port,
                                    };
                                    if sock.listen(ep).is_ok() {
                                        is_new_syn = true;
                                        let handle = sockets.add(sock);
                                        let (to_remote_tx, mut to_remote_rx) = mpsc::channel::<Vec<u8>>(STREAM_CHANNEL_CAPACITY);
                                        let (from_remote_tx, from_remote_rx) = mpsc::channel::<Vec<u8>>(STREAM_CHANNEL_CAPACITY);
                                        let is_fake_ip = is_synthetic_fake_ipv4(tuple.dst_ip);
                                        let is_gateway_tcp_dns = tuple.dst_port == 53
                                            && (tuple.dst_ip == Ipv4Addr::new(198, 19, 247, 2)
                                                || is_fake_ip);
                                        let initial_target = if is_gateway_tcp_dns {
                                            Socks5Target::Ipv4(upstreams[0].0, upstreams[0].1)
                                        } else if !is_fake_ip {
                                            match reverse_map.lookup(tuple.dst_ip) {
                                                Some(domain) => Socks5Target::Domain(domain, tuple.dst_port),
                                                None => Socks5Target::Ipv4(tuple.dst_ip, tuple.dst_port),
                                            }
                                        } else {
                                            Socks5Target::Ipv4(tuple.dst_ip, tuple.dst_port)
                                        };
                                        let host_label = match &initial_target {
                                            Socks5Target::Domain(d, p) => format!("{d}:{p}"),
                                            Socks5Target::Ipv4(ip, p) => format!("{ip}:{p}"),
                                        };
                                        let (conn_id, counters) = registry_task
                                            .lock()
                                            .map(|mut reg| {
                                                reg.register(
                                                    host_label,
                                                    "TUN 客户端".into(),
                                                    None,
                                                    "TCP",
                                                    "TUN 强制代理 (ng0)",
                                                    ConnectionAction::Proxied,
                                                )
                                            })
                                            .unwrap_or_else(|_| {
                                                (
                                                    "ng-conn-0".into(),
                                                    Arc::new(ConnCounters {
                                                        download_bytes: AtomicU64::new(0),
                                                        upload_bytes: AtomicU64::new(0),
                                                        force_close: AtomicBool::new(false),
                                                        close_notify: Notify::new(),
                                                    }),
                                                )
                                            });
                                        let conn_id_for_sniff = conn_id.clone();
                                        let reg_for_sniff = Arc::clone(&registry_task);
                                        streams.insert(handle, ActiveStream {
                                            conn_id,
                                            counters: Arc::clone(&counters),
                                            to_remote: to_remote_tx,
                                            from_remote: from_remote_rx,
                                            pending_write: Vec::new(),
                                            remote_closed: false,
                                            local_closed: false,
                                        });
                                        entry.insert(handle);

                                        let socks_cfg = Arc::clone(&socks_cfg);
                                        let counters_up = Arc::clone(&counters);
                                        let counters_down = Arc::clone(&counters);
                                        let wake = Arc::clone(&wake_notify);
                                        child_tasks.spawn(async move {
                                            let mut target = initial_target;
                                            let mut first_payload: Option<Vec<u8>> = None;
                                            // 仅对虚拟 Fake-IP 执行连接前多段累积嗅探（兼容跨越 2~3 个 TCP 段的后量子 ClientHello）；
                                            // 真实公网 IP 与已命中 reverse_map 的域名 0ms 立即连接后端 SOCKS5，由后端引擎流式嗅探器处理。
                                            if is_fake_ip && !is_gateway_tcp_dns {
                                                let mut acc = Vec::with_capacity(2048);
                                                let deadline = Instant::now() + Duration::from_millis(300);
                                                while acc.len() < 4096 {
                                                    let rem = deadline.saturating_duration_since(Instant::now());
                                                    if rem.is_zero() {
                                                        break;
                                                    }
                                                    let Ok(Some(chunk)) = tokio::time::timeout(rem, to_remote_rx.recv()).await else {
                                                        break;
                                                    };
                                                    acc.extend_from_slice(&chunk);
                                                    if let Some(domain) = sniff_domain_from_payload(&acc) {
                                                        if let Ok(mut reg) = reg_for_sniff.lock() {
                                                            reg.update_host(
                                                                &conn_id_for_sniff,
                                                                format!("{domain}:{}", tuple.dst_port),
                                                            );
                                                        }
                                                        target = Socks5Target::Domain(domain, tuple.dst_port);
                                                        break;
                                                    }
                                                    // 若首包既非 TLS Handshake (0x16) 也非明文 HTTP 前缀，无需继续等待后续分片。
                                                    if !acc.is_empty() && acc[0] != 0x16 && !acc.starts_with(b"G") && !acc.starts_with(b"P") && !acc.starts_with(b"H") && !acc.starts_with(b"O") && !acc.starts_with(b"D") {
                                                        break;
                                                    }
                                                }
                                                if !acc.is_empty() {
                                                    first_payload = Some(acc);
                                                }
                                                if matches!(target, Socks5Target::Ipv4(..)) {
                                                    wake.notify_one();
                                                    return;
                                                }
                                            }

                                        let cfg = socks_cfg.read().await.clone();
                                        let Ok(stream) = connect(&cfg, &target).await else {
                                            debug!("SOCKS5 connect failed for {target:?}");
                                            wake.notify_one();
                                            return;
                                        };
                                        let (mut rd, mut wr) = stream.into_split();
                                        let _writer_guard = AbortOnDrop(tokio::spawn(async move {
                                            if let Some(initial) = first_payload {
                                                if counters_up.force_close.load(Ordering::Relaxed)
                                                    || wr.write_all(&initial).await.is_err()
                                                {
                                                    let _ = wr.shutdown().await;
                                                    return;
                                                }
                                                counters_up
                                                    .upload_bytes
                                                    .fetch_add(initial.len() as u64, Ordering::Relaxed);
                                            }
                                            while let Some(chunk) = to_remote_rx.recv().await {
                                                if counters_up.force_close.load(Ordering::Relaxed) {
                                                    break;
                                                }
                                                if wr.write_all(&chunk).await.is_err() {
                                                    break;
                                                }
                                                counters_up
                                                    .upload_bytes
                                                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                                            }
                                            let _ = wr.shutdown().await;
                                        })
                                        .abort_handle());
                                        let mut buf = [0u8; 32768];
                                        loop {
                                            if counters_down.force_close.load(Ordering::Relaxed) {
                                                break;
                                            }
                                            let read_res = tokio::select! {
                                                _ = counters_down.close_notify.notified() => break,
                                                res = rd.read(&mut buf) => res,
                                            };
                                            match read_res {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => {
                                                    counters_down
                                                        .download_bytes
                                                        .fetch_add(n as u64, Ordering::Relaxed);
                                                    if from_remote_tx.send(buf[..n].to_vec()).await.is_err() {
                                                        break;
                                                    }
                                                    wake.notify_one();
                                                }
                                            }
                                        }
                                        drop(from_remote_tx);
                                        wake.notify_one();
                                    });
                                }
                            }
                        }
                        }

                        dev.rx.push_back(pkt);
                        // 关键修复：每当新建监听 Socket 收到 SYN 时立即执行一次 poll，
                        // 确保该 Socket 立刻脱离 Listen 状态并与当前四元组一一绑定，彻底杜绝同目标并发连接 TLS 串流！
                        if is_new_syn {
                            let syn_now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
                            iface.poll(syn_now, &mut dev, &mut sockets);
                        }
                    }
                }
            }

            // draining any additional queued DNS replies without waiting another select turn
            while let Ok(dns_pkt) = dns_rx_reply.try_recv() {
                dev.tx.push_back(dns_pkt);
            }

            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now, &mut dev, &mut sockets);

            let mut to_remove = Vec::new();
            let mut tmp = [0u8; 32768];
            for (&handle, st) in streams.iter_mut() {
                let sock = sockets.get_mut::<TcpSocket>(handle);
                if st.counters.force_close.load(Ordering::Relaxed) {
                    if sock.state() != TcpState::Closed {
                        sock.abort();
                        st.remote_closed = true;
                        st.local_closed = true;
                        continue;
                    }
                    to_remove.push(handle);
                    continue;
                }

                // 上行：仅当下游通道仍有富余槽位时才从 smoltcp 取出字节，利用 TCP 窗口自然背压，严禁误调 sock.abort()！
                while sock.can_recv() && st.to_remote.capacity() > 0 {
                    match sock.recv_slice(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if st.to_remote.try_send(tmp[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
                if sock.state() == TcpState::CloseWait && !st.local_closed {
                    st.local_closed = true;
                }

                // 下行：在单轮循环内尽可能多地将已到达的远端数据填满 TCP 发送窗口，大幅提升吞吐率。
                loop {
                    if st.pending_write.is_empty() && !st.remote_closed {
                        match st.from_remote.try_recv() {
                            Ok(chunk) => st.pending_write = chunk,
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                st.remote_closed = true;
                                break;
                            }
                        }
                    }
                    if !st.pending_write.is_empty() && sock.can_send() {
                        match sock.send_slice(&st.pending_write) {
                            Ok(sent) if sent > 0 => {
                                st.pending_write.drain(..sent);
                            }
                            _ => break,
                        }
                    } else {
                        break;
                    }
                }

                if st.remote_closed && st.pending_write.is_empty() && sock.is_active() {
                    sock.close();
                }
                if sock.state() == TcpState::Closed
                    || (st.remote_closed && st.local_closed && !sock.is_active())
                {
                    to_remove.push(handle);
                }
            }

            for h in to_remove {
                if let Some(removed) = streams.remove(&h) {
                    if let Ok(mut reg) = registry_task.lock() {
                        reg.mark_closed(&removed.conn_id);
                    }
                }
                sockets.remove(h);
                seen_tuples.retain(|_, v| *v != h);
            }

            let now2 = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now2, &mut dev, &mut sockets);

            while let Some(out_pkt) = dev.tx.pop_front() {
                if tx_to_os.send(out_pkt).await.is_err() {
                    child_tasks.abort_all();
                    return;
                }
            }
        }
        child_tasks.abort_all();
    })
    .abort_handle();

    TunForwarderHandle {
        tun_name: tun_name.to_string(),
        shutdown_tx,
        registry,
        task_abort,
        stopped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_icmp_port_unreachable_for_quic_udp_443() {
        let quic_udp = build_ipv4_udp_reply(
            Ipv4Addr::new(198, 19, 247, 1),
            54321,
            Ipv4Addr::new(104, 18, 32, 7),
            443,
            b"quic-client-hello",
        );
        let icmp = build_ipv4_icmp_port_unreachable(&quic_udp).expect("valid ICMP reply");
        assert_eq!(icmp[9], 1); // ICMP
        assert_eq!(&icmp[12..16], &[104, 18, 32, 7]); // src = original dst
        assert_eq!(&icmp[16..20], &[198, 19, 247, 1]); // dst = original src
        assert_eq!(icmp[20], 3); // Type 3: Destination Unreachable
        assert_eq!(icmp[21], 3); // Code 3: Port Unreachable
        assert_eq!(internet_checksum(&icmp[..20]), 0);
        assert_eq!(internet_checksum(&icmp[20..]), 0);
    }

    #[test]
    fn sniffs_tls_client_hello_sni_and_http_host_accurately() {
        // Construct minimal valid TLS 1.2 ClientHello carrying SNI = "www.google.com"
        let host = b"www.google.com";
        let sni_ext_len = (2 + 1 + 2 + host.len()) as u16;
        let ext_total = 4 + sni_ext_len;
        let hs_len = (2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext_total) as u32;
        let rec_len = (4 + hs_len) as u16;

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x16, 0x03, 0x01]);
        ch.extend_from_slice(&rec_len.to_be_bytes());
        ch.push(0x01); // ClientHello
        ch.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch.extend_from_slice(&[0u8; 32]); // Random
        ch.push(0); // SessionID len 0
        ch.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites len 2
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1); // Compression len 1
        ch.push(0);
        ch.extend_from_slice(&ext_total.to_be_bytes());
        ch.extend_from_slice(&0u16.to_be_bytes()); // ext_type = server_name (0)
        ch.extend_from_slice(&sni_ext_len.to_be_bytes());
        ch.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes()); // list len
        ch.push(0); // host_name
        ch.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ch.extend_from_slice(host);

        assert_eq!(
            sniff_domain_from_payload(&ch).as_deref(),
            Some("www.google.com")
        );

        let http_req =
            b"GET /v1/messages HTTP/1.1\r\nUser-Agent: Chrome\r\nHost: Claude.AI:443\r\n\r\n";
        assert_eq!(
            sniff_domain_from_payload(http_req).as_deref(),
            Some("claude.ai")
        );
    }

    #[test]
    fn builds_valid_tcp_rst_for_orphan_established_packets() {
        let mut psh_ack = vec![0u8; 45];
        psh_ack[0] = 0x45;
        psh_ack[2..4].copy_from_slice(&45u16.to_be_bytes());
        psh_ack[8] = 64;
        psh_ack[9] = 6; // TCP
        psh_ack[12..16].copy_from_slice(&[198, 18, 0, 1]);
        psh_ack[16..20].copy_from_slice(&[198, 18, 0, 55]);
        psh_ack[20..22].copy_from_slice(&51234u16.to_be_bytes());
        psh_ack[22..24].copy_from_slice(&443u16.to_be_bytes());
        psh_ack[24..28].copy_from_slice(&1000u32.to_be_bytes());
        psh_ack[28..32].copy_from_slice(&2000u32.to_be_bytes());
        psh_ack[32] = 5 << 4;
        psh_ack[33] = 0x18; // PSH | ACK

        let rst = build_ipv4_tcp_rst(&psh_ack).expect("should build TCP RST");
        assert_eq!(rst.len(), 40);
        assert_eq!(&rst[12..16], &[198, 18, 0, 55]);
        assert_eq!(&rst[16..20], &[198, 18, 0, 1]);
        assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 443);
        assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 51234);
        assert_eq!(
            u32::from_be_bytes([rst[24], rst[25], rst[26], rst[27]]),
            2000
        );
        assert_eq!(rst[33], 0x04); // RST
        assert_eq!(internet_checksum(&rst[..20]), 0);
        // 对已是 RST 的报文不应再生成 RST
        assert!(build_ipv4_tcp_rst(&rst).is_none());
    }
}
