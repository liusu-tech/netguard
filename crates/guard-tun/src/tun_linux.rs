use crate::dns::{forward_dns_over_socks5, DnsReverseMap};
use crate::socks5::{connect, Socks5Config, Socks5Target};
use crate::TunError;
use guard_protocol::{ConnectionAction, ConnectionState, ConnectionsSnapshot, LiveConnection};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify, RwLock};
use tracing::{debug, warn};

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUN_MTU: usize = 1400;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

fn open_linux_tun(ifname: &str) -> Result<OwnedFd, TunError> {
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
        return Err(TunError::Device(format!("无效 TUN 名称: {ifname}")));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")
        .map_err(|e| TunError::Device(format!("无法打开 /dev/net/tun: {e}")))?;

    let mut req = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    for (i, b) in ifname.bytes().enumerate() {
        req.ifr_name[i] = b as libc::c_char;
    }

    // SAFETY: Standard Linux TUNSETIFF ioctl on a valid /dev/net/tun descriptor.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(TunError::Device(format!(
            "TUNSETIFF 失败 ({ifname}): {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(file.into())
}

struct QueueDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl QueueDevice {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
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

struct ConnCounters {
    download_bytes: AtomicU64,
    upload_bytes: AtomicU64,
    force_close: AtomicBool,
    close_notify: Notify,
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

struct ConnectionRegistry {
    next_id: u64,
    last_sampled: Instant,
    entries: HashMap<String, TrackedConn>,
}

impl ConnectionRegistry {
    fn new() -> Self {
        Self {
            next_id: 1,
            last_sampled: Instant::now(),
            entries: HashMap::new(),
        }
    }

    fn register(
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

    fn mark_closed(&mut self, id: &str) {
        if let Some(entry) = self.entries.get_mut(id) {
            if entry.state == ConnectionState::Active {
                entry.state = ConnectionState::Closed;
                entry.closed_duration_secs = Some(entry.started_inst.elapsed().as_secs());
            }
        }
        self.prune_closed();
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

    fn close_one(&mut self, id: &str) {
        if let Some(entry) = self.entries.get_mut(id) {
            entry.counters.force_close.store(true, Ordering::Relaxed);
            entry.counters.close_notify.notify_waiters();
            entry.state = ConnectionState::Closed;
            entry.closed_duration_secs = Some(entry.started_inst.elapsed().as_secs());
        }
    }

    fn close_all(&mut self) {
        for entry in self.entries.values_mut() {
            if entry.state == ConnectionState::Active {
                entry.counters.force_close.store(true, Ordering::Relaxed);
                entry.counters.close_notify.notify_waiters();
                entry.state = ConnectionState::Closed;
                entry.closed_duration_secs = Some(entry.started_inst.elapsed().as_secs());
            }
        }
    }

    fn snapshot(&mut self) -> ConnectionsSnapshot {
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

struct ActiveStream {
    conn_id: String,
    counters: Arc<ConnCounters>,
    to_remote: mpsc::Sender<Vec<u8>>,
    from_remote: mpsc::Receiver<Vec<u8>>,
    pending_write: Vec<u8>,
    remote_closed: bool,
    local_closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpTuple {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

fn parse_ipv4_tcp_syn(pkt: &[u8]) -> Option<TcpTuple> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let flags = pkt[ihl + 13];
    let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    if !is_syn {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some(TcpTuple {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
    })
}

fn parse_ipv4_udp(pkt: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, Vec<u8>)> {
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

fn build_ipv4_udp_reply(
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
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    // UDP checksum with IPv4 pseudo-header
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

pub struct TunForwarderHandle {
    pub tun_name: String,
    shutdown_tx: watch::Sender<bool>,
    registry: Arc<StdMutex<ConnectionRegistry>>,
}

impl TunForwarderHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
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

fn read_nonblock(fd: libc::c_int, buf: &mut [u8]) -> std::io::Result<usize> {
    // SAFETY: Standard POSIX non-blocking read into a valid mutable byte slice.
    let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn write_nonblock(fd: libc::c_int, buf: &[u8]) -> std::io::Result<usize> {
    // SAFETY: Standard POSIX non-blocking write from a valid byte slice.
    let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

/// Spawn the pure-Rust Linux TUN-to-SOCKS5 userspace TCP/IP forwarder.
/// Supports live backend swaps via `socks_cfg` without tearing down the TUN interface!
pub async fn spawn_linux_tun_forwarder(
    tun_name: &str,
    socks_cfg: Arc<RwLock<Socks5Config>>,
    upstream_dns: Vec<(Ipv4Addr, u16)>,
    reverse_map: DnsReverseMap,
) -> Result<TunForwarderHandle, TunError> {
    let fd = open_linux_tun(tun_name)?;
    // SAFETY: `fd` is a freshly opened, exclusively owned non-blocking `/dev/net/tun` OwnedFd
    // that stays alive for the entire lifetime of `AsyncFd`.
    let async_fd = unsafe { AsyncFd::register(fd) }
        .map_err(|e| TunError::Device(format!("AsyncFd 注册失败: {e}")))?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (dns_tx_reply, mut dns_rx_reply) = mpsc::channel::<Vec<u8>>(256);
    let upstreams = Arc::new(if upstream_dns.is_empty() {
        vec![
            (Ipv4Addr::new(1, 1, 1, 1), 53),
            (Ipv4Addr::new(8, 8, 8, 8), 53),
        ]
    } else {
        upstream_dns
    });
    let name_owned = tun_name.to_string();
    let registry = Arc::new(StdMutex::new(ConnectionRegistry::new()));
    let registry_task = Arc::clone(&registry);

    tokio::spawn(async move {
        let start = Instant::now();
        let mut dev = QueueDevice::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::from_millis(0),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                30,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut streams: HashMap<SocketHandle, ActiveStream> = HashMap::new();
        let mut seen_tuples: HashMap<TcpTuple, SocketHandle> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut raw_buf = [0u8; 2048];

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Some(dns_pkt) = dns_rx_reply.recv() => {
                    dev.tx.push_back(dns_pkt);
                }
                _ = tick.tick() => {}
                readable = async_fd.readable() => {
                    let Ok(mut guard) = readable else { break };
                    loop {
                        let res = read_nonblock(guard.get_inner().as_raw_fd(), &mut raw_buf);
                        match res {
                            Ok(n) if n > 0 => {
                                let pkt = raw_buf[..n].to_vec();
                                // Hijack UDP port 53 (DNS) inside TUN -> SOCKS5 TCP DNS.
                                if let Some((src_ip, src_port, dst_ip, dst_port, payload)) = parse_ipv4_udp(&pkt) {
                                    if dst_port == 53 {
                                        let socks_cfg = Arc::clone(&socks_cfg);
                                        let upstreams = Arc::clone(&upstreams);
                                        let reverse_map = reverse_map.clone();
                                        let dns_tx = dns_tx_reply.clone();
                                        tokio::spawn(async move {
                                            let cfg = socks_cfg.read().await.clone();
                                            for &up in upstreams.iter() {
                                                if let Ok(reply) = forward_dns_over_socks5(&cfg, up, &payload, Some(&reverse_map)).await {
                                                    let wire = build_ipv4_udp_reply(dst_ip, 53, src_ip, src_port, &reply);
                                                    let _ = dns_tx.send(wire).await;
                                                    return;
                                                }
                                            }
                                        });
                                    }
                                    // Non-DNS UDP is strictly dropped (Fail-Closed).
                                    continue;
                                }

                                // Intercept new TCP SYN and bind a smoltcp socket for any_ip dst.
                                if let Some(tuple) = parse_ipv4_tcp_syn(&pkt) {
                                    if let std::collections::hash_map::Entry::Vacant(entry) = seen_tuples.entry(tuple) {
                                        let mut sock = TcpSocket::new(
                                            SocketBuffer::new(vec![0u8; 65536]),
                                            SocketBuffer::new(vec![0u8; 65536]),
                                        );
                                        let dst_addr = Ipv4Address::from_bytes(&tuple.dst_ip.octets());
                                        let ep = IpListenEndpoint {
                                            addr: Some(IpAddress::Ipv4(dst_addr)),
                                            port: tuple.dst_port,
                                        };
                                        if sock.listen(ep).is_ok() {
                                            let handle = sockets.add(sock);
                                            let (to_remote_tx, mut to_remote_rx) = mpsc::channel::<Vec<u8>>(64);
                                            let (from_remote_tx, from_remote_rx) = mpsc::channel::<Vec<u8>>(64);
                                            let target = match reverse_map.lookup(tuple.dst_ip) {
                                                Some(domain) => Socks5Target::Domain(domain, tuple.dst_port),
                                                None => Socks5Target::Ipv4(tuple.dst_ip, tuple.dst_port),
                                            };
                                            let host_label = match &target {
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
                                            tokio::spawn(async move {
                                                let cfg = socks_cfg.read().await.clone();
                                                let Ok(stream) = connect(&cfg, &target).await else {
                                                    debug!("SOCKS5 connect failed for {target:?}");
                                                    return;
                                                };
                                                let (mut rd, mut wr) = stream.into_split();
                                                let writer = tokio::spawn(async move {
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
                                                });
                                                let mut buf = [0u8; 16384];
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
                                                        }
                                                    }
                                                }
                                                writer.abort();
                                            });
                                        }
                                    }
                                }
                                dev.rx.push_back(pkt);
                            }
                            Ok(_) => break,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                guard.clear_ready();
                                break;
                            }
                            Err(e) => {
                                warn!("TUN read error: {e}");
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                }
            }

            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now, &mut dev, &mut sockets);

            // Pump data between smoltcp sockets and upstream SOCKS5 tasks.
            let mut to_remove = Vec::new();
            for (&handle, st) in streams.iter_mut() {
                let sock = sockets.get_mut::<TcpSocket>(handle);

                if st.counters.force_close.load(Ordering::Relaxed) {
                    if sock.state() != TcpState::Closed {
                        sock.abort();
                        st.remote_closed = true;
                        st.local_closed = true;
                        // Keep handle through `iface.poll(now2)` so smoltcp actually emits the TCP RST!
                        continue;
                    }
                    to_remove.push(handle);
                    continue;
                }

                if sock.can_recv() {
                    let mut tmp = [0u8; 16384];
                    if let Ok(n) = sock.recv_slice(&mut tmp) {
                        if n > 0 && st.to_remote.try_send(tmp[..n].to_vec()).is_err() {
                            sock.abort();
                        }
                    }
                } else if sock.state() == TcpState::CloseWait && !st.local_closed {
                    st.local_closed = true;
                }

                // Drain incoming bytes from SOCKS5 remote into smoltcp tx buffer.
                while st.pending_write.is_empty() && !st.remote_closed {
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
                    if let Ok(sent) = sock.send_slice(&st.pending_write) {
                        st.pending_write.drain(..sent);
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

            // Poll once more so ACKs / payloads queued above are emitted immediately.
            let now2 = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now2, &mut dev, &mut sockets);

            while let Some(out_pkt) = dev.tx.pop_front() {
                let _ = write_nonblock(async_fd.get_ref().as_raw_fd(), &out_pkt);
            }
        }
    });

    Ok(TunForwarderHandle {
        tun_name: name_owned,
        shutdown_tx,
        registry,
    })
}
