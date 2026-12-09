//! Pure-Rust macOS XNU `utun` (`PF_SYSTEM` / `com.apple.net.utun_control`) packet driver
//! wired into NetGuard's shared `smoltcp` userspace TCP/IP stack (`stack::spawn_channel_tun_forwarder`).

use crate::dns::DnsReverseMap;
use crate::socks5::Socks5Config;
use crate::stack::{spawn_channel_tun_forwarder, TunForwarderHandle};
use crate::TunError;
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch, RwLock};
use tokio::task::AbortHandle;

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
const UTUN_AF_INET_HEADER: [u8; 4] = (libc::AF_INET as u32).to_be_bytes();
const MAX_UTUN_FRAME_BYTES: usize = 65_536;

/// Parse a macOS `utun<N>` interface name into its XNU `sockaddr_ctl.sc_unit` (`N + 1`).
/// Passing `"utun"` or `""` returns `0` (requesting kernel auto-allocation).
pub fn parse_utun_unit(tun_name: &str) -> Result<u32, TunError> {
    let trimmed = tun_name.trim();
    if trimmed.is_empty() || trimmed == "utun" {
        return Ok(0);
    }
    let Some(num_str) = trimmed.strip_prefix("utun") else {
        return Err(TunError::Device(format!(
            "macOS 虚拟网卡名必须以 utun 开头（如 utun99），实际收到: {trimmed}"
        )));
    };
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TunError::Device(format!("macOS utun 编号无效: {trimmed}")));
    }
    let idx: u32 = num_str
        .parse()
        .map_err(|_| TunError::Device(format!("macOS utun 编号超出范围: {trimmed}")))?;
    idx.checked_add(1)
        .ok_or_else(|| TunError::Device(format!("macOS utun 编号溢出: {trimmed}")))
}

/// Probe `if_nametoindex` (unprivileged) to select an unused `utun<N>` starting at `preferred_index` (e.g. 99).
pub fn pick_available_utun_name(preferred_index: u32) -> String {
    for offset in 0..32u32 {
        let idx = preferred_index.saturating_add(offset);
        let candidate = format!("utun{idx}");
        if let Ok(c_name) = CString::new(candidate.as_str()) {
            // SAFETY: `c_name` is a valid NUL-terminated string.
            if unsafe { libc::if_nametoindex(c_name.as_ptr()) } == 0 {
                return candidate;
            }
        }
    }
    format!("utun{preferred_index}")
}

/// Prepend the 4-byte XNU `utun` big-endian `AF_INET` protocol family header to a raw IPv4 packet.
pub fn encode_utun_ipv4_frame(ipv4_pkt: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + ipv4_pkt.len());
    frame.extend_from_slice(&UTUN_AF_INET_HEADER);
    frame.extend_from_slice(ipv4_pkt);
    frame
}

/// Strip and validate the 4-byte XNU `utun` header, returning the inner IPv4 packet slice if valid.
pub fn decode_utun_ipv4_frame(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 24 {
        return None;
    }
    if frame[..4] != UTUN_AF_INET_HEADER {
        return None;
    }
    let payload = &frame[4..];
    if (payload[0] >> 4) != 4 {
        return None;
    }
    Some(payload)
}

fn open_macos_utun(tun_name: &str) -> Result<(OwnedFd, String), TunError> {
    let sc_unit = parse_utun_unit(tun_name)?;

    // SAFETY: Standard XNU PF_SYSTEM kernel control socket creation.
    let raw_fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(TunError::Device(format!(
            "创建 macOS PF_SYSTEM 控制套接字失败: {}",
            io::Error::last_os_error()
        )));
    }
    // Wrap immediately so early errors deterministically close `raw_fd`.
    // SAFETY: `raw_fd` is a newly created valid file descriptor owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // Prevent child proxy engine processes from ever inheriting the raw utun socket.
    // SAFETY: Valid owned descriptor; F_SETFD / FD_CLOEXEC is standard POSIX.
    unsafe {
        let fd_flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD);
        if fd_flags >= 0 {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
        }
    }

    let mut info = libc::ctl_info {
        ctl_id: 0,
        ctl_name: [0; libc::MAX_KCTL_NAME],
    };
    for (dst, &src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
        *dst = src as libc::c_char;
    }

    // SAFETY: `CTLIOCGINFO` populates `info.ctl_id` for `com.apple.net.utun_control`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
        return Err(TunError::Device(format!(
            "查询 com.apple.net.utun_control 失败: {}",
            io::Error::last_os_error()
        )));
    }

    let addr = libc::sockaddr_ctl {
        sc_len: size_of::<libc::sockaddr_ctl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        sc_unit,
        sc_reserved: [0; 5],
    };

    // SAFETY: `addr` is a properly initialized `sockaddr_ctl` matching `sc_len`.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_ctl).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(TunError::Device(format!(
            "绑定 macOS utun 设备 ({tun_name}, unit={sc_unit}) 失败（需 root 权限且未被占用）: {}",
            io::Error::last_os_error()
        )));
    }

    // Set non-blocking mode for Tokio `AsyncFd` after `connect` succeeds.
    // SAFETY: Valid descriptor; F_GETFL / F_SETFL with O_NONBLOCK.
    unsafe {
        let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if fl < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(TunError::Device(format!(
                "设置 utun 非阻塞模式失败: {}",
                io::Error::last_os_error()
            )));
        }
    }

    let mut ifname_buf = [0u8; libc::IFNAMSIZ];
    let mut ifname_len = ifname_buf.len() as libc::socklen_t;
    // SAFETY: Queries `UTUN_OPT_IFNAME` into stack buffer of length `IFNAMSIZ`.
    let opt_rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            ifname_buf.as_mut_ptr().cast(),
            &mut ifname_len,
        )
    };
    let assigned = if opt_rc == 0 && ifname_len > 0 {
        let nul_pos = ifname_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ifname_len as usize);
        String::from_utf8_lossy(&ifname_buf[..nul_pos]).into_owned()
    } else {
        tun_name.to_string()
    };

    Ok((fd, assigned))
}

fn read_utun_fd(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: Reading datagram from valid non-blocking utun fd into mutable slice.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write_utun_ipv4_fd(fd: i32, ipv4_pkt: &[u8]) -> io::Result<usize> {
    let iov = [
        libc::iovec {
            iov_base: UTUN_AF_INET_HEADER.as_ptr() as *mut libc::c_void,
            iov_len: UTUN_AF_INET_HEADER.len(),
        },
        libc::iovec {
            iov_base: ipv4_pkt.as_ptr() as *mut libc::c_void,
            iov_len: ipv4_pkt.len(),
        },
    ];
    // SAFETY: Scatter-gather atomic datagram write of 4-byte AF_INET header + IPv4 payload.
    let n = unsafe { libc::writev(fd, iov.as_ptr(), iov.len() as libc::c_int) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

struct UtunCloseSignal {
    state: Arc<(StdMutex<bool>, Condvar)>,
}

impl Drop for UtunCloseSignal {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut closed) = lock.lock() {
            *closed = true;
            cvar.notify_all();
        }
    }
}

pub struct MacosTunHandle {
    pub inner: TunForwarderHandle,
    pub assigned_name: String,
    stop_tx: watch::Sender<bool>,
    io_abort: AbortHandle,
    closed_signal: Arc<(StdMutex<bool>, Condvar)>,
}

impl MacosTunHandle {
    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        self.inner.shutdown();
        self.io_abort.abort();
        // Wait synchronously until the `io_abort` task drops `async_fd` (closing the XNU `utun` socket)
        // so cross-mode hot-switches (`UnifiedTunSocks5` -> `NativeTun`) never hit `EBUSY`.
        let (lock, cvar) = &*self.closed_signal;
        if let Ok(mut guard) = lock.lock() {
            let deadline = std::time::Instant::now() + Duration::from_millis(1500);
            while !*guard {
                let now = std::time::Instant::now();
                if now >= deadline {
                    break;
                }
                match cvar.wait_timeout(guard, deadline - now) {
                    Ok((g, _)) => guard = g,
                    Err(_) => break,
                }
            }
        }
    }
}

impl Drop for MacosTunHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn macOS XNU `utun` device + pure-Rust `smoltcp` TCP/IP forwarder.
pub fn spawn_macos_tun_forwarder(
    tun_name: &str,
    socks_cfg: Arc<RwLock<Socks5Config>>,
    upstream_dns: Vec<(Ipv4Addr, u16)>,
    reverse_map: DnsReverseMap,
) -> Result<MacosTunHandle, TunError> {
    let (fd, assigned_name) = open_macos_utun(tun_name)?;
    #[allow(deprecated)]
    let async_fd =
        AsyncFd::new(fd).map_err(|e| TunError::Device(format!("注册 utun AsyncFd 失败: {e}")))?;

    let (tx_from_os, rx_from_os) = mpsc::channel::<Vec<u8>>(4096);
    let (tx_to_os, mut rx_to_os) = mpsc::channel::<Vec<u8>>(4096);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let inner = spawn_channel_tun_forwarder(
        &assigned_name,
        rx_from_os,
        tx_to_os,
        socks_cfg,
        upstream_dns,
        reverse_map,
    );

    let closed_signal = Arc::new((StdMutex::new(false), Condvar::new()));
    let signal_for_task = Arc::clone(&closed_signal);

    let io_abort = tokio::spawn(async move {
        // NOTE: `_close_guard` is declared BEFORE `async_fd` is moved into the loop so Rust's
        // reverse-declaration drop order drops `async_fd` (closing the XNU `utun` fd) FIRST,
        // and only THEN notifies `closed_signal`!
        let _close_guard = UtunCloseSignal {
            state: signal_for_task,
        };
        let async_fd = async_fd;
        let mut rx_buf = vec![0u8; MAX_UTUN_FRAME_BYTES];
        let mut pending_write: Option<Vec<u8>> = None;
        loop {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                guard_res = async_fd.readable() => {
                    let Ok(mut guard) = guard_res else {
                        break;
                    };
                    let raw = async_fd.get_ref().as_raw_fd();
                    let read_res = guard.try_io(|_| {
                        let mut batch = 0usize;
                        loop {
                            match read_utun_fd(raw, &mut rx_buf) {
                                Ok(0) => return Ok(0),
                                Ok(n) => {
                                    if let Some(ipv4) = decode_utun_ipv4_frame(&rx_buf[..n]) {
                                        if tx_from_os.try_send(ipv4.to_vec()).is_err() {
                                            // Queue momentarily full; drop packet and let TCP congestion control adapt.
                                        }
                                    }
                                    batch += 1;
                                    if batch >= 128 {
                                        return Ok(batch);
                                    }
                                }
                                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                    if batch > 0 {
                                        return Ok(batch);
                                    }
                                    return Err(err);
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    });
                    if matches!(read_res, Ok(Err(_))) {
                        break;
                    }
                }
                wguard_res = async_fd.writable(), if pending_write.is_some() => {
                    let Ok(mut wguard) = wguard_res else {
                        break;
                    };
                    let raw = async_fd.get_ref().as_raw_fd();
                    if let Some(pkt) = pending_write.take() {
                        match write_utun_ipv4_fd(raw, &pkt) {
                            Ok(_) => {}
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                wguard.clear_ready();
                                pending_write = Some(pkt);
                            }
                            Err(_) => {}
                        }
                    }
                }
                maybe_out = rx_to_os.recv(), if pending_write.is_none() => {
                    let Some(pkt) = maybe_out else {
                        break;
                    };
                    if pkt.is_empty() {
                        continue;
                    }
                    let raw = async_fd.get_ref().as_raw_fd();
                    match write_utun_ipv4_fd(raw, &pkt) {
                        Ok(_) => {}
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            pending_write = Some(pkt);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
        drop(async_fd);
    })
    .abort_handle();

    Ok(MacosTunHandle {
        inner,
        assigned_name,
        stop_tx,
        io_abort,
        closed_signal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utun_unit_numbers_and_rejects_invalid_names() {
        assert_eq!(parse_utun_unit("").unwrap(), 0);
        assert_eq!(parse_utun_unit("utun").unwrap(), 0);
        assert_eq!(parse_utun_unit("utun0").unwrap(), 1);
        assert_eq!(parse_utun_unit("utun99").unwrap(), 100);

        assert!(parse_utun_unit("ng0").is_err());
        assert!(parse_utun_unit("en0").is_err());
        assert!(parse_utun_unit("utunabc").is_err());
    }

    #[test]
    fn encodes_and_decodes_xnu_utun_af_inet_frames() {
        let mut ipv4_pkt = vec![0u8; 20];
        ipv4_pkt[0] = 0x45; // IPv4 IHL=5
        let framed = encode_utun_ipv4_frame(&ipv4_pkt);
        assert_eq!(&framed[..4], &[0, 0, 0, 2]);
        assert_eq!(decode_utun_ipv4_frame(&framed), Some(ipv4_pkt.as_slice()));

        // Reject IPv6 AF_INET6 (30 on macOS) and truncated frames
        let mut ipv6_framed = vec![0, 0, 0, 30];
        ipv6_framed.extend_from_slice(&[0x60; 40]);
        assert!(decode_utun_ipv4_frame(&ipv6_framed).is_none());
        assert!(decode_utun_ipv4_frame(&[0, 0, 0, 2, 0x45]).is_none());
    }

    #[test]
    fn picks_available_utun_name_in_expected_format() {
        let picked = pick_available_utun_name(99);
        assert!(picked.starts_with("utun"));
        assert!(parse_utun_unit(&picked).unwrap() >= 100);
    }
}
