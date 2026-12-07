//! Pure-Rust Windows Wintun (`wintun.dll` v0.14 C ABI) packet driver wired into
//! NetGuard's shared `smoltcp` userspace TCP/IP stack (`stack::spawn_channel_tun_forwarder`).

use crate::dns::DnsReverseMap;
use crate::socks5::Socks5Config;
use crate::stack::{spawn_channel_tun_forwarder, TunForwarderHandle};
use crate::TunError;
use libloading::{Library, Symbol};
use std::ffi::{c_void, OsStr};
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, RwLock};
use tracing::warn;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB ring buffer
const NETGUARD_ADAPTER_GUID: GUID = GUID::from_u128(0x4b7f8d32_9e54_4a12_8b3d_2a7c1f910099);

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> WintunAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapterHandle, *mut u64);
type FnStartSession = unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *const u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn locate_wintun_dll() -> Result<PathBuf, TunError> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("wintun.dll");
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let sys32 = PathBuf::from(sysroot).join("System32").join("wintun.dll");
        if sys32.is_file() {
            return Ok(sys32);
        }
    }
    Err(TunError::Device(
        "未找到 wintun.dll（请将官方 wintun.dll 放置在程序目录或 System32）".into(),
    ))
}

struct SendPtr(*mut c_void);
// SAFETY: 根据官方 Wintun 规范，适配器、会话与事件句柄均支持跨线程传递与并发使用。
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

impl SendPtr {
    #[inline]
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

pub struct WindowsTunHandle {
    pub inner: TunForwarderHandle,
    pub adapter_luid: u64,
    stop_flag: Arc<AtomicBool>,
    tx_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl WindowsTunHandle {
    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.inner.shutdown();
        let in_current_thread_rt = tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread);
        if !in_current_thread_rt {
            if let Ok(mut guard) = self.tx_thread.lock() {
                if let Some(jh) = guard.take() {
                    let _ = jh.join();
                }
            }
        }
    }
}

impl Drop for WindowsTunHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn Wintun adapter + pure-Rust `smoltcp` TCP/IP forwarder on Windows.
pub fn spawn_windows_tun_forwarder(
    tun_name: &str,
    socks_cfg: Arc<RwLock<Socks5Config>>,
    upstream_dns: Vec<(Ipv4Addr, u16)>,
    reverse_map: DnsReverseMap,
) -> Result<WindowsTunHandle, TunError> {
    let dll_path = locate_wintun_dll()?;
    // SAFETY: Loading official verified `wintun.dll` from installation directory or System32.
    let lib = Arc::new(
        unsafe { Library::new(&dll_path) }
            .map_err(|e| TunError::Device(format!("加载 wintun.dll 失败: {e}")))?,
    );

    let (adapter_ptr, session_ptr, adapter_luid, read_event) = unsafe {
        let create_adapter: Symbol<'_, FnCreateAdapter> = lib
            .get(b"WintunCreateAdapter\0")
            .map_err(|e| TunError::Device(e.to_string()))?;
        let get_luid: Symbol<'_, FnGetAdapterLuid> = lib
            .get(b"WintunGetAdapterLUID\0")
            .map_err(|e| TunError::Device(e.to_string()))?;
        let start_session: Symbol<'_, FnStartSession> = lib
            .get(b"WintunStartSession\0")
            .map_err(|e| TunError::Device(e.to_string()))?;
        let get_event: Symbol<'_, FnGetReadWaitEvent> = lib
            .get(b"WintunGetReadWaitEvent\0")
            .map_err(|e| TunError::Device(e.to_string()))?;

        let name_w = to_wide(tun_name);
        let type_w = to_wide("NetGuard");
        let adapter = create_adapter(name_w.as_ptr(), type_w.as_ptr(), &NETGUARD_ADAPTER_GUID);
        if adapter.is_null() {
            return Err(TunError::Device(
                "WintunCreateAdapter 失败（请确认以管理员/SYSTEM 权限运行）".into(),
            ));
        }

        let mut luid = 0u64;
        get_luid(adapter, &mut luid);

        let session = start_session(adapter, WINTUN_RING_CAPACITY);
        if session.is_null() {
            if let Ok(close_adapter) = lib.get::<FnCloseAdapter>(b"WintunCloseAdapter\0") {
                close_adapter(adapter);
            }
            return Err(TunError::Device("WintunStartSession 失败".into()));
        }

        let ev = get_event(session);
        (SendPtr(adapter), SendPtr(session), luid, SendPtr(ev))
    };

    let (tx_from_os, rx_from_os) = mpsc::channel::<Vec<u8>>(4096);
    let (tx_to_os, mut rx_to_os) = mpsc::channel::<Vec<u8>>(4096);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let inner = spawn_channel_tun_forwarder(
        tun_name,
        rx_from_os,
        tx_to_os,
        socks_cfg,
        upstream_dns,
        reverse_map,
    );

    let session_arc = Arc::new(session_ptr);
    let adapter_arc = Arc::new(adapter_ptr);

    // 接收线程：从 Wintun 环形缓冲区拉取 IP 数据包并送入异步 smoltcp 协议栈。
    let rx_thread = {
        let lib = Arc::clone(&lib);
        let session = Arc::clone(&session_arc);
        let stop = Arc::clone(&stop_flag);
        std::thread::Builder::new()
            .name("netguard-wintun-rx".into())
            .spawn(move || unsafe {
                // 显式捕获整个 SendPtr，避免 Rust 2021 精细闭包捕获直接引用裸指针字段。
                let read_event = read_event;
                let Ok(recv_pkt) = lib.get::<FnReceivePacket>(b"WintunReceivePacket\0") else {
                    return;
                };
                let Ok(rel_pkt) =
                    lib.get::<FnReleaseReceivePacket>(b"WintunReleaseReceivePacket\0")
                else {
                    return;
                };
                while !stop.load(Ordering::Relaxed) {
                    let mut size = 0u32;
                    let ptr = recv_pkt(session.as_ptr(), &mut size);
                    if !ptr.is_null() {
                        let slice = std::slice::from_raw_parts(ptr, size as usize).to_vec();
                        rel_pkt(session.as_ptr(), ptr);
                        if tx_from_os.blocking_send(slice).is_err() {
                            break;
                        }
                    } else {
                        let wait = WaitForSingleObject(read_event.as_ptr(), 50);
                        if wait != WAIT_OBJECT_0 && stop.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            })
            .map_err(|e| TunError::Device(format!("启动 Wintun RX 线程失败: {e}")))?
    };

    // 发送线程：从 smoltcp 协议栈拉取回包写入 Wintun，并在退出时等待 RX 线程结束后安全释放句柄。
    let tx_thread = {
        let lib = Arc::clone(&lib);
        let session = Arc::clone(&session_arc);
        let adapter = Arc::clone(&adapter_arc);
        let stop = Arc::clone(&stop_flag);
        std::thread::Builder::new()
            .name("netguard-wintun-tx".into())
            .spawn(move || unsafe {
                if let (Ok(alloc_pkt), Ok(send_pkt)) = (
                    lib.get::<FnAllocateSendPacket>(b"WintunAllocateSendPacket\0"),
                    lib.get::<FnSendPacket>(b"WintunSendPacket\0"),
                ) {
                    while let Some(pkt) = rx_to_os.blocking_recv() {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let dst = alloc_pkt(session.as_ptr(), pkt.len() as u32);
                        if !dst.is_null() {
                            std::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
                            send_pkt(session.as_ptr(), dst);
                        }
                    }
                } else {
                    warn!("Wintun TX symbols missing");
                }
                stop.store(true, Ordering::SeqCst);
                // 必须先等待 RX 线程退出，避免在 WintunReceivePacket / WaitForSingleObject 期间释放会话句柄。
                let _ = rx_thread.join();
                if let Ok(end_session) = lib.get::<FnEndSession>(b"WintunEndSession\0") {
                    end_session(session.as_ptr());
                }
                if let Ok(close_adapter) = lib.get::<FnCloseAdapter>(b"WintunCloseAdapter\0") {
                    close_adapter(adapter.as_ptr());
                }
            })
            .map_err(|e| TunError::Device(format!("启动 Wintun TX 线程失败: {e}")))?
    };

    Ok(WindowsTunHandle {
        inner,
        adapter_luid,
        stop_flag,
        tx_thread: Mutex::new(Some(tx_thread)),
    })
}
