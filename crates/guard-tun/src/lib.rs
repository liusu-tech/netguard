//! Pure-Rust (MIT/Apache-2.0) unified Mode-A capture plane:
//! - Authenticated loopback SOCKS5 client (`socks5`)
//! - Unified local DNS proxy forwarding via TCP over SOCKS5 (`dns`)
//! - Shared userspace IPv4 `smoltcp` TCP/IP stack + lock-free connection tracker (`stack`)
//! - Linux `/dev/net/tun` forwarder (`tun_linux`), macOS XNU `utun` forwarder (`tun_macos`),
//!   and Windows Wintun forwarder (`tun_windows`)!

pub mod dns;
pub mod socks5;
pub mod stack;
#[cfg(target_os = "linux")]
pub mod tun_linux;
#[cfg(target_os = "macos")]
pub mod tun_macos;
#[cfg(target_os = "windows")]
pub mod tun_windows;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunError {
    #[error("SOCKS5 代理连接失败: {0}")]
    Socks5(String),
    #[error("DNS 代理错误: {0}")]
    Dns(String),
    #[error("TUN 设备错误: {0}")]
    Device(String),
    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
}
