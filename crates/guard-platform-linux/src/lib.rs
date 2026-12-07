//! Linux platform backend: nftables atomic compiler, ip rule/route policy routing,
//! multi-DNS manager (systemd-resolved / NetworkManager / atomic resolv.conf),
//! `/proc/net/tcp` remote-session lockout detector, and zero-cap core sandbox supervisor.

pub mod dns;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod nft;
pub mod proc_net;

#[cfg(target_os = "linux")]
pub use linux::LinuxPlatform;
