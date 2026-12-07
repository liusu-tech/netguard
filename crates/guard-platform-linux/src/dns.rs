use guard_engine::EngineError;
use guard_protocol::ErrorCode;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

const NM_CONF_PATH: &str = "/etc/NetworkManager/conf.d/99-netguard.conf";
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxDnsBackend {
    SystemdResolved,
    NetworkManager,
    ResolvConfAtomic,
}

impl LinuxDnsBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemdResolved => "systemd-resolved",
            Self::NetworkManager => "networkmanager",
            Self::ResolvConfAtomic => "resolv-conf",
        }
    }
}

fn service_active(unit: &str) -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn detect_dns_backend() -> LinuxDnsBackend {
    if Path::new("/usr/bin/resolvectl").is_file() && service_active("systemd-resolved.service") {
        return LinuxDnsBackend::SystemdResolved;
    }
    if Path::new("/usr/bin/nmcli").is_file() && service_active("NetworkManager.service") {
        return LinuxDnsBackend::NetworkManager;
    }
    LinuxDnsBackend::ResolvConfAtomic
}

pub fn apply_linux_dns(
    backend: LinuxDnsBackend,
    tun_name: &str,
    dns_ip: Ipv4Addr,
) -> Result<(), EngineError> {
    match backend {
        LinuxDnsBackend::SystemdResolved => {
            let ip_s = dns_ip.to_string();
            for args in [
                vec!["dns", tun_name, &ip_s],
                vec!["domain", tun_name, "~."],
                vec!["default-route", tun_name, "yes"],
            ] {
                let status = Command::new("/usr/bin/resolvectl")
                    .args(args)
                    .status()
                    .map_err(|e| EngineError::new(ErrorCode::DnsApplyFailed, e.to_string()))?;
                if !status.success() {
                    return Err(EngineError::new(
                        ErrorCode::DnsApplyFailed,
                        "resolvectl 配置隔离 DNS 失败",
                    ));
                }
            }
            Ok(())
        }
        LinuxDnsBackend::NetworkManager => {
            let content =
                format!("[global-dns]\nsearches=\n\n[global-dns-domain-*]\nservers={dns_ip}\n");
            fs::write(NM_CONF_PATH, content)
                .map_err(|e| EngineError::new(ErrorCode::DnsApplyFailed, e.to_string()))?;
            let _ = Command::new("/usr/bin/nmcli")
                .args(["general", "reload", "conf"])
                .status();
            let _ = Command::new("/usr/bin/nmcli")
                .args(["general", "reload", "dns-rc"])
                .status();
            Ok(())
        }
        LinuxDnsBackend::ResolvConfAtomic => {
            let content = format!("# Managed by NetGuard\nnameserver {dns_ip}\n");
            fs::write(RESOLV_CONF_PATH, content)
                .map_err(|e| EngineError::new(ErrorCode::DnsApplyFailed, e.to_string()))
        }
    }
}

pub fn restore_linux_dns(
    backend: LinuxDnsBackend,
    tun_name: &str,
    original_resolv_conf: Option<&str>,
) -> Result<(), EngineError> {
    match backend {
        LinuxDnsBackend::SystemdResolved => {
            let _ = Command::new("/usr/bin/resolvectl")
                .args(["revert", tun_name])
                .status();
            Ok(())
        }
        LinuxDnsBackend::NetworkManager => {
            if Path::new(NM_CONF_PATH).exists() {
                fs::remove_file(NM_CONF_PATH)
                    .map_err(|e| EngineError::new(ErrorCode::RestoreFailed, e.to_string()))?;
            }
            let _ = Command::new("/usr/bin/nmcli")
                .args(["general", "reload", "conf"])
                .status();
            let _ = Command::new("/usr/bin/nmcli")
                .args(["general", "reload", "dns-rc"])
                .status();
            Ok(())
        }
        LinuxDnsBackend::ResolvConfAtomic => {
            if let Some(orig) = original_resolv_conf {
                fs::write(RESOLV_CONF_PATH, orig)
                    .map_err(|e| EngineError::new(ErrorCode::RestoreFailed, e.to_string()))?;
            }
            Ok(())
        }
    }
}
