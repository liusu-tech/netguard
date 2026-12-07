//! Windows 原生 NRPT（名称解析策略表）全局 DNS 收口与还原模块。
//!
//! 在多网卡环境（例如同时启用以太网、Wi-Fi 与虚拟网卡）下，Windows DNS Client（Dnscache）
//! 可能会因 SMHNR 机制向物理网卡 DHCP 下发的 DNS 发起并发查询。
//! 本模块在 `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
//! 下写入 NetGuard 专属 GUID 子键，将全局根命名空间（`.`）统一收口至本地代理 DNS（如 `127.77.0.1`），
//! 全程不修改任何物理网卡原有的 DHCP/静态 DNS 配置，关闭隔离或离线应急恢复时删除该子键即可无痕还原。

use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
};

/// NetGuard 专属 NRPT 规则 GUID（与 WFP Provider `...0001`、Sublayer `...0002` 一致编号）。
pub const NETGUARD_NRPT_RULE_GUID: &str = "{4b7f8d32-9e54-4a12-8b3d-2a7c1f910003}";
/// Windows 本地 NRPT 策略配置注册表根路径。
pub const NRPT_POLICY_BASE_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// NRPT `ConfigOptions` 标志：`0x8` 表示仅启用 GenericDNSServers（将匹配命名空间指向自定义 DNS）。
pub const NRPT_CONFIG_GENERIC_DNS_SERVERS: u32 = 0x8;
/// NRPT 规则结构版本号（Windows 10 / 11 标准值为 2）。
pub const NRPT_POLICY_VERSION: u32 = 2;

/// 返回 NetGuard 专属 NRPT 注册表子键完整相对路径（位于 `HKEY_LOCAL_MACHINE` 下）。
pub fn nrpt_rule_subkey() -> String {
    format!(r"{NRPT_POLICY_BASE_KEY}\{NETGUARD_NRPT_RULE_GUID}")
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// 将字符串编码为 Windows `REG_SZ` 所需的 UTF-16LE 字节流（含结尾 `\0`）。
pub fn encode_reg_sz(s: &str) -> Vec<u8> {
    let wide = to_wide(s);
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// 将字符串列表编码为 Windows `REG_MULTI_SZ` 所需的 UTF-16LE 字节流（每项 `\0` 结尾，末尾额外双 `\0`）。
pub fn encode_reg_multi_sz(items: &[&str]) -> Vec<u8> {
    let mut wide = Vec::new();
    for item in items {
        wide.extend(OsStr::new(item).encode_wide());
        wide.push(0);
    }
    wide.push(0);
    if items.is_empty() {
        wide.push(0);
    }
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄由 RegCreateKeyExW 成功创建并仅在此处关闭一次。
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

unsafe fn set_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), String> {
    let name_w = to_wide(name);
    let data = value.to_le_bytes();
    let rc = RegSetValueExW(
        hkey,
        name_w.as_ptr(),
        0,
        REG_DWORD,
        data.as_ptr(),
        data.len() as u32,
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("写入 NRPT REG_DWORD `{name}` 失败 (code {rc})"));
    }
    Ok(())
}

unsafe fn set_reg_bytes(hkey: HKEY, name: &str, reg_type: u32, data: &[u8]) -> Result<(), String> {
    let name_w = to_wide(name);
    let rc = RegSetValueExW(
        hkey,
        name_w.as_ptr(),
        0,
        reg_type,
        data.as_ptr(),
        data.len() as u32,
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("写入 NRPT 键值 `{name}` 失败 (code {rc})"));
    }
    Ok(())
}

/// 写入或更新 NetGuard 全局 NRPT 规则，将全机所有网卡的域名解析收口至本地回环 DNS（如 `127.77.0.1`）。
pub fn apply_nrpt_dns_rule(dns_ip: Ipv4Addr) -> Result<(), String> {
    if !dns_ip.is_loopback() {
        return Err(format!(
            "安全拒绝：NRPT DNS 目标地址必须为本地回环地址 (127.0.0.0/8)，收到 {dns_ip}"
        ));
    }

    let subkey = nrpt_rule_subkey();
    let subkey_w = to_wide(&subkey);
    let mut hkey: HKEY = ptr::null_mut();

    // SAFETY: 在 HKLM\...\DnsPolicyConfig 下创建或打开 NetGuard 专属 GUID 子键。
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return Err(format!(
            "创建 NRPT 注册表策略键失败 (code {rc})，请确认以管理员/SYSTEM 权限运行"
        ));
    }
    let guard = RegKeyGuard(hkey);

    let dns_str = dns_ip.to_string();
    let name_multi = encode_reg_multi_sz(&["."]);
    let servers_sz = encode_reg_sz(&dns_str);
    let comment_sz = encode_reg_sz("NetGuard Fail-Closed DNS Isolation");

    let write_res = unsafe {
        set_reg_dword(guard.0, "Version", NRPT_POLICY_VERSION)
            .and_then(|()| set_reg_dword(guard.0, "ConfigOptions", NRPT_CONFIG_GENERIC_DNS_SERVERS))
            .and_then(|()| set_reg_bytes(guard.0, "Name", REG_MULTI_SZ, &name_multi))
            .and_then(|()| set_reg_bytes(guard.0, "GenericDNSServers", REG_SZ, &servers_sz))
            .and_then(|()| set_reg_bytes(guard.0, "Comment", REG_SZ, &comment_sz))
    };

    if let Err(err) = write_res {
        drop(guard);
        let _ = remove_nrpt_dns_rule();
        return Err(err);
    }
    Ok(())
}

/// 幂等删除 NetGuard 专属 NRPT 规则子键；若子键不存在则视为已还原成功。
pub fn remove_nrpt_dns_rule() -> Result<(), String> {
    let subkey = nrpt_rule_subkey();
    let subkey_w = to_wide(&subkey);
    // SAFETY: 仅删除 NetGuard 专属固定 GUID 子键，不触碰其他系统或企业 NRPT 策略。
    let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr()) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
        return Ok(());
    }
    Err(format!("删除 NRPT 注册表策略键失败 (code {rc})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_nrpt_reg_sz_and_multi_sz_in_utf16le() {
        // "." -> [0x2e, 0x00, 0x00, 0x00, 0x00, 0x00]（单个字符 + 项终止符 + 列表双终止符）
        assert_eq!(encode_reg_multi_sz(&["."]), vec![b'.', 0, 0, 0, 0, 0]);
        assert_eq!(
            encode_reg_sz("127.77.0.1"),
            "127.77.0.1"
                .encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        );
    }

    #[test]
    fn rejects_non_loopback_dns_target_for_nrpt() {
        let err = apply_nrpt_dns_rule(Ipv4Addr::new(8, 8, 8, 8)).unwrap_err();
        assert!(err.contains("本地回环地址"));
    }

    #[test]
    fn subkey_uses_dedicated_netguard_guid_under_dnspolicyconfig() {
        let key = nrpt_rule_subkey();
        assert!(key.starts_with(NRPT_POLICY_BASE_KEY));
        assert!(key.ends_with(NETGUARD_NRPT_RULE_GUID));
    }
}
