use guard_protocol::ExternalClientKind;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ClientCandidate {
    pub kind: ExternalClientKind,
    pub config_path: PathBuf,
    pub format: ClientConfigFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientConfigFormat {
    ClashYaml,
    XrayJson,
    SingBoxJson,
}

fn push_unique(
    list: &mut Vec<ClientCandidate>,
    seen: &mut HashSet<PathBuf>,
    kind: ExternalClientKind,
    config_path: PathBuf,
    format: ClientConfigFormat,
) {
    if seen.insert(config_path.clone()) {
        list.push(ClientCandidate {
            kind,
            config_path,
            format,
        });
    }
}

/// 针对给定用户主目录，生成 Linux / Windows / macOS 的标准代理客户端配置候选路径。
pub fn candidates_for_home(home: &Path) -> Vec<ClientCandidate> {
    let mut list = Vec::new();
    let mut seen = HashSet::new();

    // 优先根据传入的用户主目录推导 Windows Roaming 与 Local 目录；仅在 Windows 平台合并进程级 APPDATA，防止 Unix 下破坏多用户隔离。
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut appdata_dirs = vec![home.join("AppData").join("Roaming")];
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut local_appdata_dirs = vec![home.join("AppData").join("Local")];
    #[cfg(windows)]
    {
        if let Some(env_ad) = std::env::var_os("APPDATA").map(PathBuf::from) {
            if !appdata_dirs.iter().any(|p| p == &env_ad) {
                appdata_dirs.push(env_ad);
            }
        }
        if let Some(env_la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            if !local_appdata_dirs.iter().any(|p| p == &env_la) {
                local_appdata_dirs.push(env_la);
            }
        }
    }

    // 1. Clash Verge Rev (Linux / macOS / Windows)
    for rel in [
        ".local/share/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
        "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
    ] {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::ClashVergeRev,
            home.join(rel),
            ClientConfigFormat::ClashYaml,
        );
    }
    for ad in &appdata_dirs {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::ClashVergeRev,
            ad.join("io.github.clash-verge-rev.clash-verge-rev")
                .join("clash-verge.yaml"),
            ClientConfigFormat::ClashYaml,
        );
    }

    // 2. Mihomo Party / Clash Party
    for rel in [
        ".config/mihomo-party/work/config.yaml",
        "Library/Application Support/mihomo-party/work/config.yaml",
    ] {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::MihomoParty,
            home.join(rel),
            ClientConfigFormat::ClashYaml,
        );
    }
    for ad in &appdata_dirs {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::MihomoParty,
            ad.join("mihomo-party").join("work").join("config.yaml"),
            ClientConfigFormat::ClashYaml,
        );
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::MihomoParty,
            ad.join("clash-party").join("work").join("config.yaml"),
            ClientConfigFormat::ClashYaml,
        );
    }

    // 3. Clash Nyanpasu / FlClash / AuraClash / ClashX Meta
    for (kind, rel) in [
        (
            ExternalClientKind::ClashNyanpasu,
            ".config/clash-nyanpasu/clash-config.yaml",
        ),
        (
            ExternalClientKind::ClashNyanpasu,
            "Library/Application Support/clash-nyanpasu/clash-config.yaml",
        ),
        (ExternalClientKind::FlClash, ".config/flclash/config.yaml"),
        (
            ExternalClientKind::FlClash,
            "Library/Application Support/com.follow.clash/config.yaml",
        ),
        (
            ExternalClientKind::FlClash,
            "Library/Application Support/com.follow/clash/config.yaml",
        ),
        (
            ExternalClientKind::FlClash,
            "Library/Application Support/FlClash/config.yaml",
        ),
        (ExternalClientKind::ClashXMeta, ".config/clash/config.yaml"),
        (
            ExternalClientKind::ClashXMeta,
            ".config/clash.meta/config.yaml",
        ),
        (
            ExternalClientKind::ClashXMeta,
            "Library/Application Support/com.metacubex.ClashX.meta/config.yaml",
        ),
    ] {
        push_unique(
            &mut list,
            &mut seen,
            kind,
            home.join(rel),
            ClientConfigFormat::ClashYaml,
        );
    }
    for ad in &appdata_dirs {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::ClashNyanpasu,
            ad.join("clash-nyanpasu").join("clash-config.yaml"),
            ClientConfigFormat::ClashYaml,
        );
        // FlClash（Windows 安装版与便携版默认配置目录为 AppData\Roaming\com.follow\clash\config.yaml）
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::FlClash,
            ad.join("com.follow").join("clash").join("config.yaml"),
            ClientConfigFormat::ClashYaml,
        );
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::FlClash,
            ad.join("flclash").join("config.yaml"),
            ClientConfigFormat::ClashYaml,
        );
        // AuraClash（Mihomo/Clash 内核兼容）
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::ClashXMeta,
            ad.join("io.github.auraclash")
                .join("core")
                .join("config.yaml"),
            ClientConfigFormat::ClashYaml,
        );
    }

    // 4. v2rayN (跨平台 Avalonia v7 + Windows 经典版)
    for rel in [
        ".local/share/v2rayN/binConfigs/config.json",
        ".config/v2rayN/binConfigs/config.json",
        "Library/Application Support/v2rayN/binConfigs/config.json",
    ] {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::V2RayN,
            home.join(rel),
            ClientConfigFormat::XrayJson,
        );
    }
    for ad in &appdata_dirs {
        for (file, fmt) in [
            ("config.json", ClientConfigFormat::XrayJson),
            ("sing_box_config.json", ClientConfigFormat::SingBoxJson),
        ] {
            push_unique(
                &mut list,
                &mut seen,
                ExternalClientKind::V2RayN,
                ad.join("v2rayN").join("binConfigs").join(file),
                fmt,
            );
        }
    }
    for la in &local_appdata_dirs {
        for (file, fmt) in [
            ("config.json", ClientConfigFormat::XrayJson),
            ("sing_box_config.json", ClientConfigFormat::SingBoxJson),
        ] {
            push_unique(
                &mut list,
                &mut seen,
                ExternalClientKind::V2RayN,
                la.join("v2rayN").join("binConfigs").join(file),
                fmt,
            );
        }
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::Hiddify,
            la.join("Hiddify").join("current-config.json"),
            ClientConfigFormat::SingBoxJson,
        );
    }

    // 5. Nekoray / Nekobox & Hiddify / Karing
    for (kind, rel, fmt) in [
        (
            ExternalClientKind::Nekoray,
            ".config/nekoray/config/sing-box.json",
            ClientConfigFormat::SingBoxJson,
        ),
        (
            ExternalClientKind::Hiddify,
            ".config/hiddify/current-config.json",
            ClientConfigFormat::SingBoxJson,
        ),
        (
            ExternalClientKind::Hiddify,
            "Library/Application Support/app.hiddify.com/current-config.json",
            ClientConfigFormat::SingBoxJson,
        ),
        (
            ExternalClientKind::Hiddify,
            "Library/Application Support/Hiddify/current-config.json",
            ClientConfigFormat::SingBoxJson,
        ),
        (
            ExternalClientKind::Hiddify,
            "Library/Application Support/Karing/current-config.json",
            ClientConfigFormat::SingBoxJson,
        ),
    ] {
        push_unique(&mut list, &mut seen, kind, home.join(rel), fmt);
    }
    for ad in &appdata_dirs {
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::Hiddify,
            ad.join("hiddify").join("current-config.json"),
            ClientConfigFormat::SingBoxJson,
        );
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::Hiddify,
            ad.join("Hiddify")
                .join("hiddify")
                .join("current-config.json"),
            ClientConfigFormat::SingBoxJson,
        );
        push_unique(
            &mut list,
            &mut seen,
            ExternalClientKind::Hiddify,
            ad.join("karing").join("current-config.json"),
            ClientConfigFormat::SingBoxJson,
        );
    }

    list
}

/// 收集待扫描的用户主目录（当前用户 + Linux root 下的 `/home/*` + Windows 服务态下的 `C:\Users\*`）。
pub fn default_home_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        dirs.push(PathBuf::from(home));
    }
    #[cfg(target_os = "linux")]
    if let Ok(entries) = std::fs::read_dir("/home") {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(entries) = std::fs::read_dir("/Users") {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(name_lower.as_str(), "shared" | "guest") || name_lower.starts_with('.') {
                continue;
            }
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let users_root = PathBuf::from(format!("{sys_drive}\\Users"));
        if let Ok(entries) = std::fs::read_dir(&users_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let name_lower = name.to_string_lossy().to_ascii_lowercase();
                if matches!(
                    name_lower.as_str(),
                    "public" | "default" | "default user" | "all users"
                ) {
                    continue;
                }
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_cover_windows_roaming_appdata_for_arbitrary_home() {
        let fake_home = PathBuf::from(r"C:\Users\Alice");
        let list = candidates_for_home(&fake_home);
        assert!(list.iter().any(|c| {
            c.kind == ExternalClientKind::ClashVergeRev
                && c.config_path.ends_with(Path::new(
                    "AppData/Roaming/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
                ))
        }));
        assert!(list.iter().any(|c| {
            c.kind == ExternalClientKind::MihomoParty
                && c.config_path
                    .ends_with(Path::new("AppData/Roaming/mihomo-party/work/config.yaml"))
        }));
        assert!(list.iter().any(|c| {
            c.kind == ExternalClientKind::V2RayN
                && c.config_path
                    .ends_with(Path::new("AppData/Roaming/v2rayN/binConfigs/config.json"))
        }));
    }
}
