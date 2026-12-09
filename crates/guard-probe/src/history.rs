use guard_protocol::IpHistoryEntry;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_HISTORY_ENTRIES: usize = 50;

pub fn default_history_path() -> PathBuf {
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return PathBuf::from(local_app_data)
                .join("NetGuard")
                .join("ip_history.json");
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("NetGuard")
                .join("ip_history.json");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("netguard").join("ip_history.json");
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("netguard")
            .join("ip_history.json");
    }
    std::env::temp_dir().join("netguard-ip-history.json")
}

pub fn load_history(path: &Path) -> Vec<IpHistoryEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn append_history(path: &Path, entry: IpHistoryEntry) -> Vec<IpHistoryEntry> {
    let mut list = load_history(path);
    // Avoid spamming duplicate consecutive records for the exact same IP/phase/engine within 60s.
    if let Some(first) = list.first_mut() {
        if first.exit_ip == entry.exit_ip
            && first.phase == entry.phase
            && first.engine == entry.engine
            && entry.checked_at_unix.saturating_sub(first.checked_at_unix) < 60
        {
            *first = entry;
            let _ = persist_history(path, &list);
            return list;
        }
    }
    list.insert(0, entry);
    list.truncate(MAX_HISTORY_ENTRIES);
    let _ = persist_history(path, &list);
    list
}

pub fn clear_history(path: &Path) {
    let _ = persist_history(path, &[]);
}

fn persist_history(path: &Path, list: &[IpHistoryEntry]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let payload = serde_json::to_string_pretty(list).unwrap_or_else(|_| "[]".into());
    let tmp_path = path.with_extension(format!("json.{}.tmp", std::process::id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(payload.as_bytes())?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, payload)?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_protocol::{EngineKind, IpTypeKind, Phase};

    #[test]
    fn persists_dedupes_and_clears_local_ip_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ip_history.json");
        let e1 = IpHistoryEntry {
            id: "h-1".into(),
            checked_at_unix: 1_700_000_000,
            checked_at_label: "00:10:00".into(),
            phase: Phase::Active,
            engine: EngineKind::Xray,
            node_name: Some("US-LA".into()),
            exit_ip: "198.51.100.56".into(),
            country_code: Some("US".into()),
            city: Some("Los Angeles".into()),
            ip_type: IpTypeKind::Residential,
            score: 94,
            tier: "excellent".into(),
        };
        let list = append_history(&path, e1.clone());
        assert_eq!(list.len(), 1);

        // Same IP within 60s updates in place rather than duplicating.
        let mut e2 = e1;
        e2.id = "h-2".into();
        e2.checked_at_unix += 15;
        e2.score = 96;
        let list2 = append_history(&path, e2);
        assert_eq!(list2.len(), 1);
        assert_eq!(list2[0].score, 96);

        clear_history(&path);
        assert!(load_history(&path).is_empty());
    }
}
