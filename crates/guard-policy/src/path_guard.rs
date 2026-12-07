use crate::PolicyError;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Confine a relative or candidate path strictly inside `allowed_dir`, preventing
/// `../` traversal and partial-prefix bypasses (e.g. `/sandbox-evil` matching `/sandbox`).
pub fn sanitize_confined_path(
    allowed_dir: &Path,
    candidate: &Path,
) -> Result<PathBuf, PolicyError> {
    let base = allowed_dir
        .canonicalize()
        .map_err(|e| PolicyError::PathError(format!("基准目录不可访问: {e}")))?;

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(PolicyError::PathError("拒绝包含上级目录穿越的路径".into()));
        }
    }

    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base.join(candidate)
    };
    let resolved = joined
        .canonicalize()
        .map_err(|e| PolicyError::PathError(format!("目标路径不可访问: {e}")))?;

    if !resolved.starts_with(&base) || resolved == base {
        return Err(PolicyError::PathError("目标路径越出受控目录边界".into()));
    }
    Ok(resolved)
}

pub fn sha256_file(path: &Path) -> Result<String, PolicyError> {
    let mut file =
        File::open(path).map_err(|e| PolicyError::PathError(format!("无法读取文件摘要: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| PolicyError::PathError(format!("读取文件失败: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
