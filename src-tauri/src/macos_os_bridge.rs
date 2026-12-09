//! Native macOS OS integration bridge for the unprivileged Tauri desktop host:
//! - Keychain-backed master key (`Security.framework`) + CommonCrypto (`CCCrypt` AES-256-CBC +
//!   `CCHmac` HMAC-SHA256 Encrypt-then-MAC) encrypted node vault (`vault.enc`, `0600`)
//! - Zero-leak Touch ID / Administrator privilege elevation (`/usr/bin/osascript` over stdin +
//!   `0600` RAII `ZeroizingTempFile` IPC channel)
//! - Native clipboard direct read (`/usr/bin/pbpaste`, bypassing WebView JS)
//! - Official GitHub Release engine asset selector & extractor (`aarch64` Apple Silicon & `x86_64` Intel)
//! - Chromium (`Chrome` / `Edge` / `Brave`) & `Terminal.app` anti-correlation launchers

use crate::VaultState;
use guard_protocol::EngineKind;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const KEYCHAIN_SERVICE: &[u8] = b"org.netguard.isolation.vault";
const KEYCHAIN_ACCOUNT: &[u8] = b"master-key-v1";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const VAULT_MAGIC: &[u8; 5] = b"NGMV1";
const AES_BLOCK_LEN: usize = 16;
const HMAC_SHA256_LEN: usize = 32;
const MASTER_KEY_LEN: usize = 64; // 32B AES-256 key || 32B HMAC-SHA256 key

static MASTER_KEY_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static VAULT_LOCKED_OR_UNREADABLE: AtomicBool = AtomicBool::new(false);

/// Zero secret bytes in RAM using volatile writes + SeqCst compiler fence so LLVM LTO/DSE cannot elide it.
pub fn volatile_zero_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid aligned mutable reference within `buf`.
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

const K_CC_ENCRYPT: u32 = 0;
const K_CC_DECRYPT: u32 = 1;
const K_CC_ALGORITHM_AES: u32 = 0;
const K_CC_OPTION_PKCS7_PADDING: u32 = 0x0001;
const K_CC_HMAC_ALG_SHA256: u32 = 2;

extern "C" {
    fn CCCrypt(
        op: u32,
        alg: u32,
        options: u32,
        key: *const c_void,
        key_length: usize,
        iv: *const c_void,
        data_in: *const c_void,
        data_in_length: usize,
        data_out: *mut c_void,
        data_out_available: usize,
        data_out_moved: *mut usize,
    ) -> i32;

    fn CCHmac(
        algorithm: u32,
        key: *const c_void,
        key_length: usize,
        data: *const c_void,
        data_length: usize,
        mac_out: *mut c_void,
    );
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecKeychainFindGenericPassword(
        keychain_or_array: *const c_void,
        service_name_length: u32,
        service_name: *const u8,
        account_name_length: u32,
        account_name: *const u8,
        password_length: *mut u32,
        password_data: *mut *mut c_void,
        item_ref: *mut *mut c_void,
    ) -> i32;

    fn SecKeychainAddGenericPassword(
        keychain: *mut c_void,
        service_name_length: u32,
        service_name: *const u8,
        account_name_length: u32,
        account_name: *const u8,
        password_length: u32,
        password_data: *const c_void,
        item_ref: *mut *mut c_void,
    ) -> i32;

    fn SecKeychainItemFreeContent(attr_list: *const c_void, data: *mut c_void) -> i32;
}

struct ZeroizedMasterKey([u8; MASTER_KEY_LEN]);

impl Drop for ZeroizedMasterKey {
    fn drop(&mut self) {
        volatile_zero_slice(&mut self.0);
    }
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("无法打开 /dev/urandom 生成加密随机数: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("读取系统随机数失败: {e}"))
}

pub fn netguard_user_data_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let dir = home
        .join("Library")
        .join("Application Support")
        .join("NetGuard");
    fs::create_dir_all(&dir).ok()?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Some(dir)
}

pub fn private_ipc_channel_dir() -> Result<PathBuf, String> {
    let base = netguard_user_data_dir()
        .ok_or_else(|| "无法定位 ~/Library/Application Support/NetGuard 目录".to_string())?;
    let dir = base.join("ipc-channel");
    fs::create_dir_all(&dir).map_err(|e| format!("创建私有 IPC 通道目录失败: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("收紧私有 IPC 通道目录权限失败: {e}"))?;
    Ok(dir)
}

/// RAII temporary file with `0600` owner-only permissions that zero-overwrites and unlinks on drop.
pub struct ZeroizingTempFile {
    path: PathBuf,
}

impl ZeroizingTempFile {
    pub fn create_protected(path: PathBuf, contents: &[u8]) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建临时父目录失败: {e}"))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("创建受保护临时文件失败: {e}"))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置 0600 权限失败: {e}"))?;
        if !contents.is_empty() {
            file.write_all(contents)
                .map_err(|e| format!("写入受保护临时文件失败: {e}"))?;
        }
        file.sync_all()
            .map_err(|e| format!("刷盘受保护临时文件失败: {e}"))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ZeroizingTempFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_file() {
                let len = usize::try_from(meta.len().clamp(4096, 4 * 1024 * 1024)).unwrap_or(4096);
                if let Ok(mut f) = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&self.path)
                {
                    let zeros = vec![0u8; len];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                }
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn hmac_sha256(mac_key: &[u8; 32], data: &[u8]) -> [u8; HMAC_SHA256_LEN] {
    let mut tag = [0u8; HMAC_SHA256_LEN];
    // SAFETY: CommonCrypto CCHmac with 32-byte SHA256 output buffer and valid byte slices.
    unsafe {
        CCHmac(
            K_CC_HMAC_ALG_SHA256,
            mac_key.as_ptr().cast(),
            mac_key.len(),
            data.as_ptr().cast(),
            data.len(),
            tag.as_mut_ptr().cast(),
        );
    }
    tag
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encrypt-then-MAC (`NGMV1 || 16B IV || AES-256-CBC-PKCS7(plaintext) || 32B HMAC-SHA256`).
pub fn seal_vault_bytes(
    master_key: &[u8; MASTER_KEY_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let enc_key: &[u8; 32] = master_key[..32].try_into().unwrap();
    let mac_key: &[u8; 32] = master_key[32..64].try_into().unwrap();

    let mut iv = [0u8; AES_BLOCK_LEN];
    fill_os_random(&mut iv)?;

    let max_ct_len = plaintext.len() + AES_BLOCK_LEN;
    let mut ct = vec![0u8; max_ct_len];
    let mut moved = 0usize;

    // SAFETY: CommonCrypto AES-256-CBC encryption into sized output buffer.
    let status = unsafe {
        CCCrypt(
            K_CC_ENCRYPT,
            K_CC_ALGORITHM_AES,
            K_CC_OPTION_PKCS7_PADDING,
            enc_key.as_ptr().cast(),
            enc_key.len(),
            iv.as_ptr().cast(),
            plaintext.as_ptr().cast(),
            plaintext.len(),
            ct.as_mut_ptr().cast(),
            ct.len(),
            &mut moved,
        )
    };
    if status != 0 {
        return Err(format!("CommonCrypto AES-256 加密失败 (status={status})"));
    }
    ct.truncate(moved);

    let mut out =
        Vec::with_capacity(VAULT_MAGIC.len() + AES_BLOCK_LEN + ct.len() + HMAC_SHA256_LEN);
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    let tag = hmac_sha256(mac_key, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verify HMAC-SHA256 in constant time, then decrypt AES-256-CBC-PKCS7 payload.
pub fn unseal_vault_bytes(
    master_key: &[u8; MASTER_KEY_LEN],
    blob: &[u8],
) -> Result<Vec<u8>, String> {
    let min_len = VAULT_MAGIC.len() + AES_BLOCK_LEN + AES_BLOCK_LEN + HMAC_SHA256_LEN;
    if blob.len() < min_len || &blob[..VAULT_MAGIC.len()] != VAULT_MAGIC {
        return Err("保险库密文头格式无效".to_string());
    }
    let enc_key: &[u8; 32] = master_key[..32].try_into().unwrap();
    let mac_key: &[u8; 32] = master_key[32..64].try_into().unwrap();

    let mac_offset = blob.len() - HMAC_SHA256_LEN;
    let signed_part = &blob[..mac_offset];
    let provided_tag: &[u8; 32] = blob[mac_offset..].try_into().unwrap();
    let expected_tag = hmac_sha256(mac_key, signed_part);
    if !constant_time_eq_32(provided_tag, &expected_tag) {
        return Err("保险库完整性校验失败（密钥不匹配或密文已被篡改）".to_string());
    }

    let iv_start = VAULT_MAGIC.len();
    let ct_start = iv_start + AES_BLOCK_LEN;
    let iv = &signed_part[iv_start..ct_start];
    let ct = &signed_part[ct_start..];

    let mut pt = vec![0u8; ct.len()];
    let mut moved = 0usize;
    // SAFETY: CommonCrypto AES-256-CBC decryption after MAC verification.
    let status = unsafe {
        CCCrypt(
            K_CC_DECRYPT,
            K_CC_ALGORITHM_AES,
            K_CC_OPTION_PKCS7_PADDING,
            enc_key.as_ptr().cast(),
            enc_key.len(),
            iv.as_ptr().cast(),
            ct.as_ptr().cast(),
            ct.len(),
            pt.as_mut_ptr().cast(),
            pt.len(),
            &mut moved,
        )
    };
    if status != 0 {
        return Err(format!("CommonCrypto AES-256 解密失败 (status={status})"));
    }
    pt.truncate(moved);
    Ok(pt)
}

fn try_read_local_fallback_key(key_file: &Path) -> Result<Option<ZeroizedMasterKey>, String> {
    let Ok(meta) = fs::symlink_metadata(key_file) else {
        return Ok(None);
    };
    if !meta.file_type().is_file() {
        return Err("本地保险库密钥路径异常（拒绝跟随符号链接）".to_string());
    }
    let _ = fs::set_permissions(key_file, fs::Permissions::from_mode(0o600));
    let mut existing = fs::read(key_file).map_err(|e| format!("读取本地保险库密钥失败: {e}"))?;
    if existing.len() != MASTER_KEY_LEN {
        volatile_zero_slice(&mut existing);
        return Err("本地保险库密钥长度损坏".to_string());
    }
    let mut arr = [0u8; MASTER_KEY_LEN];
    arr.copy_from_slice(&existing);
    volatile_zero_slice(&mut existing);
    Ok(Some(ZeroizedMasterKey(arr)))
}

fn load_or_create_master_key(vault_exists: bool) -> Result<ZeroizedMasterKey, String> {
    let lock = MASTER_KEY_INIT_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| "保险库主密钥并发锁异常".to_string())?;

    let base = netguard_user_data_dir()
        .ok_or_else(|| "无法访问 ~/Library/Application Support/NetGuard 目录".to_string())?;
    let key_file = base.join(".vault.key");

    // 1. If a `0600` local fallback key was previously persisted (e.g. headless SSH session),
    // honor it before creating any conflicting Keychain item.
    if let Some(local_key) = try_read_local_fallback_key(&key_file)? {
        return Ok(local_key);
    }

    // 2. Query user's default login Keychain.
    let mut pw_len = 0u32;
    let mut pw_ptr: *mut c_void = ptr::null_mut();
    // SAFETY: Standard Security.framework call; `pw_ptr` scrubbed & freed via `SecKeychainItemFreeContent`.
    let find_rc = unsafe {
        SecKeychainFindGenericPassword(
            ptr::null(),
            KEYCHAIN_SERVICE.len() as u32,
            KEYCHAIN_SERVICE.as_ptr(),
            KEYCHAIN_ACCOUNT.len() as u32,
            KEYCHAIN_ACCOUNT.as_ptr(),
            &mut pw_len,
            &mut pw_ptr,
            ptr::null_mut(),
        )
    };
    if find_rc == 0 && !pw_ptr.is_null() {
        let mut hex_bytes = unsafe {
            let slice = std::slice::from_raw_parts_mut(pw_ptr.cast::<u8>(), pw_len as usize);
            let copied = slice.to_vec();
            volatile_zero_slice(slice);
            let _ = SecKeychainItemFreeContent(ptr::null(), pw_ptr);
            copied
        };
        let decoded = std::str::from_utf8(&hex_bytes)
            .ok()
            .and_then(|s| decode_hex_64(s.trim()));
        volatile_zero_slice(&mut hex_bytes);
        if let Some(key_arr) = decoded {
            return Ok(ZeroizedMasterKey(key_arr));
        }
        return Err("macOS 钥匙串中的 NetGuard 主密钥格式无效".to_string());
    } else if !pw_ptr.is_null() {
        unsafe {
            let _ = SecKeychainItemFreeContent(ptr::null(), pw_ptr);
        }
    }

    // 3. Fail-Closed protection against silent vault destruction:
    //    - If `find_rc != ERR_SEC_ITEM_NOT_FOUND` (e.g. Keychain locked `-25308`, user canceled `-128`,
    //      or ACL/auth denied `-25293`), NEVER generate a replacement key when `vault.enc` exists or
    //      when Keychain already holds an inaccessible item!
    if vault_exists {
        return Err(format!(
            "现有加密节点保险库对应的 macOS 钥匙串主密钥暂不可读 (OSStatus={find_rc})，已拒绝生成新密钥以保护原数据。"
        ));
    }
    if find_rc != ERR_SEC_ITEM_NOT_FOUND && find_rc != -25308 {
        return Err(format!(
            "访问 macOS 登录钥匙串未获授权或钥匙串已锁定 (OSStatus={find_rc})。"
        ));
    }

    // 4. Fresh install (`!vault_exists`): generate a 64-byte master key.
    let mut raw_key = ZeroizedMasterKey([0u8; MASTER_KEY_LEN]);
    fill_os_random(&mut raw_key.0)?;
    let mut hex_encoded = encode_hex(&raw_key.0);

    // SAFETY: Passing valid UTF-8 hex bytes to `SecKeychainAddGenericPassword`.
    let add_rc = unsafe {
        SecKeychainAddGenericPassword(
            ptr::null_mut(),
            KEYCHAIN_SERVICE.len() as u32,
            KEYCHAIN_SERVICE.as_ptr(),
            KEYCHAIN_ACCOUNT.len() as u32,
            KEYCHAIN_ACCOUNT.as_ptr(),
            hex_encoded.len() as u32,
            hex_encoded.as_ptr().cast(),
            ptr::null_mut(),
        )
    };
    volatile_zero_slice(unsafe { hex_encoded.as_bytes_mut() });

    if add_rc != 0 {
        // Fallback strictly for headless SSH sessions without an unlocked GUI login Keychain (`!vault_exists`):
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&key_file)
            .map_err(|e| {
                format!("写入 macOS 钥匙串失败 (OSStatus={add_rc}) 且无法创建本地受保护密钥: {e}")
            })?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置密钥文件 0600 权限失败: {e}"))?;
        f.write_all(&raw_key.0)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("持久化保险库主密钥失败: {e}"))?;
    }

    Ok(raw_key)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex_64(s: &str) -> Option<[u8; MASTER_KEY_LEN]> {
    if s.len() != MASTER_KEY_LEN * 2 {
        return None;
    }
    let mut out = [0u8; MASTER_KEY_LEN];
    let bytes = s.as_bytes();
    for i in 0..MASTER_KEY_LEN {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub fn save_vault_encrypted_with<F>(
    vault: &VaultState,
    vault_path: &Path,
    seal_fn: F,
) -> Result<(), String>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    if let Some(parent) = vault_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建保险库目录失败: {e}"))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut plain = serde_json::to_vec(vault).map_err(|e| format!("序列化节点保险库失败: {e}"))?;
    let sealed_res = seal_fn(&plain);
    // Zero plaintext JSON buffer immediately after encryption using volatile writes!
    volatile_zero_slice(&mut plain);
    let ciphertext = sealed_res?;

    let tmp_path = vault_path.with_extension(format!("enc.{}.tmp", uuid::Uuid::new_v4()));
    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("创建保险库临时文件失败: {e}"))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置保险库 0600 权限失败: {e}"))?;
        f.write_all(&ciphertext)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("刷盘加密保险库失败: {e}"))?;
        fs::rename(&tmp_path, vault_path).map_err(|e| format!("原子提交加密保险库失败: {e}"))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn save_vault_encrypted(vault: &VaultState) -> Result<(), String> {
    if VAULT_LOCKED_OR_UNREADABLE.load(Ordering::SeqCst) {
        return Err(
            "现有加密节点保险库尚未解锁（请先在 macOS 钥匙串访问中解锁登录钥匙串并重启应用），已拒绝覆盖原保险库以防丢失已存节点。"
                .to_string(),
        );
    }
    let base = netguard_user_data_dir()
        .ok_or_else(|| "无法访问 ~/Library/Application Support/NetGuard".to_string())?;
    let vault_path = base.join("vault.enc");
    let vault_exists = fs::symlink_metadata(&vault_path).is_ok();
    let key = load_or_create_master_key(vault_exists)?;
    save_vault_encrypted_with(vault, &vault_path, |plain| seal_vault_bytes(&key.0, plain))
}

pub fn load_vault_encrypted() -> VaultState {
    let Some(base) = netguard_user_data_dir() else {
        return VaultState::default();
    };
    let vault_path = base.join("vault.enc");
    if fs::symlink_metadata(&vault_path).is_err() {
        VAULT_LOCKED_OR_UNREADABLE.store(false, Ordering::SeqCst);
        return VaultState::default();
    }
    let Ok(blob) = fs::read(&vault_path) else {
        VAULT_LOCKED_OR_UNREADABLE.store(true, Ordering::SeqCst);
        return VaultState::default();
    };
    let Ok(key) = load_or_create_master_key(true) else {
        VAULT_LOCKED_OR_UNREADABLE.store(true, Ordering::SeqCst);
        return VaultState::default();
    };
    let Ok(mut plain) = unseal_vault_bytes(&key.0, &blob) else {
        VAULT_LOCKED_OR_UNREADABLE.store(true, Ordering::SeqCst);
        return VaultState::default();
    };
    let parsed = match serde_json::from_slice::<VaultState>(&plain) {
        Ok(v) => {
            VAULT_LOCKED_OR_UNREADABLE.store(false, Ordering::SeqCst);
            v
        }
        Err(_) => {
            VAULT_LOCKED_OR_UNREADABLE.store(true, Ordering::SeqCst);
            VaultState::default()
        }
    };
    volatile_zero_slice(&mut plain);
    parsed
}

pub fn read_clipboard_unicode_text() -> Result<String, String> {
    let out = std::process::Command::new("/usr/bin/pbpaste")
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("读取 macOS 剪贴板失败: {e}"))?;
    if !out.status.success() {
        return Err("无法读取 macOS 剪贴板内容。".to_string());
    }
    if out.stdout.len() > 8 * 1024 * 1024 {
        return Err("剪贴板文本超出 8 MiB 安全上限。".to_string());
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| "剪贴板内容不是有效的 UTF-8 文本。".to_string())?;
    if text.trim().is_empty() {
        return Err("当前剪贴板为空或不包含文本内容。".to_string());
    }
    Ok(text)
}

pub fn posix_single_quote(arg: &str) -> Result<String, String> {
    if arg.contains('\0')
        || arg.contains('\r')
        || arg.contains('\n')
        || arg.contains('\u{2028}')
        || arg.contains('\u{2029}')
    {
        return Err("提权命令参数包含非法控制字符。".to_string());
    }
    Ok(format!("'{}'", arg.replace('\'', "'\\''")))
}

fn escape_applescript_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Trigger macOS native Touch ID / Administrator password prompt via `/usr/bin/osascript -` over stdin.
/// All sensitive IPC payloads live in `0600` `ZeroizingTempFile`s; only safe file paths are passed here.
pub async fn run_elevated_executable(
    exe: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<i32, String> {
    let exe_str = exe
        .to_str()
        .ok_or_else(|| "提权程序路径不是有效 UTF-8".to_string())?;
    let mut parts = vec![posix_single_quote(exe_str)?];
    for a in args {
        parts.push(posix_single_quote(a)?);
    }
    let shell_cmd = parts.join(" ");
    let applescript = format!(
        "do shell script \"{}\" with prompt \"NetGuard 需要管理员权限以配置内核级网络隔离防护。\" with administrator privileges\n",
        escape_applescript_string(&shell_cmd)
    );

    let mut child = tokio::process::Command::new("/usr/bin/osascript")
        .arg("-")
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法启动 macOS 系统授权组件 osascript: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(applescript.as_bytes())
            .await
            .map_err(|e| format!("写入 macOS 授权指令失败: {e}"))?;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| "等待 macOS 管理员授权超时（已自动终止挂起的授权请求）。".to_string())?
        .map_err(|e| format!("等待 macOS 管理员授权失败: {e}"))?;

    if output.status.success() {
        return Ok(0);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lower_err = stderr.to_ascii_lowercase();
    if stderr.contains("(-128)")
        || stderr.contains("(-60006)")
        || lower_err.contains("user canceled")
        || lower_err.contains("user cancelled")
        || stderr.contains("用户已取消")
        || stderr.contains("用户取消")
        || stderr.contains("使用者已取消")
    {
        return Err("已取消管理员授权，本次操作未执行。".to_string());
    }
    if stderr.contains("(-60005)") || lower_err.contains("authorization was denied") {
        return Err("管理员身份验证未通过，请确认当前账户具有 macOS 管理员权限。".to_string());
    }
    if stderr.contains("(-60007)") {
        return Err(
            "当前会话不允许弹出图形化授权窗口（SSH 远程终端请直接使用 sudo netguard-ctl）。"
                .to_string(),
        );
    }
    let code = output.status.code().unwrap_or(1);
    let detail = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("特权子命令返回非零退出码");
    Err(format!("特权操作执行失败 (exit={code}): {detail}"))
}

pub fn resolve_daemon_binary_macos() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("netguardd");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let installed = PathBuf::from("/Library/PrivilegedHelperTools/netguardd");
    if installed.is_file() {
        return Some(installed);
    }
    None
}

pub fn resolve_ctl_binary_macos() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("netguard-ctl");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    let installed = PathBuf::from("/usr/local/bin/netguard-ctl");
    if installed.is_file() {
        return installed;
    }
    PathBuf::from("/usr/local/bin/netguard-ctl")
}

/// Select the best official GitHub Release asset for macOS (`aarch64` Apple Silicon or `x86_64` Intel).
pub fn pick_macos_release_asset(
    engine: EngineKind,
    arch: &str,
    assets: &[serde_json::Value],
) -> Option<(String, String)> {
    let is_arm = arch == "aarch64" || arch == "arm64";
    let mut candidates: Vec<(i32, String, String)> = Vec::new();

    for a in assets {
        let Some(name) = a.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(url) = a
            .get("browser_download_url")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".dgst")
            || lower.ends_with(".sha256")
            || lower.ends_with(".txt")
            || lower.ends_with(".sig")
        {
            continue;
        }
        let is_archive =
            lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".gz");
        if !is_archive {
            continue;
        }

        let score = match engine {
            EngineKind::Xray => {
                if is_arm {
                    if lower == "xray-macos-arm64-v8a.zip" {
                        100
                    } else if lower.contains("macos-arm64") && lower.ends_with(".zip") {
                        85
                    } else {
                        0
                    }
                } else if lower == "xray-macos-64.zip" {
                    100
                } else if lower.contains("macos-64") && lower.ends_with(".zip") {
                    85
                } else {
                    0
                }
            }
            EngineKind::V2Ray => {
                if is_arm {
                    if lower == "v2ray-macos-arm64-v8a.zip" {
                        100
                    } else if lower.contains("macos-arm64") && lower.ends_with(".zip") {
                        85
                    } else {
                        0
                    }
                } else if lower == "v2ray-macos-64.zip" {
                    100
                } else if lower.contains("macos-64") && lower.ends_with(".zip") {
                    85
                } else {
                    0
                }
            }
            EngineKind::Mihomo => {
                if lower.contains("go120") || lower.contains("go122") || lower.contains("pkg") {
                    0
                } else if is_arm {
                    if lower.starts_with("mihomo-darwin-arm64-v") && lower.ends_with(".gz") {
                        100
                    } else if lower.starts_with("mihomo-darwin-arm64-") && lower.ends_with(".gz") {
                        85
                    } else {
                        0
                    }
                } else if lower.starts_with("mihomo-darwin-amd64-compatible-")
                    && lower.ends_with(".gz")
                {
                    100
                } else if lower.starts_with("mihomo-darwin-amd64-v") && lower.ends_with(".gz") {
                    90
                } else if lower.contains("darwin-amd64") && lower.ends_with(".gz") {
                    80
                } else {
                    0
                }
            }
            EngineKind::SingBox => {
                if lower.contains("legacy") {
                    0
                } else if is_arm {
                    if lower.contains("darwin-arm64.tar.gz") {
                        100
                    } else if lower.contains("darwin-arm64") {
                        80
                    } else {
                        0
                    }
                } else if lower.contains("darwin-amd64.tar.gz") {
                    100
                } else if lower.contains("darwin-amd64") {
                    80
                } else {
                    0
                }
            }
            EngineKind::CustomBinary => 0,
        };
        if score > 0 {
            candidates.push((score, name.to_string(), url.to_string()));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    candidates.into_iter().next().map(|(_, n, u)| (n, u))
}

fn find_extracted_macos_binary(root: &Path, engine: EngineKind) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push(p);
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let matched = match engine {
                EngineKind::Xray => name == "xray",
                EngineKind::V2Ray => name == "v2ray",
                EngineKind::Mihomo => name == "mihomo" || name.starts_with("mihomo-darwin-"),
                EngineKind::SingBox => name == "sing-box",
                EngineKind::CustomBinary => false,
            };
            if matched {
                return Some(p);
            }
        }
    }
    None
}

async fn curl_fetch_to_vec(
    url: &str,
    accept: Option<&str>,
    max_bytes: usize,
    max_secs: u64,
) -> Result<Vec<u8>, String> {
    if url.contains('"') || url.chars().any(char::is_control) {
        return Err("下载链接包含非法字符".to_string());
    }
    let mut cmd = tokio::process::Command::new("/usr/bin/curl");
    cmd.kill_on_drop(true).args([
        "-fsSL",
        "--connect-timeout",
        "15",
        "--max-time",
        &max_secs.to_string(),
        "--max-filesize",
        &max_bytes.to_string(),
        "-H",
        "User-Agent: NetGuard/0.1 (macOS)",
    ]);
    if let Some(acc) = accept {
        cmd.args(["-H", &format!("Accept: {acc}")]);
    }
    cmd.args(["--config", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());

    let mut child = cmd.spawn().map_err(|e| format!("启动 curl 失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin
            .write_all(format!("url = \"{url}\"\n").as_bytes())
            .await;
        let _ = stdin.shutdown().await;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("等待下载响应失败: {e}"))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err("网络请求失败或响应为空".to_string());
    }
    Ok(out.stdout)
}

pub async fn download_and_install_macos_engine(engine: EngineKind) -> Result<(), String> {
    let (repo, target_name, ctl_arg) = match engine {
        EngineKind::Xray => ("XTLS/Xray-core", "xray", "xray"),
        EngineKind::V2Ray => ("v2fly/v2ray-core", "v2ray", "v2ray"),
        EngineKind::Mihomo => ("MetaCubeX/mihomo", "mihomo", "mihomo"),
        EngineKind::SingBox => ("SagerNet/sing-box", "sing-box", "singbox"),
        EngineKind::CustomBinary => {
            return Err("CustomBinary 请手动指定本地自定义二进制路径。".to_string());
        }
    };

    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let meta_bytes = curl_fetch_to_vec(
        &api_url,
        Some("application/vnd.github+json"),
        4 * 1024 * 1024,
        30,
    )
    .await
    .map_err(|_| {
        format!(
            "无法连接 GitHub 获取 {repo} 最新版本（可先开启本机代理后重试，或使用 brew install / 手动放入 /Library/Application Support/NetGuard/engines）。"
        )
    })?;

    let meta_json: serde_json::Value = serde_json::from_slice(&meta_bytes)
        .map_err(|_| "解析 GitHub Release 元数据失败。".to_string())?;
    let assets = meta_json
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "GitHub Release 未包含可下载资产。".to_string())?;
    let (asset_name, download_url) =
        pick_macos_release_asset(engine, std::env::consts::ARCH, assets).ok_or_else(|| {
            format!(
                "未在 {repo} 最新发布中找到 macOS ({}) 安装包。",
                std::env::consts::ARCH
            )
        })?;

    let expected_sha256: Option<String> = assets.iter().find_map(|a| {
        let n = a.get("name").and_then(serde_json::Value::as_str)?;
        if n != asset_name {
            return None;
        }
        let digest = a.get("digest").and_then(serde_json::Value::as_str)?;
        let hex = digest.strip_prefix("sha256:")?.trim();
        (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hex.to_ascii_lowercase())
    });

    let lower_asset = asset_name.to_ascii_lowercase();
    let archive_ext = if lower_asset.ends_with(".tar.gz") {
        ".tar.gz"
    } else if lower_asset.ends_with(".zip") {
        ".zip"
    } else if lower_asset.ends_with(".gz") {
        ".gz"
    } else {
        return Err(format!("不支持的归档格式: {asset_name}"));
    };

    let channel_base = private_ipc_channel_dir()?;
    let stage_dir = channel_base.join(format!("dl-{}", uuid::Uuid::new_v4()));
    let extract_dir = stage_dir.join("extract");
    fs::create_dir_all(&extract_dir).map_err(|e| format!("创建受保护下载目录失败: {e}"))?;
    let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));

    let archive_path = stage_dir.join(format!("engine-archive{archive_ext}"));
    let archive_bytes = match curl_fetch_to_vec(&download_url, None, 150 * 1024 * 1024, 180).await {
        Ok(b) => b,
        Err(_) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(format!("下载 {asset_name} 超时或失败。"));
        }
    };
    if let Err(e) = fs::write(&archive_path, &archive_bytes) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!("写入下载缓存失败: {e}"));
    }
    if let Some(ref exp_sha) = expected_sha256 {
        let actual_sha = guard_policy::sha256_file(&archive_path).map_err(|e| {
            let _ = fs::remove_dir_all(&stage_dir);
            format!("计算下载包 SHA-256 失败: {e}")
        })?;
        if !actual_sha.eq_ignore_ascii_case(exp_sha) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(format!(
                "核心安装包 {asset_name} 的 SHA-256 校验未通过（期望 {exp_sha}，实际 {actual_sha}）！"
            ));
        }
    }

    let extract_ok = if archive_ext == ".zip" {
        tokio::process::Command::new("/usr/bin/ditto")
            .kill_on_drop(true)
            .args(["-x", "-k"])
            .arg(&archive_path)
            .arg(&extract_dir)
            .status()
            .await
            .is_ok_and(|s| s.success())
    } else if archive_ext == ".tar.gz" {
        tokio::process::Command::new("/usr/bin/tar")
            .kill_on_drop(true)
            .arg("-xzf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&extract_dir)
            .status()
            .await
            .is_ok_and(|s| s.success())
    } else if archive_ext == ".gz" {
        let out_bin = extract_dir.join(target_name);
        match tokio::process::Command::new("/usr/bin/gunzip")
            .kill_on_drop(true)
            .arg("-c")
            .arg(&archive_path)
            .output()
            .await
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                fs::write(&out_bin, &o.stdout).is_ok()
            }
            _ => false,
        }
    } else {
        false
    };

    if !extract_ok {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!("解压官方核心包 {asset_name} 失败。"));
    }

    let Some(found_bin) = find_extracted_macos_binary(&extract_dir, engine) else {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!("安装包中未找到预期的 {target_name} 可执行文件。"));
    };
    let _ = fs::set_permissions(&found_bin, fs::Permissions::from_mode(0o755));

    let ctl_bin = resolve_ctl_binary_macos();
    let Some(found_str) = found_bin.to_str().map(ToString::to_string) else {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err("解压后的二进制路径包含无效 UTF-8 字符。".to_string());
    };
    let install_res = run_elevated_executable(
        &ctl_bin,
        &[
            "install-engine",
            "--engine",
            ctl_arg,
            "--source",
            &found_str,
        ],
        Duration::from_secs(60),
    )
    .await;
    let _ = fs::remove_dir_all(&stage_dir);

    install_res.map(|_| ())
}

pub fn locate_chromium_browser_macos() -> Option<(&'static str, PathBuf)> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.push(home.join("Applications"));
    }
    let bundles = [
        (
            "Google Chrome",
            "Google Chrome.app/Contents/MacOS/Google Chrome",
        ),
        (
            "Microsoft Edge",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ),
        (
            "Brave Browser",
            "Brave Browser.app/Contents/MacOS/Brave Browser",
        ),
        ("Chromium", "Chromium.app/Contents/MacOS/Chromium"),
    ];
    for root in &roots {
        for (label, rel) in bundles {
            let candidate = root.join(rel);
            if candidate.is_file() {
                return Some((label, candidate));
            }
        }
    }
    None
}

pub fn spawn_aligned_chromium_macos(
    browser_exe: &Path,
    profile_dir: &Path,
    clean_tz: &str,
    posix_locale: &str,
    lang_tag: &str,
    accept_lang: &str,
) -> Result<std::process::Child, std::io::Error> {
    std::process::Command::new(browser_exe)
        .env("TZ", clean_tz)
        .env("LANG", posix_locale)
        .env("LC_ALL", posix_locale)
        // Cocoa `NSArgumentDomain` volatile override: sets Chromium's macOS UI/JS/Accept-Language
        // locale strictly for this process without writing to system `NSUserDefaults`.
        .arg("-AppleLanguages")
        .arg(format!("({lang_tag})"))
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("--remote-debugging-port=0")
        .arg("--disable-blink-features=AutomationControlled")
        .arg(format!("--lang={lang_tag}"))
        .arg(format!("--accept-lang={accept_lang}"))
        .arg("--webrtc-ip-handling-policy=disable_non_proxied_udp")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("about:blank")
        .spawn()
}

pub async fn close_legacy_unshielded_aligned_browser_macos() {
    let _ = tokio::process::Command::new("/usr/bin/pkill")
        .kill_on_drop(true)
        .args(["-f", "aligned-browser-profile"])
        .status()
        .await;
}

pub async fn launch_aligned_terminal_macos(
    clean_tz: &str,
    posix_locale: &str,
) -> Result<String, String> {
    let tz_q = posix_single_quote(clean_tz)?;
    let loc_q = posix_single_quote(posix_locale)?;
    let channel_dir = private_ipc_channel_dir()?;
    let cmd_path = channel_dir.join(format!("ng-aligned-term-{}.command", uuid::Uuid::new_v4()));

    // Launch via a self-deleting `0700` `.command` file opened through LaunchServices (`open -a Terminal`):
    // 1. Avoids AppleEvents TCC Automation `-1743` failures.
    // 2. Opens ONLY the single aligned Terminal window even when `Terminal.app` was completely closed
    //    (preventing `activate` + `do script` from opening a second unaligned host-locale window!).
    let script_body = format!(
        "#!/bin/zsh\n\
         rm -f \"$0\"\n\
         [ -f /etc/zprofile ] && source /etc/zprofile >/dev/null 2>&1 || true\n\
         [ -f \"$HOME/.zprofile\" ] && source \"$HOME/.zprofile\" >/dev/null 2>&1 || true\n\
         export TZ={tz_q} LANG={loc_q} LC_ALL={loc_q}\n\
         clear\n\
         printf '\\033[36m[NetGuard 防关联隔离终端]\\033[0m 当前窗口进程已对齐 TZ=%s / LANG=%s（Claude Code / Node.js / Python 原生生效，未修改 macOS 系统真实时区与语言）\\n\\n' \"$TZ\" \"$LANG\"\n\
         exec env TZ={tz_q} LANG={loc_q} LC_ALL={loc_q} \"${{SHELL:-/bin/zsh}}\" -i\n"
    );
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o700)
        .open(&cmd_path)
        .map_err(|e| format!("创建防关联终端启动脚本失败: {e}"))?;
    f.set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("设置终端脚本权限失败: {e}"))?;
    f.write_all(script_body.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("写入终端启动脚本失败: {e}"))?;
    drop(f);

    let status = tokio::process::Command::new("/usr/bin/open")
        .kill_on_drop(true)
        .args(["-a", "Terminal"])
        .arg(&cmd_path)
        .status()
        .await
        .map_err(|e| {
            let _ = fs::remove_file(&cmd_path);
            format!("无法打开 macOS Terminal.app: {e}")
        })?;
    if !status.success() {
        let _ = fs::remove_file(&cmd_path);
        return Err("启动防关联 Terminal 窗口失败。".to_string());
    }
    Ok(format!(
        "已打开独立防关联 macOS Terminal 窗口（TZ={clean_tz}, LANG={posix_locale}，仅对该终端窗口内启动的程序生效）。"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_crypto_aead_roundtrip_and_tamper_rejection() {
        let mut key = [0u8; MASTER_KEY_LEN];
        fill_os_random(&mut key).expect("urandom works");
        let secret_json = br#"{"nodes":[{"uuid":"85c56e70-657d-4a70-bbd4-32a0bd34f9b6"}]}"#;

        let mut sealed = seal_vault_bytes(&key, secret_json).expect("seal succeeds");
        assert_ne!(&sealed, secret_json);
        let unsealed = unseal_vault_bytes(&key, &sealed).expect("unseal succeeds");
        assert_eq!(unsealed, secret_json);

        // Flip 1 bit in ciphertext -> MAC verification MUST reject!
        let mid = VAULT_MAGIC.len() + AES_BLOCK_LEN + 2;
        sealed[mid] ^= 0x01;
        assert!(unseal_vault_bytes(&key, &sealed).is_err());
        sealed[mid] ^= 0x01;

        // Flip 1 bit in trailing HMAC -> MUST reject!
        let last = sealed.len() - 1;
        sealed[last] ^= 0x80;
        assert!(unseal_vault_bytes(&key, &sealed).is_err());
    }

    #[test]
    fn atomic_vault_save_cleans_up_tmp_on_failure_and_persists_0600() {
        let dir = std::env::temp_dir().join(format!("ng-mac-vault-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.enc");

        let err = save_vault_encrypted_with(&VaultState::default(), &vault_path, |_| {
            Err("simulated seal error".into())
        });
        assert!(err.is_err());
        assert!(!vault_path.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        let mut key = [0u8; MASTER_KEY_LEN];
        fill_os_random(&mut key).unwrap();
        save_vault_encrypted_with(&VaultState::default(), &vault_path, |plain| {
            seal_vault_bytes(&key, plain)
        })
        .expect("atomic save succeeds");
        let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zeroizing_temp_file_enforces_0600_and_removes_on_drop() {
        let path = std::env::temp_dir().join(format!("ng-mac-zero-{}.json", uuid::Uuid::new_v4()));
        {
            let guard = ZeroizingTempFile::create_protected(path.clone(), b"top-secret").unwrap();
            let mode = fs::metadata(guard.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            assert_eq!(fs::read(guard.path()).unwrap(), b"top-secret");
            // `create_new(true)` must reject overwriting an already-existing file or symlink!
            assert!(ZeroizingTempFile::create_protected(path.clone(), b"collide").is_err());
        }
        assert!(!path.exists());
    }

    #[test]
    fn selects_macos_release_assets_for_apple_silicon_and_intel() {
        let assets = serde_json::json!([
            { "name": "Xray-macos-64.zip", "browser_download_url": "https://example.com/x64.zip" },
            { "name": "Xray-macos-arm64-v8a.zip", "browser_download_url": "https://example.com/arm64.zip" },
            { "name": "mihomo-darwin-arm64-v1.19.0.gz", "browser_download_url": "https://example.com/m-arm.gz" },
            { "name": "mihomo-darwin-amd64-compatible-v1.19.0.gz", "browser_download_url": "https://example.com/m-x64.gz" },
            { "name": "sing-box-1.11.0-darwin-arm64.tar.gz", "browser_download_url": "https://example.com/sb-arm.tar.gz" }
        ]);
        let arr = assets.as_array().unwrap();
        assert_eq!(
            pick_macos_release_asset(EngineKind::Xray, "aarch64", arr)
                .unwrap()
                .0,
            "Xray-macos-arm64-v8a.zip"
        );
        assert_eq!(
            pick_macos_release_asset(EngineKind::Xray, "x86_64", arr)
                .unwrap()
                .0,
            "Xray-macos-64.zip"
        );
        assert_eq!(
            pick_macos_release_asset(EngineKind::Mihomo, "aarch64", arr)
                .unwrap()
                .0,
            "mihomo-darwin-arm64-v1.19.0.gz"
        );
        assert_eq!(
            pick_macos_release_asset(EngineKind::Mihomo, "x86_64", arr)
                .unwrap()
                .0,
            "mihomo-darwin-amd64-compatible-v1.19.0.gz"
        );
        assert_eq!(
            pick_macos_release_asset(EngineKind::SingBox, "aarch64", arr)
                .unwrap()
                .0,
            "sing-box-1.11.0-darwin-arm64.tar.gz"
        );
    }

    #[test]
    fn posix_single_quote_neutralizes_shell_metacharacters() {
        assert_eq!(
            posix_single_quote("/Library/Application Support/NetGuard/it's here").unwrap(),
            "'/Library/Application Support/NetGuard/it'\\''s here'"
        );
        assert!(posix_single_quote("bad\nline").is_err());
        assert!(posix_single_quote("bad\u{2028}line").is_err());
    }
}
