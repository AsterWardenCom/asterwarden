//! Zero-Plaintext Encrypted Local Storage & Offline Demo Vault Builder
//!
//! Security Invariant:
//! - ONLY ciphertext (`SyncResponse` + `protected_user_key`) and non-secret metadata are persisted.
//! - Master Password and decrypted UserKey are NEVER written to disk.

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

#[cfg(test)]
pub(crate) static TEST_DATA_DIR_MUTEX: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

static DATA_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

pub(crate) fn ensure_secure_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Refusing symlink data directory",
                    ));
                }
                if !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Data directory path exists and is not a directory",
                    ));
                }
                if (meta.permissions().mode() & 0o777) != 0o700 {
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Override the encrypted SQLite & state directory (required on Android `filesDir` and iOS App Group containers).
pub fn set_data_dir_override(dir: PathBuf) {
    let _ = ensure_secure_dir(&dir);
    let _ = DATA_DIR_OVERRIDE.set(dir);
}

use crate::crypto::{
    encrypt_bytes, encrypt_string, make_master_key, stretch_master_key, CryptoError, SymmetricKey,
};
use crate::types::{
    AccountMetadata, KdfConfig, RawCard, RawCipher, RawFolder, RawIdentity, RawLogin, RawLoginUri,
    RawProfile, ServerConfig, ServerPreset, SyncResponse,
};

pub const DEMO_EMAIL: &str = "demo@asterwarden.local";
pub const DEMO_PASSWORD: &str = "aster-demo-password";

#[derive(Debug, Clone, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct StoredTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedDiskState {
    pub account: AccountMetadata,
    pub protected_user_key: String,
    pub tokens: Option<StoredTokens>,
    pub encrypted_sync: SyncResponse,
}

fn resolve_default_data_dir_with(
    proj_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
) -> std::io::Result<PathBuf> {
    if let Some(dir) = proj_dir {
        return Ok(dir);
    }
    if let Some(home) = home_dir.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(home.join(".local").join("share").join("asterwarden"));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "Unable to determine secure AsterWarden data directory (HOME is unset; refusing /tmp fallback)",
    ))
}

pub fn data_dir() -> PathBuf {
    if let Some(custom) = DATA_DIR_OVERRIDE.get() {
        let _ = ensure_secure_dir(custom);
        return custom.clone();
    }
    let proj_dir = ProjectDirs::from("dev", "AsterWarden", "AsterWarden")
        .map(|p| p.data_local_dir().to_path_buf());
    let home_dir = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let dir = resolve_default_data_dir_with(proj_dir, home_dir)
        .expect("Unable to determine secure AsterWarden data directory");
    let _ = ensure_secure_dir(&dir);
    dir
}

pub fn state_file_path() -> PathBuf {
    data_dir().join("vault.encrypted.json")
}

pub fn state_file_path_string() -> String {
    state_file_path().display().to_string()
}

/// Protect a local secret string using OS-level user-bound encryption (Windows DPAPI, macOS Keychain,
/// Linux Secret Service, or Android sandbox key). Fails closed without plaintext fallback.
pub fn protect_local_secret(plaintext: &str) -> Result<String, String> {
    dpapi::protect(plaintext)
}

/// Unprotect a local secret string protected by `protect_local_secret`. Fails closed on missing prefix or error.
pub fn unprotect_local_secret(value: &str) -> Result<String, String> {
    dpapi::unprotect(value)
}

/// Sanitize a remote/untrusted attachment filename into a single safe file name
/// stripped of path separators, traversal segments, control chars, and Windows reserved device names.
pub fn sanitize_attachment_filename(raw: &str) -> String {
    let last_segment = raw
        .split(['/', '\\'])
        .rev()
        .find(|seg| !seg.trim().is_empty())
        .unwrap_or("");
    let mut cleaned: String = last_segment
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .collect();
    cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_string();
    if cleaned.is_empty()
        || cleaned == "."
        || cleaned == ".."
        || cleaned.chars().all(|c| c == '.')
    {
        return "attachment.bin".to_string();
    }
    let stem = cleaned.split('.').next().unwrap_or("");
    let is_reserved = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        cleaned = format!("_{cleaned}");
    }
    if cleaned.chars().count() > 200 {
        cleaned = cleaned.chars().take(200).collect();
        cleaned = cleaned.trim_end_matches(['.', ' ']).to_string();
        if cleaned.is_empty() {
            return "attachment.bin".to_string();
        }
    }
    cleaned
}

/// Write sensitive export or attachment bytes to a private file (`0o600` on Unix),
/// refusing symlinks and avoiding world-readable intermediate creation.
pub fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_secure_dir(parent)?;
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Refusing symlink target file",
            ));
        }
        Ok(meta) if meta.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Target path is a directory",
            ));
        }
        _ => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
}

/// Resolve an attachment target path inside `base_dir`, enforcing single-component containment.
pub fn resolve_safe_attachment_path(
    base_dir: &std::path::Path,
    raw_file_name: &str,
) -> std::io::Result<PathBuf> {
    let safe_name = sanitize_attachment_filename(raw_file_name);
    let target = base_dir.join(&safe_name);
    if target.parent() != Some(base_dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid attachment target path",
        ));
    }
    Ok(target)
}

#[cfg(target_os = "windows")]
mod dpapi {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use std::ffi::c_void;
    use std::ptr;
    use zeroize::Zeroize;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    pub fn protect(plaintext: &str) -> Result<String, String> {
        let mut bytes = plaintext.as_bytes().to_vec();
        let cb_data = u32::try_from(bytes.len()).map_err(|_| {
            bytes.zeroize();
            "Secret exceeds DPAPI size limit".to_string()
        })?;
        let in_blob = DataBlob {
            cb_data,
            pb_data: bytes.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        bytes.zeroize();
        if ok != 0 && !out_blob.pb_data.is_null() {
            let slice =
                unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
            let encoded = format!("dpapi:{}", B64.encode(slice));
            unsafe {
                LocalFree(out_blob.pb_data as *mut c_void);
            }
            Ok(encoded)
        } else {
            Err("Windows DPAPI protection failed".to_string())
        }
    }

    pub fn unprotect(value: &str) -> Result<String, String> {
        let Some(b64) = value.strip_prefix("dpapi:") else {
            return Err("Missing dpapi prefix".to_string());
        };
        let mut raw = B64
            .decode(b64.trim())
            .map_err(|_| "Invalid dpapi base64 payload".to_string())?;
        let cb_data = u32::try_from(raw.len()).map_err(|_| {
            raw.zeroize();
            "DPAPI payload exceeds size limit".to_string()
        })?;
        let in_blob = DataBlob {
            cb_data,
            pb_data: raw.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        raw.zeroize();
        if ok != 0 && !out_blob.pb_data.is_null() {
            let slice =
                unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
            let out = std::str::from_utf8(slice)
                .map(str::to_string)
                .map_err(|_| "Invalid UTF-8 in DPAPI payload".to_string());
            unsafe {
                std::ptr::write_bytes(out_blob.pb_data, 0, out_blob.cb_data as usize);
                LocalFree(out_blob.pb_data as *mut c_void);
            }
            out
        } else {
            Err("Windows DPAPI unprotection failed".to_string())
        }
    }
}

#[cfg(all(not(target_os = "windows"), any(test, feature = "test-keystore")))]
mod dpapi {
    use crate::crypto::{decrypt_bytes_authenticated, encrypt_bytes, SymmetricKey};
    use std::sync::OnceLock;
    use zeroize::Zeroize;

    fn test_key() -> &'static SymmetricKey {
        static KEY: OnceLock<SymmetricKey> = OnceLock::new();
        KEY.get_or_init(SymmetricKey::generate)
    }

    pub fn protect(plaintext: &str) -> Result<String, String> {
        let ct = encrypt_bytes(plaintext.as_bytes(), test_key()).map_err(|e| e.to_string())?;
        Ok(format!("testkey:{ct}"))
    }

    pub fn unprotect(value: &str) -> Result<String, String> {
        let ct = value
            .strip_prefix("testkey:")
            .ok_or_else(|| "Missing testkey prefix".to_string())?;
        let mut plain = decrypt_bytes_authenticated(ct, test_key()).map_err(|e| e.to_string())?;
        let res = String::from_utf8(plain.clone())
            .map_err(|_| "Invalid UTF-8 in testkey payload".to_string());
        plain.zeroize();
        res
    }
}

#[cfg(all(target_os = "macos", not(any(test, feature = "test-keystore"))))]
mod dpapi {
    use crate::crypto::{decrypt_bytes_authenticated, encrypt_bytes, SymmetricKey};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    use zeroize::{Zeroize, Zeroizing};

    const KEYCHAIN_SERVICE: &str = "com.asterwarden.local-store";
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    fn account_id() -> String {
        hex::encode(Sha256::digest(
            super::data_dir().to_string_lossy().as_bytes(),
        ))
    }

    fn get_or_create_key(create: bool) -> Result<SymmetricKey, String> {
        let account = account_id();
        match security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, &account) {
            Ok(mut raw) => {
                let mut text = String::from_utf8(raw.clone()).map_err(|_| {
                    raw.zeroize();
                    "Invalid UTF-8 in macOS Keychain key".to_string()
                })?;
                raw.zeroize();
                let mut decoded = B64.decode(text.trim()).map_err(|_| {
                    text.zeroize();
                    "Invalid base64 in macOS Keychain key".to_string()
                })?;
                text.zeroize();
                let key = SymmetricKey::from_bytes(&decoded).map_err(|e| e.to_string());
                decoded.zeroize();
                key
            }
            Err(e) if create && e.code() == ERR_SEC_ITEM_NOT_FOUND => {
                let key = SymmetricKey::generate();
                let mut raw = key.to_bytes();
                let b64 = Zeroizing::new(B64.encode(&raw));
                raw.zeroize();
                security_framework::passwords::set_generic_password(
                    KEYCHAIN_SERVICE,
                    &account,
                    b64.as_bytes(),
                )
                .map_err(|err| format!("Failed to store macOS Keychain key: {err}"))?;
                Ok(key)
            }
            Err(e) => Err(format!("macOS Keychain unavailable: {e}")),
        }
    }

    pub fn protect(plaintext: &str) -> Result<String, String> {
        let key = get_or_create_key(true)?;
        let ct = encrypt_bytes(plaintext.as_bytes(), &key).map_err(|e| e.to_string())?;
        Ok(format!("keychain:{ct}"))
    }

    pub fn unprotect(value: &str) -> Result<String, String> {
        let ct = value
            .strip_prefix("keychain:")
            .ok_or_else(|| "Missing keychain prefix".to_string())?;
        let key = get_or_create_key(false)?;
        let mut plain = decrypt_bytes_authenticated(ct, &key).map_err(|e| e.to_string())?;
        let res = String::from_utf8(plain.clone())
            .map_err(|_| "Invalid UTF-8 in keychain payload".to_string());
        plain.zeroize();
        res
    }
}

#[cfg(all(target_os = "linux", not(any(test, feature = "test-keystore"))))]
mod dpapi {
    use crate::crypto::{decrypt_bytes_authenticated, encrypt_bytes, SymmetricKey};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::sync::OnceLock;
    use zeroize::{Zeroize, Zeroizing};

    fn profile_id() -> String {
        hex::encode(Sha256::digest(
            super::data_dir().to_string_lossy().as_bytes(),
        ))
    }

    fn decode_b64_key(raw_text: &str) -> Result<SymmetricKey, String> {
        let mut decoded = B64
            .decode(raw_text.trim())
            .map_err(|_| "Invalid base64 in Linux keyring key".to_string())?;
        let key = SymmetricKey::from_bytes(&decoded).map_err(|e| e.to_string());
        decoded.zeroize();
        key
    }

    /// Runtime `dlopen` binding to `libsecret-1.so.0` + `libglib-2.0.so.0` (both preinstalled on
    /// Ubuntu Desktop and required by Electron). Uses the exact `org.freedesktop.Secret.Generic`
    /// schema (`SECRET_SCHEMA_DONT_MATCH_NAME = 2`) so keys are 100% interoperable with
    /// `secret-tool` without requiring the `libsecret-tools` CLI package to be installed.
    mod libsecret_dl {
        use super::*;

        const RTLD_LAZY: c_int = 0x0001;
        const RTLD_LOCAL: c_int = 0x0000;
        const SECRET_SCHEMA_DONT_MATCH_NAME: c_int = 2;

        #[link(name = "dl")]
        unsafe extern "C" {
            fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
            fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        }

        type GHashTableNew = unsafe extern "C" fn(*const c_void, *const c_void) -> *mut c_void;
        type GHashTableInsert =
            unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int;
        type GHashTableUnref = unsafe extern "C" fn(*mut c_void);
        type GClearError = unsafe extern "C" fn(*mut *mut c_void);
        type SecretSchemaNewv =
            unsafe extern "C" fn(*const c_char, c_int, *mut c_void) -> *mut c_void;
        type SecretSchemaUnref = unsafe extern "C" fn(*mut c_void);
        type SecretPasswordLookupvSync = unsafe extern "C" fn(
            *const c_void,
            *mut c_void,
            *mut c_void,
            *mut *mut c_void,
        ) -> *mut c_char;
        type SecretPasswordStorevSync = unsafe extern "C" fn(
            *const c_void,
            *mut c_void,
            *const c_char,
            *const c_char,
            *const c_char,
            *mut c_void,
            *mut *mut c_void,
        ) -> c_int;
        type SecretPasswordFree = unsafe extern "C" fn(*mut c_char);

        struct Api {
            g_str_hash: *const c_void,
            g_str_equal: *const c_void,
            g_hash_table_new: GHashTableNew,
            g_hash_table_insert: GHashTableInsert,
            g_hash_table_unref: GHashTableUnref,
            g_clear_error: GClearError,
            secret_schema_newv: SecretSchemaNewv,
            secret_schema_unref: SecretSchemaUnref,
            secret_password_lookupv_sync: SecretPasswordLookupvSync,
            secret_password_storev_sync: SecretPasswordStorevSync,
            secret_password_free: SecretPasswordFree,
        }

        unsafe impl Send for Api {}
        unsafe impl Sync for Api {}

        unsafe fn load_sym(handle: *mut c_void, name: &[u8]) -> Option<*mut c_void> {
            let sym = unsafe { dlsym(handle, name.as_ptr() as *const c_char) };
            if sym.is_null() {
                None
            } else {
                Some(sym)
            }
        }

        fn api() -> Option<&'static Api> {
            static API: OnceLock<Option<Api>> = OnceLock::new();
            API.get_or_init(|| unsafe {
                // Intentionally never dlclose GLib / libsecret (GObject registers static types).
                let glib = dlopen(c"libglib-2.0.so.0".as_ptr(), RTLD_LAZY | RTLD_LOCAL);
                let secret = dlopen(c"libsecret-1.so.0".as_ptr(), RTLD_LAZY | RTLD_LOCAL);
                if glib.is_null() || secret.is_null() {
                    return None;
                }
                Some(Api {
                    g_str_hash: load_sym(glib, b"g_str_hash\0")?,
                    g_str_equal: load_sym(glib, b"g_str_equal\0")?,
                    g_hash_table_new: std::mem::transmute::<*mut c_void, GHashTableNew>(
                        load_sym(glib, b"g_hash_table_new\0")?,
                    ),
                    g_hash_table_insert: std::mem::transmute::<*mut c_void, GHashTableInsert>(
                        load_sym(glib, b"g_hash_table_insert\0")?,
                    ),
                    g_hash_table_unref: std::mem::transmute::<*mut c_void, GHashTableUnref>(
                        load_sym(glib, b"g_hash_table_unref\0")?,
                    ),
                    g_clear_error: std::mem::transmute::<*mut c_void, GClearError>(load_sym(
                        glib,
                        b"g_clear_error\0",
                    )?),
                    secret_schema_newv: std::mem::transmute::<*mut c_void, SecretSchemaNewv>(
                        load_sym(secret, b"secret_schema_newv\0")?,
                    ),
                    secret_schema_unref: std::mem::transmute::<*mut c_void, SecretSchemaUnref>(
                        load_sym(secret, b"secret_schema_unref\0")?,
                    ),
                    secret_password_lookupv_sync: std::mem::transmute::<
                        *mut c_void,
                        SecretPasswordLookupvSync,
                    >(load_sym(secret, b"secret_password_lookupv_sync\0")?),
                    secret_password_storev_sync: std::mem::transmute::<
                        *mut c_void,
                        SecretPasswordStorevSync,
                    >(load_sym(secret, b"secret_password_storev_sync\0")?),
                    secret_password_free: std::mem::transmute::<*mut c_void, SecretPasswordFree>(
                        load_sym(secret, b"secret_password_free\0")?,
                    ),
                })
            })
            .as_ref()
        }

        unsafe fn build_schema_and_attrs(
            a: &Api,
            profile_c: &CStr,
        ) -> Option<(*mut c_void, *mut c_void)> {
            unsafe {
                let schema_attrs = (a.g_hash_table_new)(a.g_str_hash, a.g_str_equal);
                if schema_attrs.is_null() {
                    return None;
                }
                // SECRET_SCHEMA_ATTRIBUTE_STRING == 0 (encoded via GINT_TO_POINTER(0) == null)
                (a.g_hash_table_insert)(
                    schema_attrs,
                    c"application".as_ptr() as *mut c_void,
                    ptr::null_mut(),
                );
                (a.g_hash_table_insert)(
                    schema_attrs,
                    c"profile".as_ptr() as *mut c_void,
                    ptr::null_mut(),
                );
                let schema = (a.secret_schema_newv)(
                    c"org.freedesktop.Secret.Generic".as_ptr(),
                    SECRET_SCHEMA_DONT_MATCH_NAME,
                    schema_attrs,
                );
                (a.g_hash_table_unref)(schema_attrs);
                if schema.is_null() {
                    return None;
                }

                let attrs = (a.g_hash_table_new)(a.g_str_hash, a.g_str_equal);
                if attrs.is_null() {
                    (a.secret_schema_unref)(schema);
                    return None;
                }
                (a.g_hash_table_insert)(
                    attrs,
                    c"application".as_ptr() as *mut c_void,
                    c"asterwarden".as_ptr() as *mut c_void,
                );
                (a.g_hash_table_insert)(
                    attrs,
                    c"profile".as_ptr() as *mut c_void,
                    profile_c.as_ptr() as *mut c_void,
                );
                Some((schema, attrs))
            }
        }

        pub fn lookup(profile: &str) -> Result<Option<Zeroizing<String>>, String> {
            let a = api().ok_or_else(|| "libsecret-1.so.0 unavailable".to_string())?;
            let profile_c = CString::new(profile).map_err(|_| "Invalid profile id".to_string())?;
            unsafe {
                let Some((schema, attrs)) = build_schema_and_attrs(a, &profile_c) else {
                    return Err("Failed to allocate libsecret lookup parameters".to_string());
                };
                let mut err: *mut c_void = ptr::null_mut();
                let pw = (a.secret_password_lookupv_sync)(schema, attrs, ptr::null_mut(), &mut err);
                (a.g_hash_table_unref)(attrs);
                (a.secret_schema_unref)(schema);
                if !err.is_null() {
                    (a.g_clear_error)(&mut err);
                    if !pw.is_null() {
                        (a.secret_password_free)(pw);
                    }
                    return Err("Linux Secret Service (libsecret) lookup error".to_string());
                }
                if pw.is_null() {
                    return Ok(None);
                }
                let text = CStr::from_ptr(pw)
                    .to_str()
                    .map(|s| Zeroizing::new(s.to_string()))
                    .map_err(|_| "Invalid UTF-8 in Linux keyring key".to_string());
                (a.secret_password_free)(pw);
                text.map(Some)
            }
        }

        pub fn store(profile: &str, secret_b64: &str) -> Result<(), String> {
            let a = api().ok_or_else(|| "libsecret-1.so.0 unavailable".to_string())?;
            let profile_c = CString::new(profile).map_err(|_| "Invalid profile id".to_string())?;
            let secret_c = CString::new(secret_b64.as_bytes())
                .map_err(|_| "Invalid secret payload".to_string())?;
            let res = unsafe {
                if let Some((schema, attrs)) = build_schema_and_attrs(a, &profile_c) {
                    let mut err: *mut c_void = ptr::null_mut();
                    let ok = (a.secret_password_storev_sync)(
                        schema,
                        attrs,
                        c"default".as_ptr(),
                        c"AsterWarden Local Store Key".as_ptr(),
                        secret_c.as_ptr(),
                        ptr::null_mut(),
                        &mut err,
                    );
                    (a.g_hash_table_unref)(attrs);
                    (a.secret_schema_unref)(schema);
                    if !err.is_null() {
                        (a.g_clear_error)(&mut err);
                        Err("Linux Secret Service (libsecret) store error".to_string())
                    } else if ok == 0 {
                        Err("Linux Secret Service (libsecret) rejected store".to_string())
                    } else {
                        Ok(())
                    }
                } else {
                    Err("Failed to allocate libsecret store parameters".to_string())
                }
            };
            let mut bytes = secret_c.into_bytes_with_nul();
            bytes.zeroize();
            res
        }
    }

    fn lookup_keyring_key() -> Result<SymmetricKey, String> {
        let profile = profile_id();
        match libsecret_dl::lookup(&profile) {
            Ok(Some(text)) => return decode_b64_key(&text),
            Ok(None) => return Err("Linux Secret Service key not found".to_string()),
            Err(_) => {}
        }

        let mut out = Command::new("secret-tool")
            .args(["lookup", "application", "asterwarden", "profile", &profile])
            .output()
            .map_err(|e| format!("Linux Secret Service unavailable: {e}"))?;
        if !out.status.success() {
            out.stdout.zeroize();
            return Err("Linux Secret Service key not found or keyring locked".to_string());
        }
        let mut text = String::from_utf8(out.stdout.clone()).map_err(|_| {
            out.stdout.zeroize();
            "Invalid UTF-8 in Linux keyring key".to_string()
        })?;
        out.stdout.zeroize();
        let res = decode_b64_key(&text);
        text.zeroize();
        res
    }

    fn get_or_create_keyring_key() -> Result<SymmetricKey, String> {
        if let Ok(existing) = lookup_keyring_key() {
            return Ok(existing);
        }
        let profile = profile_id();
        let key = SymmetricKey::generate();
        let mut raw = key.to_bytes();
        let b64 = Zeroizing::new(B64.encode(&raw));
        raw.zeroize();

        if libsecret_dl::store(&profile, &b64).is_ok() {
            return Ok(key);
        }

        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=AsterWarden Local Store Key",
                "application",
                "asterwarden",
                "profile",
                &profile,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Linux Secret Service unavailable: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(b64.as_bytes())
                .map_err(|e| format!("Failed to write key to secret-tool stdin: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("Failed waiting for secret-tool: {e}"))?;
        if !output.status.success() {
            return Err("Failed to store local key in Linux Secret Service".to_string());
        }
        Ok(key)
    }

    fn read_local_key_file(path: &std::path::Path) -> Result<SymmetricKey, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Local wrapping key missing: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing symlink .local.key".to_string());
        }
        if (meta.permissions().mode() & 0o777) != 0o600 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed to enforce 0600 on .local.key: {e}"))?;
        }
        let mut bytes = fs::read(path).map_err(|e| format!("Failed to read .local.key: {e}"))?;
        let key = SymmetricKey::from_bytes(&bytes).map_err(|e| e.to_string());
        bytes.zeroize();
        key
    }

    fn get_or_create_local_key_file(create: bool) -> Result<SymmetricKey, String> {
        let dir = super::data_dir();
        super::ensure_secure_dir(&dir).map_err(|e| format!("Insecure data_dir: {e}"))?;
        let path = dir.join(".local.key");
        match fs::symlink_metadata(&path) {
            Ok(_) => read_local_key_file(&path),
            Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                let key = SymmetricKey::generate();
                let mut raw = key.to_bytes();
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(mut f) => {
                        let wres = f.write_all(&raw).and_then(|()| f.sync_all());
                        raw.zeroize();
                        wres.map_err(|err| format!("Failed to write .local.key: {err}"))?;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                        Ok(key)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        raw.zeroize();
                        read_local_key_file(&path)
                    }
                    Err(err) => {
                        raw.zeroize();
                        Err(format!("Failed to create .local.key: {err}"))
                    }
                }
            }
            Err(e) => Err(format!("Local wrapping key unavailable: {e}")),
        }
    }

    pub fn protect(plaintext: &str) -> Result<String, String> {
        if let Ok(key) = get_or_create_keyring_key() {
            let ct = encrypt_bytes(plaintext.as_bytes(), &key).map_err(|e| e.to_string())?;
            return Ok(format!("keyring:{ct}"));
        }
        // Fallback for headless Linux / WSL / WMs without an active Secret Service daemon:
        // still encrypts with a hardened 0600 key inside 0700 data_dir (never plaintext).
        let key = get_or_create_local_key_file(true)?;
        let ct = encrypt_bytes(plaintext.as_bytes(), &key).map_err(|e| e.to_string())?;
        Ok(format!("localkey:{ct}"))
    }

    pub fn unprotect(value: &str) -> Result<String, String> {
        if let Some(ct) = value.strip_prefix("keyring:") {
            let key = lookup_keyring_key()?;
            let mut plain = decrypt_bytes_authenticated(ct, &key).map_err(|e| e.to_string())?;
            let res = String::from_utf8(plain.clone())
                .map_err(|_| "Invalid UTF-8 in keyring payload".to_string());
            plain.zeroize();
            return res;
        }
        if let Some(ct) = value.strip_prefix("localkey:") {
            let key = get_or_create_local_key_file(false)?;
            let mut plain = decrypt_bytes_authenticated(ct, &key).map_err(|e| e.to_string())?;
            let res = String::from_utf8(plain.clone())
                .map_err(|_| "Invalid UTF-8 in localkey payload".to_string());
            plain.zeroize();
            return res;
        }
        Err("Missing keyring/localkey prefix".to_string())
    }
}

#[cfg(all(target_os = "android", not(any(test, feature = "test-keystore"))))]
mod dpapi {
    use crate::crypto::{decrypt_bytes_authenticated, encrypt_bytes, SymmetricKey};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use zeroize::Zeroize;

    fn read_existing_key(path: &std::path::Path) -> Result<SymmetricKey, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Local wrapping key missing: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing symlink .local.key".to_string());
        }
        if (meta.permissions().mode() & 0o777) != 0o600 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed to enforce 0600 on .local.key: {e}"))?;
        }
        let mut bytes = fs::read(path).map_err(|e| format!("Failed to read .local.key: {e}"))?;
        let key = SymmetricKey::from_bytes(&bytes).map_err(|e| e.to_string());
        bytes.zeroize();
        key
    }

    fn get_or_create_key(create: bool) -> Result<SymmetricKey, String> {
        let dir = super::data_dir();
        super::ensure_secure_dir(&dir).map_err(|e| format!("Insecure data_dir: {e}"))?;
        let path = dir.join(".local.key");
        match fs::symlink_metadata(&path) {
            Ok(_) => read_existing_key(&path),
            Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                let key = SymmetricKey::generate();
                let mut raw = key.to_bytes();
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(mut f) => {
                        let wres = f.write_all(&raw).and_then(|()| f.sync_all());
                        raw.zeroize();
                        wres.map_err(|err| format!("Failed to write .local.key: {err}"))?;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                        Ok(key)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        raw.zeroize();
                        read_existing_key(&path)
                    }
                    Err(err) => {
                        raw.zeroize();
                        Err(format!("Failed to create .local.key: {err}"))
                    }
                }
            }
            Err(e) => Err(format!("Local wrapping key unavailable: {e}")),
        }
    }

    pub fn protect(plaintext: &str) -> Result<String, String> {
        let key = get_or_create_key(true)?;
        let ct = encrypt_bytes(plaintext.as_bytes(), &key).map_err(|e| e.to_string())?;
        Ok(format!("localkey:{ct}"))
    }

    pub fn unprotect(value: &str) -> Result<String, String> {
        let ct = value
            .strip_prefix("localkey:")
            .ok_or_else(|| "Missing localkey prefix".to_string())?;
        let key = get_or_create_key(false)?;
        let mut plain = decrypt_bytes_authenticated(ct, &key).map_err(|e| e.to_string())?;
        let res = String::from_utf8(plain.clone())
            .map_err(|_| "Invalid UTF-8 in localkey payload".to_string());
        plain.zeroize();
        res
    }
}

#[cfg(all(
    not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )),
    not(any(test, feature = "test-keystore"))
))]
mod dpapi {
    pub fn protect(_plaintext: &str) -> Result<String, String> {
        Err("OS local secret storage is not supported on this platform".to_string())
    }
    pub fn unprotect(_value: &str) -> Result<String, String> {
        Err("OS local secret storage is not supported on this platform".to_string())
    }
}

pub fn load_disk_state() -> Option<EncryptedDiskState> {
    let raw = fs::read_to_string(state_file_path()).ok()?;
    let mut state: EncryptedDiskState = serde_json::from_str(&raw).ok()?;
    if let Some(tokens) = state.tokens.as_mut() {
        match unprotect_local_secret(&tokens.access_token) {
            Ok(at) if !at.is_empty() => {
                tokens.access_token = at;
                tokens.refresh_token = tokens
                    .refresh_token
                    .as_deref()
                    .and_then(|rt| unprotect_local_secret(rt).ok());
            }
            _ => {
                state.tokens = None;
            }
        }
    }
    Some(state)
}

pub fn save_disk_state(state: &EncryptedDiskState) -> std::io::Result<()> {
    let mut to_write = state.clone();
    if let Some(tokens) = to_write.tokens.as_mut() {
        tokens.access_token = protect_local_secret(&tokens.access_token)
            .map_err(std::io::Error::other)?;
        tokens.refresh_token = match tokens.refresh_token.as_deref() {
            Some(rt) => Some(protect_local_secret(rt).map_err(std::io::Error::other)?),
            None => None,
        };
    }
    let path = state_file_path();
    let json = serde_json::to_string_pretty(&to_write)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    fs::write(&path, json)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn clear_disk_state() -> std::io::Result<()> {
    let path = state_file_path();
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Build an offline, genuinely AES-256-CBC + HMAC-SHA256 encrypted demo vault.
pub fn build_encrypted_demo_state() -> Result<(EncryptedDiskState, SymmetricKey), CryptoError> {
    let kdf = KdfConfig {
        kdf: 0,
        kdf_iterations: 10_000,
        kdf_memory: None,
        kdf_parallelism: None,
    };
    let mk = make_master_key(DEMO_PASSWORD, DEMO_EMAIL, &kdf)?;
    let stretched = stretch_master_key(&mk);
    let user_key = SymmetricKey::generate();
    let protected_user_key = encrypt_bytes(&user_key.to_bytes(), &stretched)?;

    let e = |s: &str| encrypt_string(s, &user_key);

    let folders = vec![
        RawFolder {
            id: "folder-dev".into(),
            name: e("开发与云服务")?,
            revision_date: None,
        },
        RawFolder {
            id: "folder-finance".into(),
            name: e("金融与支付")?,
            revision_date: None,
        },
    ];

    let ciphers = vec![
        RawCipher {
            id: "demo-github".into(),
            organization_id: None,
            folder_id: Some("folder-dev".into()),
            collection_ids: None,
            cipher_type: 1,
            name: e("GitHub")?,
            notes: Some(e("主开发账号，已启用 2FA 与 Passkey。")?),
            favorite: true,
            reprompt: 0,
            key: None,
            login: Some(RawLogin {
                username: Some(e("alex@example.com")?),
                password: Some(e("Kr8#vQ2!mZp9$wLx4@nT")?),
                totp: Some(e("JBSWY3DPEHPK3PXP")?),
                uris: Some(vec![RawLoginUri {
                    uri: Some(e("https://github.com/login")?),
                    match_type: Some(0),
                }]),
                password_revision_date: None,
                fido2_credentials: None,
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: None,
            password_history: None,
            attachments: None,
            revision_date: Some(chrono::Utc::now().to_rfc3339()),
            creation_date: None,
            deleted_date: None,
            archived_date: None,
            edit: Some(true),
            view_password: Some(true),
        },
        RawCipher {
            id: "demo-cloudflare".into(),
            organization_id: None,
            folder_id: Some("folder-dev".into()),
            collection_ids: None,
            cipher_type: 1,
            name: e("Cloudflare")?,
            notes: Some(e("生产 DNS 与 Workers 控制台。")?),
            favorite: true,
            reprompt: 0,
            key: None,
            login: Some(RawLogin {
                username: Some(e("ops@asterwarden.dev")?),
                password: Some(e("Velvet-Cobalt-74-Horizon")?),
                totp: Some(e("MFRGGZDFMZTWQ2LK")?),
                uris: Some(vec![RawLoginUri {
                    uri: Some(e("https://dash.cloudflare.com")?),
                    match_type: Some(0),
                }]),
                password_revision_date: None,
                fido2_credentials: None,
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: None,
            password_history: None,
            attachments: None,
            revision_date: Some(chrono::Utc::now().to_rfc3339()),
            creation_date: None,
            deleted_date: None,
            archived_date: None,
            edit: Some(true),
            view_password: Some(true),
        },
        RawCipher {
            id: "demo-card".into(),
            organization_id: None,
            folder_id: Some("folder-finance".into()),
            collection_ids: None,
            cipher_type: 3,
            name: e("招商银行 Visa 全币种")?,
            notes: None,
            favorite: true,
            reprompt: 0,
            key: None,
            login: None,
            card: Some(RawCard {
                cardholder_name: Some(e("ALEX CHEN")?),
                brand: Some(e("Visa")?),
                number: Some(e("4242 4242 4242 8899")?),
                exp_month: Some(e("08")?),
                exp_year: Some(e("2029")?),
                code: Some(e("731")?),
            }),
            identity: None,
            ssh_key: None,
            fields: None,
            password_history: None,
            attachments: None,
            revision_date: Some(chrono::Utc::now().to_rfc3339()),
            creation_date: None,
            deleted_date: None,
            archived_date: None,
            edit: Some(true),
            view_password: Some(true),
        },
        RawCipher {
            id: "demo-identity".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: None,
            cipher_type: 4,
            name: e("个人常用地址与资料")?,
            notes: None,
            favorite: false,
            reprompt: 0,
            key: None,
            login: None,
            card: None,
            identity: Some(RawIdentity {
                title: None,
                first_name: Some(e("Alex")?),
                middle_name: None,
                last_name: Some(e("Chen")?),
                address1: Some(e("上海市徐汇区漕河泾开发区 88 号")?),
                address2: None,
                address3: None,
                city: Some(e("Shanghai")?),
                state: None,
                postal_code: Some(e("200233")?),
                country: Some(e("China")?),
                company: Some(e("Aster Studio")?),
                email: Some(e("alex@example.com")?),
                phone: Some(e("+86 138 0013 8000")?),
                ssn: None,
                username: None,
                passport_number: None,
                license_number: None,
            }),
            ssh_key: None,
            fields: None,
            password_history: None,
            attachments: None,
            revision_date: Some(chrono::Utc::now().to_rfc3339()),
            creation_date: None,
            deleted_date: None,
            archived_date: None,
            edit: Some(true),
            view_password: Some(true),
        },
        RawCipher {
            id: "demo-note".into(),
            organization_id: None,
            folder_id: Some("folder-dev".into()),
            collection_ids: None,
            cipher_type: 2,
            name: e("生产服务器 SSH 应急恢复指南")?,
            notes: Some(e("Bastion IP: 10.24.0.12\n端口: 2222\n所有密钥仅在本地 Rust 内存中解密并在锁定后 zeroize 清零。")?),
            favorite: false,
            reprompt: 0,
            key: None,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: None,
            password_history: None,
            attachments: None,
            revision_date: Some(chrono::Utc::now().to_rfc3339()),
            creation_date: None,
            deleted_date: None,
            archived_date: None,
            edit: Some(true),
            view_password: Some(true),
        },
    ];

    let sync = SyncResponse {
        v2: None,
        profile: RawProfile {
            id: "demo-user-001".into(),
            name: Some("Aster Demo".into()),
            email: DEMO_EMAIL.into(),
            key: protected_user_key.clone(),
            private_key: None,
            organizations: None,
            premium: true,
            premium_from_organization: false,
        },
        folders,
        collections: vec![],
        ciphers,
        sends: vec![],
    };

    let state = EncryptedDiskState {
        account: AccountMetadata {
            user_id: "demo-user-001".into(),
            email: DEMO_EMAIL.into(),
            name: "Aster Demo".into(),
            server: ServerConfig {
                preset: ServerPreset::Us,
                base_url: None,
            },
            is_demo: true,
            last_sync: Some(chrono::Utc::now().timestamp()),
            kdf,
            device_id: uuid::Uuid::new_v4().to_string(),
            server_version: None,
        },
        protected_user_key,
        tokens: None,
        encrypted_sync: sync,
    };

    Ok((state, user_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_attachment_filename_blocks_traversal_reserved_names_and_control_chars() {
        assert_eq!(
            sanitize_attachment_filename("../../.ssh/authorized_keys"),
            "authorized_keys"
        );
        assert_eq!(
            sanitize_attachment_filename(r"C:\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.bat"),
            "evil.bat"
        );
        assert_eq!(sanitize_attachment_filename("/etc/passwd"), "passwd");
        assert_eq!(sanitize_attachment_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_attachment_filename("nul"), "_nul");
        assert_eq!(sanitize_attachment_filename("COM1.log"), "_COM1.log");
        assert_eq!(sanitize_attachment_filename("lpt9.exe"), "_lpt9.exe");
        assert_eq!(sanitize_attachment_filename(".."), "attachment.bin");
        assert_eq!(sanitize_attachment_filename("."), "attachment.bin");
        assert_eq!(sanitize_attachment_filename(""), "attachment.bin");
        assert_eq!(sanitize_attachment_filename("   \r\n\0 "), "attachment.bin");
        assert_eq!(
            sanitize_attachment_filename("re\0port:2026*?.pdf"),
            "report2026.pdf"
        );
        assert_eq!(sanitize_attachment_filename("C:evil.bat"), "Cevil.bat");
        assert_eq!(
            sanitize_attachment_filename("report 2026 (final).pdf"),
            "report 2026 (final).pdf"
        );

        let base = std::env::temp_dir().join("aw-att-safe-test");
        let resolved = resolve_safe_attachment_path(&base, "../../.ssh/authorized_keys").unwrap();
        assert_eq!(resolved.parent(), Some(base.as_path()));
        assert_eq!(
            resolved.file_name().and_then(|s| s.to_str()),
            Some("authorized_keys")
        );
    }

    #[test]
    fn protect_and_unprotect_local_secret_fail_closed() {
        let protected = protect_local_secret("oauth-refresh-secret-123").unwrap();
        assert_ne!(protected, "oauth-refresh-secret-123");
        #[cfg(target_os = "windows")]
        assert!(protected.starts_with("dpapi:"));
        assert_eq!(
            unprotect_local_secret(&protected).unwrap(),
            "oauth-refresh-secret-123"
        );

        let empty_protected = protect_local_secret("").unwrap();
        assert_ne!(empty_protected, "");
        assert_eq!(unprotect_local_secret(&empty_protected).unwrap(), "");

        // Must NEVER return plaintext on missing prefix or malformed payload
        assert!(unprotect_local_secret("raw-plaintext-secret").is_err());
        assert!(unprotect_local_secret("").is_err());
        assert!(unprotect_local_secret("dpapi:not-valid-b64!").is_err());
        assert!(unprotect_local_secret("dpapi:AQID").is_err());
    }

    #[test]
    fn data_dir_has_no_tmp_fallback_and_enforces_secure_dir() {
        let home = PathBuf::from("home_user_dir");
        let resolved = resolve_default_data_dir_with(None, Some(home.clone())).unwrap();
        assert_eq!(
            resolved,
            home.join(".local").join("share").join("asterwarden")
        );
        assert!(resolve_default_data_dir_with(None, None).is_err());

        let probe_dir = std::env::temp_dir().join(format!("aw-dir-sec-{}", uuid::Uuid::new_v4()));
        ensure_secure_dir(&probe_dir).unwrap();
        assert!(probe_dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&probe_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        let _ = std::fs::remove_dir_all(&probe_dir);
    }

    #[test]
    fn write_private_file_writes_data_and_handles_directories() {
        let dir = std::env::temp_dir().join(format!("aw-priv-file-{}", uuid::Uuid::new_v4()));
        let file = dir.join("export.json");
        write_private_file(&file, b"secret-export").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"secret-export");
        assert!(write_private_file(&dir, b"nope").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
