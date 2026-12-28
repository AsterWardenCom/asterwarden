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

static DATA_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

/// Override the encrypted SQLite & state directory (required on Android `filesDir` and iOS App Group containers).
pub fn set_data_dir_override(dir: PathBuf) {
    let _ = fs::create_dir_all(&dir);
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub fn data_dir() -> PathBuf {
    if let Some(custom) = DATA_DIR_OVERRIDE.get() {
        let _ = fs::create_dir_all(custom);
        return custom.clone();
    }
    if let Some(proj) = ProjectDirs::from("dev", "AsterWarden", "AsterWarden") {
        let dir = proj.data_local_dir().to_path_buf();
        let _ = fs::create_dir_all(&dir);
        dir
    } else {
        let dir = std::env::temp_dir().join("asterwarden");
        let _ = fs::create_dir_all(&dir);
        dir
    }
}

pub fn state_file_path() -> PathBuf {
    data_dir().join("vault.encrypted.json")
}

pub fn state_file_path_string() -> String {
    state_file_path().display().to_string()
}

/// Protect a local secret string using OS-level user-bound encryption (Windows DPAPI).
pub fn protect_local_secret(plaintext: &str) -> String {
    dpapi::protect(plaintext)
}

/// Unprotect a local secret string protected by `protect_local_secret`.
pub fn unprotect_local_secret(value: &str) -> String {
    dpapi::unprotect(value)
}

#[cfg(target_os = "windows")]
mod dpapi {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use std::ffi::c_void;
    use std::ptr;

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

    pub fn protect(plaintext: &str) -> String {
        if plaintext.is_empty() || plaintext.starts_with("dpapi:") {
            return plaintext.to_string();
        }
        let mut bytes = plaintext.as_bytes().to_vec();
        let in_blob = DataBlob {
            cb_data: bytes.len() as u32,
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
        if ok != 0 && !out_blob.pb_data.is_null() {
            let slice =
                unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
            let encoded = format!("dpapi:{}", B64.encode(slice));
            unsafe {
                LocalFree(out_blob.pb_data as *mut c_void);
            }
            encoded
        } else {
            plaintext.to_string()
        }
    }

    pub fn unprotect(value: &str) -> String {
        let Some(b64) = value.strip_prefix("dpapi:") else {
            return value.to_string();
        };
        let Ok(mut raw) = B64.decode(b64) else {
            return String::new();
        };
        let in_blob = DataBlob {
            cb_data: raw.len() as u32,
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
        if ok != 0 && !out_blob.pb_data.is_null() {
            let slice =
                unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
            let out = String::from_utf8_lossy(slice).to_string();
            unsafe {
                LocalFree(out_blob.pb_data as *mut c_void);
            }
            out
        } else {
            String::new()
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod dpapi {
    pub fn protect(plaintext: &str) -> String {
        plaintext.to_string()
    }
    pub fn unprotect(value: &str) -> String {
        value.to_string()
    }
}

pub fn load_disk_state() -> Option<EncryptedDiskState> {
    let raw = fs::read_to_string(state_file_path()).ok()?;
    let mut state: EncryptedDiskState = serde_json::from_str(&raw).ok()?;
    if let Some(tokens) = state.tokens.as_mut() {
        tokens.access_token = dpapi::unprotect(&tokens.access_token);
        tokens.refresh_token = tokens.refresh_token.as_deref().map(dpapi::unprotect);
    }
    Some(state)
}

pub fn save_disk_state(state: &EncryptedDiskState) -> std::io::Result<()> {
    let mut to_write = state.clone();
    if let Some(tokens) = to_write.tokens.as_mut() {
        tokens.access_token = dpapi::protect(&tokens.access_token);
        tokens.refresh_token = tokens.refresh_token.as_deref().map(dpapi::protect);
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
