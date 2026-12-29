//! Local Authenticated IPC Bridge between AsterWarden Desktop Engine, `aw` CLI, and Chrome Native Messaging
//!
//! Security Model:
//! - Desktop engine listens on ephemeral `127.0.0.1:0` with a 256-bit random session token
//! - Connection descriptor (`ipc.session.json`) is stored in user-private data dir (`0600` on Unix)
//! - Every request authenticates with constant-time token verification (`subtle::ConstantTimeEq`)
//! - Descriptor is deleted cleanly when the engine exits

use asterwarden_core::{
    db::account_id_for,
    portability::{export_bitwarden_csv, export_bitwarden_encrypted_json, export_bitwarden_json},
    store::data_dir,
    totp::generate_totp,
    ServerConfig, VaultItem, VaultSend, VaultService, VaultStatus,
};
use base64::{engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use zeroize::Zeroizing;

pub const MAX_IPC_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const IPC_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub const IPC_CLIENT_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
pub const MAX_CONCURRENT_IPC_CONNS: usize = 64;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC 通信错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC 协议解析错误: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcSessionDescriptor {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcCommand {
    Status,
    List { query: Option<String> },
    Get { query: String },
    Totp { query: String },
    SaveItem { item: VaultItem },
    DeleteItem { id: String },
    RestoreItem { id: String },
    PermanentDeleteItem { id: String },
    EmptyTrash,
    FolderList,
    CreateFolder { name: String },
    RenameFolder { id: String, name: String },
    DeleteFolder { id: String },
    DownloadAttachment { cipher_id: String, attachment_id: String },
    ExportVault {
        format: String,
        password: Option<String>,
        #[serde(default)]
        master_password: Option<String>,
    },
    SendList,
    Sync,
    Lock,
    UnlockPassword {
        password: String,
    },
    UnlockPin {
        pin: String,
    },
    ClaimUnlockHandoff {
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        server: Option<ServerConfig>,
    },
    UnlockBiometric {
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        server: Option<ServerConfig>,
        #[serde(default)]
        require_biometric: Option<bool>,
    },
    ExtensionSnapshot,
    SwitchAccount {
        #[serde(default)]
        account_id: Option<String>,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        server: Option<ServerConfig>,
        #[serde(default)]
        user_key_b64: Option<String>,
        #[serde(default)]
        v2_key_b64: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub token: String,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { data: serde_json::Value },
    Err { message: String },
}

pub fn ipc_session_path() -> PathBuf {
    data_dir().join("ipc.session.json")
}

/// Generate a 256-bit CSPRNG URL-safe base64 session token.
pub fn generate_session_token() -> String {
    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    B64URL.encode(token_bytes)
}

/// Constant-time byte-slice comparison using `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).unwrap_u8() == 1
}

/// Redact sensitive secrets from `reprompt: true` items before returning them over IPC.
pub fn redact_reprompt_item(item: &VaultItem) -> VaultItem {
    if !item.reprompt {
        return item.clone();
    }
    let mut out = item.clone();
    out.notes.clear();
    out.password_history.clear();
    if let Some(login) = out.login.as_mut() {
        login.username.clear();
        login.password.clear();
        login.totp.clear();
        login.uris.clear();
        login.uri_items.clear();
        login.fido2_credentials.clear();
        login.fido2_credentials_modified = false;
        login.password_revision_date = None;
    }
    if let Some(card) = out.card.as_mut() {
        card.cardholder_name.clear();
        card.number.clear();
        card.code.clear();
        card.exp_month.clear();
        card.exp_year.clear();
    }
    if let Some(identity) = out.identity.as_mut() {
        identity.ssn.clear();
        identity.passport_number.clear();
        identity.license_number.clear();
        identity.email.clear();
        identity.phone.clear();
        identity.address1.clear();
        identity.address2.clear();
        identity.address3.clear();
        identity.postal_code.clear();
    }
    if let Some(ssh) = out.ssh_key.as_mut() {
        ssh.private_key.clear();
    }
    for field in &mut out.fields {
        let keep_meta = matches!(
            field.name.as_str(),
            "aw:template" | "aw:template_def" | "aw:ssh_agent"
        );
        if !keep_meta {
            field.value.clear();
        }
    }
    out
}

fn is_reprompt_protected(svc: &VaultService, item_id: &str) -> bool {
    if item_id.trim().is_empty() {
        return false;
    }
    let resolved_id = svc.resolve_item_id(item_id);
    svc.items
        .iter()
        .chain(&svc.trashed_items)
        .find(|i| i.id == resolved_id)
        .is_some_and(|i| i.reprompt)
}

fn reprompt_required_err() -> IpcResponse {
    IpcResponse::Err {
        message: "REPROMPT_REQUIRED: 该条目受主密码二次验证保护，请先验证主密码".into(),
    }
}

pub fn clear_ipc_descriptor() {
    let _ = fs::remove_file(ipc_session_path());
}

pub fn is_ipc_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(
                desired_access: u32,
                inherit_handle: i32,
                process_id: u32,
            ) -> *mut c_void;
            fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
            fn CloseHandle(h_object: *mut c_void) -> i32;
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe {
            CloseHandle(handle);
        }
        ok != 0 && exit_code == STILL_ACTIVE
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        unsafe { kill(raw_pid, 0) == 0 }
    }
}

fn write_ipc_descriptor(desc: &IpcSessionDescriptor) -> std::io::Result<()> {
    use std::io::Write;
    let path = ipc_session_path();
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing IPC directory")
    })?;
    fs::create_dir_all(parent)?;
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing symlink ipc.session.json",
            ));
        }
    }
    let json = Zeroizing::new(
        serde_json::to_string(desc)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
    );
    let tmp_name = format!(
        ".ipc.session.{}.{}.tmp",
        std::process::id(),
        generate_session_token()
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp_path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing symlink ipc.session.json",
            ));
        }
    }
    if let Err(e) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn read_ipc_descriptor() -> Option<IpcSessionDescriptor> {
    let path = ipc_session_path();
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let raw = Zeroizing::new(fs::read_to_string(&path).ok()?);
    let desc: IpcSessionDescriptor = serde_json::from_str(&raw).ok()?;
    if desc.port == 0 || desc.token.trim().is_empty() || desc.pid == 0 {
        return None;
    }
    Some(desc)
}

/// Spawn the authenticated local IPC server inside the Desktop Engine.
pub async fn start_ipc_server(vault: Arc<Mutex<VaultService>>) -> std::io::Result<u16> {
    start_ipc_server_with_hook(vault, None).await
}

/// Spawn the authenticated local IPC server with an optional state-change callback
/// (invoked whenever IPC switches account, locks, unlocks, or mutates the vault).
pub async fn start_ipc_server_with_hook(
    vault: Arc<Mutex<VaultService>>,
    on_change: Option<Arc<dyn Fn() + Send + Sync>>,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let token = B64URL.encode(token_bytes);

    write_ipc_descriptor(&IpcSessionDescriptor {
        port,
        token: token.clone(),
        pid: std::process::id(),
    })?;

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let vault_ref = Arc::clone(&vault);
            let expected_token = token.clone();
            let hook_ref = on_change.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_client(stream, vault_ref, &expected_token, hook_ref).await;
            });
        }
    });

    Ok(port)
}

async fn handle_client(
    stream: TcpStream,
    vault: Arc<Mutex<VaultService>>,
    expected_token: &str,
    on_change: Option<Arc<dyn Fn() + Send + Sync>>,
) -> std::io::Result<()> {
    handle_client_with_timeout(stream, vault, expected_token, on_change, IPC_IO_TIMEOUT).await
}

async fn handle_client_with_timeout(
    stream: TcpStream,
    vault: Arc<Mutex<VaultService>>,
    expected_token: &str,
    on_change: Option<Arc<dyn Fn() + Send + Sync>>,
    io_timeout: std::time::Duration,
) -> std::io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut buf = Zeroizing::new(Vec::new());
    let n = tokio::time::timeout(
        io_timeout,
        (&mut buf_reader)
            .take((MAX_IPC_MESSAGE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC pre-auth read timeout"))??;
    if n == 0 {
        return Ok(());
    }

    let response = if buf.len() > MAX_IPC_MESSAGE_BYTES {
        IpcResponse::Err {
            message: "IPC 请求超过大小限制".into(),
        }
    } else {
        match serde_json::from_slice::<IpcRequest>(&buf) {
            Err(e) => IpcResponse::Err {
                message: format!("无效请求格式: {e}"),
            },
            Ok(req) => {
                let token_ok = req
                    .token
                    .as_bytes()
                    .ct_eq(expected_token.as_bytes())
                    .unwrap_u8()
                    == 1;
                if !token_ok {
                    IpcResponse::Err {
                        message: "IPC 令牌认证失败".into(),
                    }
                } else {
                    execute_command(req.command, vault, on_change.as_ref()).await
                }
            }
        }
    };
    drop(buf);

    let mut out = Zeroizing::new(
        serde_json::to_string(&response)
            .unwrap_or_else(|_| r#"{"status":"err","message":"serialization error"}"#.into()),
    );
    out.push('\n');
    tokio::time::timeout(io_timeout, async {
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timeout"))??;
    Ok(())
}

async fn execute_command(
    cmd: IpcCommand,
    vault: Arc<Mutex<VaultService>>,
    on_change: Option<&Arc<dyn Fn() + Send + Sync>>,
) -> IpcResponse {
    execute_command_with_verifier(cmd, vault, on_change, |reason| async move {
        asterwarden_core::biometric::verify_user(&reason).await
    })
    .await
}

async fn execute_command_with_verifier<F, Fut>(
    cmd: IpcCommand,
    vault: Arc<Mutex<VaultService>>,
    on_change: Option<&Arc<dyn Fn() + Send + Sync>>,
    verify_biometric: F,
) -> IpcResponse
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    match cmd {
        IpcCommand::Status => {
            let svc = vault.lock().await;
            let status_str = match svc.status() {
                VaultStatus::LoggedOut => "logged_out",
                VaultStatus::Locked => "locked",
                VaultStatus::Unlocked => "unlocked",
            };
            IpcResponse::Ok {
                data: serde_json::json!({
                    "status": status_str,
                    "accountId": svc.active_account_id(),
                    "email": svc.account().map(|a| a.email.clone()),
                    "name": svc.account().map(|a| a.name.clone()),
                    "server": svc.account().map(|a| a.server.clone()),
                    "isV2": svc.is_v2_session(),
                    "readOnly": svc.is_read_only(),
                    "v2Read": cfg!(feature = "v2-preview"),
                    "v2Write": cfg!(feature = "v2-create"),
                    "accounts": svc.list_accounts(),
                    "itemCount": svc.items.len(),
                    "sendCount": svc.sends.len(),
                    "biometricEnabled": svc.has_biometric_enabled(),
                    "pinEnabled": svc.has_pin_enabled(),
                    "unlockHandoffAvailable": svc.has_extension_unlock_handoff(),
                    "syncStatus": svc.sync_status(),
                }),
            }
        }
        IpcCommand::SwitchAccount {
            account_id,
            email,
            server,
            user_key_b64,
            v2_key_b64,
        } => {
            let mut svc = vault.lock().await;
            let resolved_id = if let Some(id) = account_id.filter(|s| !s.trim().is_empty()) {
                Some(id)
            } else if let (Some(em), Some(srv)) = (email.as_deref(), server.as_ref()) {
                let candidate = account_id_for(em, srv);
                let accounts = svc.list_accounts();
                if accounts.iter().any(|a| a.id == candidate) {
                    Some(candidate)
                } else {
                    let norm = em.trim().to_lowercase();
                    accounts
                        .into_iter()
                        .find(|a| a.email.trim().to_lowercase() == norm)
                        .map(|a| a.id)
                }
            } else if let Some(em) = email.as_deref() {
                let norm = em.trim().to_lowercase();
                svc.list_accounts()
                    .into_iter()
                    .find(|a| a.email.trim().to_lowercase() == norm)
                    .map(|a| a.id)
            } else {
                None
            };

            let Some(target_id) = resolved_id else {
                return IpcResponse::Ok {
                    data: serde_json::json!({
                        "switched": false,
                        "found": false,
                        "activeAccountId": svc.active_account_id(),
                        "activeEmail": svc.account().map(|a| a.email.clone()),
                    }),
                };
            };

            let already_active = svc.active_account_id() == Some(target_id.as_str());
            let mut changed = false;
            if !already_active {
                if let Err(e) = svc.switch_account(&target_id) {
                    return IpcResponse::Err {
                        message: e.to_string(),
                    };
                }
                changed = true;
            }

            // Optional RAM-only session key handoff from Extension when paired sync is enabled
            let v2_key_b64 = v2_key_b64.map(Zeroizing::new);
            let user_key_b64 = user_key_b64.map(Zeroizing::new);
            let mut unlocked = svc.status() == VaultStatus::Unlocked;
            if !unlocked {
                if let Some(v2_b64) = v2_key_b64.as_deref().filter(|s| !s.trim().is_empty()) {
                    if svc.unlock_with_v2_key_b64(v2_b64).is_ok() {
                        unlocked = true;
                        changed = true;
                    }
                } else if let Some(v1_b64) = user_key_b64.as_deref().filter(|s| !s.trim().is_empty()) {
                    if svc.unlock_with_key_b64(v1_b64).is_ok() {
                        unlocked = true;
                        changed = true;
                    }
                }
            }

            if changed {
                if let Some(cb) = on_change {
                    cb();
                }
            }

            IpcResponse::Ok {
                data: serde_json::json!({
                    "switched": !already_active,
                    "alreadyActive": already_active,
                    "found": true,
                    "unlocked": unlocked,
                    "activeAccountId": svc.active_account_id(),
                    "activeEmail": svc.account().map(|a| a.email.clone()),
                    "server": svc.account().map(|a| a.server.clone()),
                }),
            }
        }
        IpcCommand::UnlockPassword { password } => {
            let password = Zeroizing::new(password);
            let mut svc = vault.lock().await;
            match svc.status() {
                VaultStatus::LoggedOut => {
                    return IpcResponse::Err {
                        message: "桌面端尚未登录任何账号，请先登录".into(),
                    };
                }
                VaultStatus::Unlocked => {
                    return IpcResponse::Ok {
                        data: serde_json::json!({
                            "unlocked": true,
                            "alreadyUnlocked": true,
                            "email": svc.account().map(|a| a.email.clone()),
                            "itemCount": svc.items.len(),
                        }),
                    };
                }
                VaultStatus::Locked => {}
            }
            if let Err(e) = svc.unlock(&password) {
                return IpcResponse::Err {
                    message: e.to_string(),
                };
            }
            svc.arm_extension_unlock_handoff();
            if let Some(cb) = on_change {
                cb();
            }
            IpcResponse::Ok {
                data: serde_json::json!({
                    "unlocked": true,
                    "alreadyUnlocked": false,
                    "email": svc.account().map(|a| a.email.clone()),
                    "itemCount": svc.items.len(),
                }),
            }
        }
        IpcCommand::UnlockPin { pin } => {
            let pin = Zeroizing::new(pin);
            let mut svc = vault.lock().await;
            match svc.status() {
                VaultStatus::LoggedOut => {
                    return IpcResponse::Err {
                        message: "桌面端尚未登录任何账号，请先登录".into(),
                    };
                }
                VaultStatus::Unlocked => {
                    return IpcResponse::Ok {
                        data: serde_json::json!({
                            "unlocked": true,
                            "alreadyUnlocked": true,
                            "email": svc.account().map(|a| a.email.clone()),
                            "itemCount": svc.items.len(),
                        }),
                    };
                }
                VaultStatus::Locked => {}
            }
            if let Err(e) = svc.unlock_with_pin(&pin) {
                return IpcResponse::Err {
                    message: e.to_string(),
                };
            }
            svc.arm_extension_unlock_handoff();
            if let Some(cb) = on_change {
                cb();
            }
            IpcResponse::Ok {
                data: serde_json::json!({
                    "unlocked": true,
                    "alreadyUnlocked": false,
                    "email": svc.account().map(|a| a.email.clone()),
                    "itemCount": svc.items.len(),
                }),
            }
        }
        IpcCommand::ClaimUnlockHandoff { email, server } => {
            let mut svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库未处于解锁状态".into(),
                };
            }
            let Some(active_acc) = svc.account().cloned() else {
                return IpcResponse::Err {
                    message: "桌面端尚未登录账号".into(),
                };
            };
            let Some(active_id) = svc.active_account_id().map(str::to_string) else {
                return IpcResponse::Err {
                    message: "桌面端尚未登录账号".into(),
                };
            };
            if let Some(em) = email.as_deref().filter(|s| !s.trim().is_empty()) {
                let expected_id = if let Some(srv) = server.as_ref() {
                    account_id_for(em, srv)
                } else {
                    account_id_for(em, &active_acc.server)
                };
                if expected_id != active_id {
                    return IpcResponse::Err {
                        message: "桌面端当前账号与请求同步的账号不一致".into(),
                    };
                }
            }
            let Some((user_key, v2_key)) = svc.take_extension_unlock_handoff(Some(&active_id)) else {
                return IpcResponse::Err {
                    message: "桌面端暂无待同步的一次性解锁凭据".into(),
                };
            };
            IpcResponse::Ok {
                data: serde_json::json!({
                    "unlocked": true,
                    "email": active_acc.email,
                    "server": active_acc.server,
                    "isV2": svc.is_v2_session(),
                    "userKeyB64": user_key.as_deref(),
                    "v2KeyB64": v2_key.as_deref(),
                }),
            }
        }
        IpcCommand::UnlockBiometric {
            email,
            server,
            require_biometric: _,
        } => {
            // AW-138-H03: ALWAYS verify OS biometric consent FIRST before any account switch,
            // unlock, or key export. Untrusted `require_biometric: Some(false)` is never honored.
            if let Err(msg) =
                verify_biometric("使用 Windows Hello 解锁 Aster Warden Chrome 插件".into()).await
            {
                return IpcResponse::Err { message: msg };
            }

            let mut svc = vault.lock().await;
            if let Some(em) = email.as_deref().filter(|s| !s.trim().is_empty()) {
                let accounts = svc.list_accounts();
                let target_id = if let Some(srv) = server.as_ref() {
                    let candidate = account_id_for(em, srv);
                    if accounts.iter().any(|a| a.id == candidate) {
                        Some(candidate)
                    } else {
                        let norm = em.trim().to_lowercase();
                        accounts
                            .iter()
                            .find(|a| a.email.trim().to_lowercase() == norm)
                            .map(|a| a.id.clone())
                    }
                } else {
                    let norm = em.trim().to_lowercase();
                    accounts
                        .iter()
                        .find(|a| a.email.trim().to_lowercase() == norm)
                        .map(|a| a.id.clone())
                };
                let Some(tid) = target_id else {
                    return IpcResponse::Err {
                        message: format!(
                            "桌面端尚未登录账号 {em}，请先在桌面端添加该账号或直接输入主密码解锁"
                        ),
                    };
                };
                if svc.active_account_id() != Some(tid.as_str()) {
                    if let Err(e) = svc.switch_account(&tid) {
                        return IpcResponse::Err {
                            message: e.to_string(),
                        };
                    }
                    if let Some(cb) = on_change {
                        cb();
                    }
                }
            }

            if svc.status() != VaultStatus::Unlocked {
                if let Err(e) = svc.unlock_with_verified_biometric() {
                    return IpcResponse::Err {
                        message: e.to_string(),
                    };
                }
                if let Some(cb) = on_change {
                    cb();
                }
            }

            let user_key = Zeroizing::new(svc.export_session_user_key_b64().unwrap_or_default());
            let v2_key = Zeroizing::new(svc.export_session_v2_key_b64().unwrap_or_default());
            IpcResponse::Ok {
                data: serde_json::json!({
                    "unlocked": true,
                    "email": svc.account().map(|a| a.email.clone()),
                    "server": svc.account().map(|a| a.server.clone()),
                    "isV2": svc.is_v2_session(),
                    "userKeyB64": (!user_key.is_empty()).then_some(user_key.as_str()),
                    "v2KeyB64": (!v2_key.is_empty()).then_some(v2_key.as_str()),
                    "itemCount": svc.items.len(),
                }),
            }
        }
        IpcCommand::ExtensionSnapshot => {
            if let Err(msg) =
                verify_biometric("使用 Windows Hello 授权读取 Aster Warden 密码库快照".into()).await
            {
                return IpcResponse::Err { message: msg };
            }
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定".into(),
                };
            }
            let redacted_items: Vec<VaultItem> =
                svc.items.iter().map(redact_reprompt_item).collect();
            IpcResponse::Ok {
                data: serde_json::json!({
                    "account": svc.account(),
                    "items": redacted_items,
                    "folders": svc.folders,
                    "sends": svc.sends,
                }),
            }
        }
        IpcCommand::List { query } => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定，请先在桌面端解锁".into(),
                };
            }
            let items: Vec<VaultItem> = svc
                .search_items(query.as_deref().unwrap_or(""))
                .iter()
                .map(redact_reprompt_item)
                .collect();
            IpcResponse::Ok {
                data: serde_json::to_value(items).unwrap_or_default(),
            }
        }
        IpcCommand::Get { query } => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定，请先在桌面端解锁".into(),
                };
            }
            let matches = svc.search_items(&query);
            match matches.into_iter().next() {
                Some(item) if item.reprompt => reprompt_required_err(),
                Some(item) => IpcResponse::Ok {
                    data: serde_json::to_value(item).unwrap_or_default(),
                },
                None => IpcResponse::Err {
                    message: format!("未找到匹配「{query}」的条目"),
                },
            }
        }
        IpcCommand::Totp { query } => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定，请先在桌面端解锁".into(),
                };
            }
            let matches = svc.search_items(&query);
            for item in matches {
                if let Some(login) = &item.login {
                    if !login.totp.is_empty() {
                        if item.reprompt {
                            return reprompt_required_err();
                        }
                        if let Some(code) = generate_totp(&login.totp) {
                            return IpcResponse::Ok {
                                data: serde_json::json!({
                                    "name": item.name,
                                    "code": code.code,
                                    "formatted": code.formatted,
                                    "remainingSecs": code.remaining_secs,
                                }),
                            };
                        }
                    }
                }
            }
            IpcResponse::Err {
                message: format!("未找到匹配「{query}」且配置了 TOTP 的账号"),
            }
        }
        IpcCommand::SaveItem { item } => {
            let is_v2 = {
                let svc = vault.lock().await;
                if is_reprompt_protected(&svc, &item.id) {
                    return reprompt_required_err();
                }
                svc.is_v2_session()
            };
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    if item.organization_id.is_some() {
                        let res = vault.lock().await.save_org_item_v2(item).await;
                        return match res {
                            Ok(saved) => {
                                if let Some(cb) = on_change {
                                    cb();
                                }
                                IpcResponse::Ok {
                                    data: serde_json::to_value(saved).unwrap_or_default(),
                                }
                            }
                            Err(e) => IpcResponse::Err {
                                message: e.to_string(),
                            },
                        };
                    }
                    let Some(account) = vault.lock().await.active_account_id().map(str::to_owned) else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    return match VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::Save {
                            item: Box::new(item),
                        },
                    )
                    .await
                    {
                        Ok(id) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            let saved = vault
                                .lock()
                                .await
                                .items
                                .iter()
                                .find(|i| i.id == id)
                                .cloned();
                            IpcResponse::Ok {
                                data: serde_json::to_value(saved).unwrap_or_default(),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    let _ = item;
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.save_item(item).await {
                Ok(saved) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::to_value(saved).unwrap_or_default(),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::DeleteItem { id } => {
            let is_v2 = {
                let svc = vault.lock().await;
                if is_reprompt_protected(&svc, &id) {
                    return reprompt_required_err();
                }
                svc.is_v2_session()
            };
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, is_org) = {
                        let svc = vault.lock().await;
                        (
                            svc.active_account_id().map(str::to_owned),
                            svc.is_org_item(&id),
                        )
                    };
                    let Some(account) = account else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    let res = if is_org {
                        vault
                            .lock()
                            .await
                            .org_item_action_v2(&id, "trash", true)
                            .await
                            .map(|_| String::new())
                    } else {
                        VaultService::change_project(
                            &vault,
                            &account,
                            asterwarden_core::ProjectChange::Trash { id, deleted: true },
                        )
                        .await
                    };
                    return match res {
                        Ok(_) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            IpcResponse::Ok {
                                data: serde_json::json!({ "deleted": true }),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.delete_item(&id).await {
                Ok(()) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::json!({ "deleted": true }),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::RestoreItem { id } => {
            let is_v2 = {
                let svc = vault.lock().await;
                if is_reprompt_protected(&svc, &id) {
                    return reprompt_required_err();
                }
                svc.is_v2_session()
            };
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, is_org) = {
                        let svc = vault.lock().await;
                        (
                            svc.active_account_id().map(str::to_owned),
                            svc.is_org_item(&id),
                        )
                    };
                    let Some(account) = account else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    let res = if is_org {
                        vault
                            .lock()
                            .await
                            .org_item_action_v2(&id, "trash", false)
                            .await
                            .map(|_| String::new())
                    } else {
                        VaultService::change_project(
                            &vault,
                            &account,
                            asterwarden_core::ProjectChange::Trash { id, deleted: false },
                        )
                        .await
                    };
                    return match res {
                        Ok(_) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            IpcResponse::Ok {
                                data: serde_json::json!({ "restored": true }),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.restore_item(&id).await {
                Ok(()) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::json!({ "restored": true }),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::PermanentDeleteItem { id } => {
            let (is_v2, is_trashed, is_reprompt) = {
                let svc = vault.lock().await;
                let resolved_id = svc.resolve_item_id(&id);
                let trashed = svc
                    .trashed_items
                    .iter()
                    .find(|i| i.id == resolved_id && i.deleted_date.is_some());
                (
                    svc.is_v2_session(),
                    trashed.is_some(),
                    trashed.is_some_and(|i| i.reprompt),
                )
            };
            if !is_trashed {
                return IpcResponse::Err {
                    message: "只能彻底删除回收站中的项目，请先移入回收站".into(),
                };
            }
            if is_reprompt {
                return reprompt_required_err();
            }
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, is_org) = {
                        let svc = vault.lock().await;
                        (
                            svc.active_account_id().map(str::to_owned),
                            svc.is_org_item(&id),
                        )
                    };
                    let Some(account) = account else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    let res = if is_org {
                        vault
                            .lock()
                            .await
                            .org_item_action_v2(&id, "permanent_delete", true)
                            .await
                            .map(|_| String::new())
                    } else {
                        VaultService::change_project(
                            &vault,
                            &account,
                            asterwarden_core::ProjectChange::PermanentDelete { id },
                        )
                        .await
                    };
                    return match res {
                        Ok(_) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            IpcResponse::Ok {
                                data: serde_json::json!({ "permanentlyDeleted": true }),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.permanent_delete_item(&id).await {
                Ok(()) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::json!({ "permanentlyDeleted": true }),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::EmptyTrash => {
            let is_v2 = {
                let svc = vault.lock().await;
                if svc.trashed_items.iter().any(|i| i.reprompt) {
                    return reprompt_required_err();
                }
                svc.is_v2_session()
            };
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, eligible_count) = {
                        let svc = vault.lock().await;
                        (
                            svc.active_account_id().map(str::to_owned),
                            svc.v2_eligible_personal_trash_ids().len(),
                        )
                    };
                    let Some(account) = account else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    if eligible_count == 0 {
                        return IpcResponse::Ok {
                            data: serde_json::json!({ "emptied": 0 }),
                        };
                    }
                    return match VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::EmptyTrash,
                    )
                    .await
                    {
                        Ok(deleted_str) => {
                            let deleted = deleted_str.parse::<usize>().unwrap_or(eligible_count);
                            if let Some(cb) = on_change {
                                cb();
                            }
                            IpcResponse::Ok {
                                data: serde_json::json!({ "emptied": deleted }),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.empty_trash() {
                Ok(count) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::json!({ "emptied": count }),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::FolderList => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定".into(),
                };
            }
            IpcResponse::Ok {
                data: serde_json::to_value(&svc.folders).unwrap_or_default(),
            }
        }
        IpcCommand::CreateFolder { name } => {
            let is_v2 = vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let Some(account) = vault.lock().await.active_account_id().map(str::to_owned) else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    return match VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::CreateFolder { name },
                    )
                    .await
                    {
                        Ok(id) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            let folder = vault
                                .lock()
                                .await
                                .folders
                                .iter()
                                .find(|f| f.id == id)
                                .cloned();
                            IpcResponse::Ok {
                                data: serde_json::to_value(folder).unwrap_or_default(),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.create_folder(&name).await {
                Ok(f) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::to_value(f).unwrap_or_default(),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::RenameFolder { id, name } => {
            let is_v2 = vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let Some(account) = vault.lock().await.active_account_id().map(str::to_owned) else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    return match VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::RenameFolder {
                            id: id.clone(),
                            name,
                        },
                    )
                    .await
                    {
                        Ok(_) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            let folder = vault
                                .lock()
                                .await
                                .folders
                                .iter()
                                .find(|f| f.id == id)
                                .cloned();
                            IpcResponse::Ok {
                                data: serde_json::to_value(folder).unwrap_or_default(),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.rename_folder(&id, &name).await {
                Ok(f) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::to_value(f).unwrap_or_default(),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::DeleteFolder { id } => {
            let is_v2 = vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let Some(account) = vault.lock().await.active_account_id().map(str::to_owned) else {
                        return IpcResponse::Err {
                            message: "尚未登录任何账号".into(),
                        };
                    };
                    return match VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::DeleteFolder { id },
                    )
                    .await
                    {
                        Ok(_) => {
                            if let Some(cb) = on_change {
                                cb();
                            }
                            IpcResponse::Ok {
                                data: serde_json::json!({ "deleted": true }),
                            }
                        }
                        Err(e) => IpcResponse::Err {
                            message: e.to_string(),
                        },
                    };
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    return IpcResponse::Err {
                        message: "当前构建未启用 V2 写入能力（仅支持只读预览）".into(),
                    };
                }
            }
            let mut svc = vault.lock().await;
            match svc.delete_folder(&id).await {
                Ok(()) => {
                    let _ = svc.flush_pending_ops().await;
                    if let Some(cb) = on_change {
                        cb();
                    }
                    IpcResponse::Ok {
                        data: serde_json::json!({ "deleted": true }),
                    }
                }
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::DownloadAttachment {
            cipher_id,
            attachment_id,
        } => {
            let mut svc = vault.lock().await;
            if is_reprompt_protected(&svc, &cipher_id) {
                return reprompt_required_err();
            }
            match svc.download_attachment(&cipher_id, &attachment_id).await {
                Ok((file_name, bytes)) => IpcResponse::Ok {
                    data: serde_json::json!({
                        "fileName": file_name,
                        "dataBase64": B64.encode(bytes),
                    }),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::ExportVault {
            format,
            password,
            master_password,
        } => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定".into(),
                };
            }
            let Some(mp) = master_password.as_deref().filter(|s| !s.is_empty()) else {
                return IpcResponse::Err {
                    message: "REPROMPT_REQUIRED: 导出密码库必须验证主密码".into(),
                };
            };
            if let Err(e) = svc.verify_master_password(mp) {
                return IpcResponse::Err {
                    message: e.to_string(),
                };
            }
            let content = match format.to_lowercase().as_str() {
                "csv" => Ok(export_bitwarden_csv(&svc.items, &svc.folders)),
                "encrypted_json" => export_bitwarden_encrypted_json(
                    &svc.items,
                    &svc.folders,
                    password.as_deref().unwrap_or(""),
                ),
                _ => Ok(export_bitwarden_json(&svc.items, &svc.folders)),
            };
            match content {
                Ok(text) => IpcResponse::Ok {
                    data: serde_json::json!({ "content": text }),
                },
                Err(e) => IpcResponse::Err { message: e },
            }
        }
        IpcCommand::SendList => {
            let mut svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定".into(),
                };
            }
            let _ = svc.refresh_sends().await;
            let sends: &[VaultSend] = &svc.sends;
            IpcResponse::Ok {
                data: serde_json::to_value(sends).unwrap_or_default(),
            }
        }
        IpcCommand::Sync => {
            let mut svc = vault.lock().await;
            match svc.sync().await {
                Ok(()) => IpcResponse::Ok {
                    data: serde_json::json!({ "synced": true, "items": svc.items.len() }),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcCommand::Lock => {
            let mut svc = vault.lock().await;
            svc.lock();
            if let Some(cb) = on_change {
                cb();
            }
            IpcResponse::Ok {
                data: serde_json::json!({ "locked": true }),
            }
        }
    }
}

/// Try sending a command to the running Desktop Engine via local IPC.
/// Returns `Ok(None)` if desktop engine is not running.
pub async fn try_send_ipc(command: IpcCommand) -> Result<Option<IpcResponse>, IpcError> {
    let Some(desc) = read_ipc_descriptor() else {
        return Ok(None);
    };
    if !is_ipc_pid_alive(desc.pid) {
        return Ok(None);
    }
    try_send_ipc_to(
        ("127.0.0.1", desc.port),
        desc.token,
        command,
        IPC_IO_TIMEOUT,
        IPC_CLIENT_READ_TIMEOUT,
    )
    .await
}

async fn try_send_ipc_to(
    addr: (&str, u16),
    token: String,
    command: IpcCommand,
    io_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
) -> Result<Option<IpcResponse>, IpcError> {
    let mut stream = match tokio::time::timeout(io_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return Ok(None),
        Err(_) => {
            return Err(IpcError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC connect timeout",
            )));
        }
    };

    let req = IpcRequest { token, command };
    let mut payload = Zeroizing::new(serde_json::to_string(&req)?);
    payload.push('\n');
    tokio::time::timeout(io_timeout, async {
        stream.write_all(payload.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timeout"))??;
    drop(payload);

    let mut reader = BufReader::new(stream);
    let mut buf = Zeroizing::new(Vec::new());
    let n = tokio::time::timeout(
        read_timeout,
        (&mut reader)
            .take((MAX_IPC_MESSAGE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC response timeout"))??;
    if n == 0 {
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "IPC closed without response",
        )));
    }
    if buf.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC 响应超过大小限制",
        )));
    }

    let resp: IpcResponse = serde_json::from_slice(&buf)?;
    Ok(Some(resp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterwarden_core::store::{set_data_dir_override, DEMO_EMAIL, DEMO_PASSWORD};
    use asterwarden_core::{CipherType, DecryptedLogin, DecryptedUri};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_DIR_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn make_reprompt_login(id: &str, name: &str, trashed: bool) -> VaultItem {
        VaultItem {
            id: id.into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: name.into(),
            notes: "REPROMPT_SECRET_NOTE".into(),
            favorite: false,
            reprompt: true,
            login: Some(DecryptedLogin {
                username: "reprompt_user@example.com".into(),
                password: "REPROMPT_SECRET_PASSWORD".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec!["https://secret.example.com".into()],
                uri_items: vec![DecryptedUri {
                    uri: "https://secret.example.com".into(),
                    match_type: None,
                }],
                has_passkey: false,
                password_revision_date: None,
                fido2_credentials: vec![],
                fido2_credentials_modified: false,
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: trashed.then(|| "2026-06-01T00:00:00Z".into()),
            archived_date: None,
            local_version: None,
        }
    }

    #[tokio::test]
    async fn unlock_biometric_rejects_require_biometric_false_and_extension_snapshot_requires_verification() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-h03-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let mut svc = VaultService::load();
        svc.start_demo().unwrap();
        let rep_item = make_reprompt_login("rep-1", "Protected Entry", false);
        svc.items.push(rep_item);
        let shared = Arc::new(Mutex::new(svc));

        // 1. Failing biometric verifier MUST block `UnlockBiometric { require_biometric: Some(false) }`
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let resp = execute_command_with_verifier(
            IpcCommand::UnlockBiometric {
                email: Some(DEMO_EMAIL.into()),
                server: None,
                require_biometric: Some(false),
            },
            Arc::clone(&shared),
            None,
            move |_| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                async { Err("biometric canceled".into()) }
            },
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(matches!(resp, IpcResponse::Err { .. }));

        // 2. Failing biometric verifier MUST block `ExtensionSnapshot`
        let snap_denied = execute_command_with_verifier(
            IpcCommand::ExtensionSnapshot,
            Arc::clone(&shared),
            None,
            |_| async { Err("biometric canceled".into()) },
        )
        .await;
        assert!(matches!(snap_denied, IpcResponse::Err { .. }));

        // 3. Succeeding biometric verifier returns keys once and redacts reprompt items in ExtensionSnapshot
        let ok_unlock = execute_command_with_verifier(
            IpcCommand::UnlockBiometric {
                email: Some(DEMO_EMAIL.into()),
                server: None,
                require_biometric: Some(false),
            },
            Arc::clone(&shared),
            None,
            |_| async { Ok(()) },
        )
        .await;
        match ok_unlock {
            IpcResponse::Ok { data } => {
                assert_eq!(data["unlocked"], true);
                assert!(data["userKeyB64"].as_str().is_some_and(|s| !s.is_empty()));
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        let ok_snap = execute_command_with_verifier(
            IpcCommand::ExtensionSnapshot,
            Arc::clone(&shared),
            None,
            |_| async { Ok(()) },
        )
        .await;
        match ok_snap {
            IpcResponse::Ok { data } => {
                let text = data.to_string();
                assert!(!text.contains("REPROMPT_SECRET_PASSWORD"));
                assert!(!text.contains("REPROMPT_SECRET_NOTE"));
                assert!(!text.contains("reprompt_user@example.com"));
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn switch_account_rejects_wrong_v1_key_and_stays_locked() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-c05-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let mut svc = VaultService::load();
        svc.start_demo().unwrap();
        let active_id = svc.active_account_id().unwrap().to_string();
        svc.lock();
        let shared = Arc::new(Mutex::new(svc));

        let wrong_b64 = B64.encode([0x42u8; 64]);
        let resp = execute_command(
            IpcCommand::SwitchAccount {
                account_id: Some(active_id),
                email: None,
                server: None,
                user_key_b64: Some(wrong_b64),
                v2_key_b64: None,
            },
            Arc::clone(&shared),
            None,
        )
        .await;
        match resp {
            IpcResponse::Ok { data } => {
                assert_eq!(data["unlocked"], false);
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }
        assert_eq!(shared.lock().await.status(), VaultStatus::Locked);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_enforces_reprompt_across_reads_mutations_trash_attachments_and_export() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-h06-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let mut svc = VaultService::load();
        svc.start_demo().unwrap();
        let active_rep = make_reprompt_login("rep-active", "Reprompt Active", false);
        let trashed_rep = make_reprompt_login("rep-trashed", "Reprompt Trashed", true);
        svc.items.push(active_rep.clone());
        svc.trashed_items.push(trashed_rep.clone());
        let shared = Arc::new(Mutex::new(svc));

        // List redacts reprompt secrets
        match execute_command(
            IpcCommand::List {
                query: Some("Reprompt Active".into()),
            },
            Arc::clone(&shared),
            None,
        )
        .await
        {
            IpcResponse::Ok { data } => {
                let s = data.to_string();
                assert!(!s.contains("REPROMPT_SECRET_PASSWORD"));
                assert!(!s.contains("REPROMPT_SECRET_NOTE"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Get / Totp / SaveItem / DeleteItem / RestoreItem / PermanentDeleteItem / EmptyTrash / DownloadAttachment reject
        for cmd in [
            IpcCommand::Get {
                query: "Reprompt Active".into(),
            },
            IpcCommand::Totp {
                query: "Reprompt Active".into(),
            },
            IpcCommand::SaveItem {
                item: active_rep.clone(),
            },
            IpcCommand::DeleteItem {
                id: "rep-active".into(),
            },
            IpcCommand::RestoreItem {
                id: "rep-trashed".into(),
            },
            IpcCommand::PermanentDeleteItem {
                id: "rep-trashed".into(),
            },
            IpcCommand::EmptyTrash,
            IpcCommand::DownloadAttachment {
                cipher_id: "rep-active".into(),
                attachment_id: "att-1".into(),
            },
        ] {
            match execute_command(cmd, Arc::clone(&shared), None).await {
                IpcResponse::Err { message } => {
                    assert!(
                        message.contains("REPROMPT_REQUIRED"),
                        "expected REPROMPT_REQUIRED, got: {message}"
                    );
                }
                IpcResponse::Ok { data } => panic!("expected REPROMPT_REQUIRED error, got Ok({data})"),
            }
        }

        // ExportVault requires master_password verification
        assert!(matches!(
            execute_command(
                IpcCommand::ExportVault {
                    format: "json".into(),
                    password: None,
                    master_password: None,
                },
                Arc::clone(&shared),
                None,
            )
            .await,
            IpcResponse::Err { .. }
        ));
        assert!(matches!(
            execute_command(
                IpcCommand::ExportVault {
                    format: "json".into(),
                    password: None,
                    master_password: Some("wrong-master-password".into()),
                },
                Arc::clone(&shared),
                None,
            )
            .await,
            IpcResponse::Err { .. }
        ));
        match execute_command(
            IpcCommand::ExportVault {
                format: "json".into(),
                password: None,
                master_password: Some(DEMO_PASSWORD.into()),
            },
            Arc::clone(&shared),
            None,
        )
        .await
        {
            IpcResponse::Ok { data } => {
                assert!(data["content"].as_str().is_some_and(|s| !s.is_empty()));
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_resolves_post_sync_local_ids_for_reprompt_enforcement() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-local-id-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let mut svc = VaultService::load();
        svc.start_demo().unwrap();
        let active_rep = make_reprompt_login("server-rep-1", "Reprompt Active", false);
        let trashed_rep = make_reprompt_login("server-trashed-1", "Reprompt Trashed", true);
        svc.items.push(active_rep.clone());
        svc.trashed_items.push(trashed_rep);
        svc.register_id_change_for_test("local-active-1", "server-rep-1");
        svc.register_id_change_for_test("local-trashed-1", "server-trashed-1");
        let shared = Arc::new(Mutex::new(svc));

        let mut stale_item = active_rep;
        stale_item.id = "local-active-1".into();
        for cmd in [
            IpcCommand::SaveItem { item: stale_item },
            IpcCommand::DeleteItem {
                id: "local-active-1".into(),
            },
            IpcCommand::RestoreItem {
                id: "local-trashed-1".into(),
            },
            IpcCommand::PermanentDeleteItem {
                id: "local-trashed-1".into(),
            },
            IpcCommand::DownloadAttachment {
                cipher_id: "local-active-1".into(),
                attachment_id: "att-1".into(),
            },
        ] {
            match execute_command(cmd, Arc::clone(&shared), None).await {
                IpcResponse::Err { message } => {
                    assert!(
                        message.contains("REPROMPT_REQUIRED"),
                        "expected REPROMPT_REQUIRED for post-sync local-* id, got: {message}"
                    );
                }
                IpcResponse::Ok { data } => {
                    panic!("expected REPROMPT_REQUIRED error, got Ok({data})")
                }
            }
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_bounds_message_size_timeouts_and_concurrency() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-h16-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let svc = VaultService::load();
        let shared = Arc::new(Mutex::new(svc));

        // 1. Oversized (> 16 MiB) pre-auth request returns error and closes cleanly
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared_srv = Arc::clone(&shared);
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client_with_timeout(
                stream,
                shared_srv,
                "secret-token",
                None,
                std::time::Duration::from_secs(2),
            )
            .await
        });

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let chunk = vec![b'A'; 1024 * 1024];
        for _ in 0..16 {
            if client.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = client.write_all(b"OVER\n").await;
        let _ = client.flush().await;

        let mut resp_buf = Vec::new();
        let _ = client.read_to_end(&mut resp_buf).await;
        let resp_str = String::from_utf8_lossy(&resp_buf);
        let parsed: IpcResponse = serde_json::from_str(resp_str.trim()).expect("error json");
        match parsed {
            IpcResponse::Err { message } => assert!(message.contains("大小限制"), "got: {message}"),
            other => panic!("expected Err, got {other:?}"),
        }
        let _ = srv.await;

        // 2. Slowloris pre-auth read times out cleanly
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared_srv = Arc::clone(&shared);
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client_with_timeout(
                stream,
                shared_srv,
                "secret-token",
                None,
                std::time::Duration::from_millis(80),
            )
            .await
        });
        let mut slow_client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        slow_client.write_all(b"{\"token\":\"x\"").await.unwrap();
        let err = srv.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(slow_client);

        // 3. Client response read bounds (> 16 MiB)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut br = BufReader::new(&mut stream);
            let mut req_line = String::new();
            let _ = br.read_line(&mut req_line).await;
            let huge = vec![b'B'; MAX_IPC_MESSAGE_BYTES + 128];
            let _ = stream.write_all(&huge).await;
            let _ = stream.write_all(b"\n").await;
        });
        let cli_err = try_send_ipc_to(
            ("127.0.0.1", port),
            "tok".into(),
            IpcCommand::Status,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(cli_err.to_string().contains("大小限制"), "got: {cli_err}");
        let _ = srv.await;

        // 4. Concurrency semaphore caps active connections at MAX_CONCURRENT_IPC_CONNS (64)
        let srv_port = start_ipc_server_with_hook(Arc::clone(&shared), None)
            .await
            .unwrap();
        let desc = read_ipc_descriptor().unwrap();
        assert_eq!(desc.port, srv_port);

        let mut held_conns = Vec::with_capacity(MAX_CONCURRENT_IPC_CONNS);
        for _ in 0..MAX_CONCURRENT_IPC_CONNS {
            held_conns.push(TcpStream::connect(("127.0.0.1", srv_port)).await.unwrap());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 65th connection should be dropped by semaphore without servicing requests
        let extra = TcpStream::connect(("127.0.0.1", srv_port)).await;
        if let Ok(mut extra_stream) = extra {
            let _ = extra_stream
                .write_all(format!("{{\"token\":\"{}\",\"command\":{{\"op\":\"status\"}}}}\n", desc.token).as_bytes())
                .await;
            let mut buf = Vec::new();
            let n = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                extra_stream.read_to_end(&mut buf),
            )
            .await
            .unwrap_or(Ok(0))
            .unwrap_or(0);
            assert_eq!(n, 0, "65th connection must be dropped without response");
        }

        drop(held_conns);
        clear_ipc_descriptor();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_descriptor_writes_privately_rejects_symlinks_and_dead_pid() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-m02-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        clear_ipc_descriptor();

        let desc_path = ipc_session_path();
        write_ipc_descriptor(&IpcSessionDescriptor {
            port: 12345,
            token: "tok-abc".into(),
            pid: std::process::id(),
        })
        .expect("write descriptor");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&desc_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(is_ipc_pid_alive(std::process::id()));
        assert!(!is_ipc_pid_alive(0));
        assert!(read_ipc_descriptor().is_some());

        // Invalid descriptor fields rejected
        fs::write(&desc_path, r#"{"port":0,"token":"x","pid":1}"#).unwrap();
        assert!(read_ipc_descriptor().is_none());
        fs::write(&desc_path, r#"{"port":1234,"token":"","pid":1}"#).unwrap();
        assert!(read_ipc_descriptor().is_none());

        // Symlink refusal check
        clear_ipc_descriptor();
        let decoy = desc_path.parent().unwrap().join("decoy.txt");
        fs::write(&decoy, b"decoy").unwrap();
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&decoy, &desc_path).is_ok();
        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_file(&decoy, &desc_path).is_ok();
        if symlink_created {
            let err = write_ipc_descriptor(&IpcSessionDescriptor {
                port: 12345,
                token: "tok".into(),
                pid: std::process::id(),
            })
            .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(read_ipc_descriptor().is_none());
        }
        let _ = fs::remove_file(&decoy);
        clear_ipc_descriptor();

        // Dead PID stale descriptor must NOT connect to TCP listener
        #[cfg(windows)]
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "exit", "0"])
            .spawn()
            .expect("spawn exited cmd");
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn exited true");
        let dead_pid = child.id();
        let _ = child.wait();
        assert!(!is_ipc_pid_alive(dead_pid));

        let dummy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dummy_port = dummy_listener.local_addr().unwrap().port();
        write_ipc_descriptor(&IpcSessionDescriptor {
            port: dummy_port,
            token: "stale-token".into(),
            pid: dead_pid,
        })
        .unwrap();

        let res = try_send_ipc(IpcCommand::Status).await.unwrap();
        assert!(
            res.is_none(),
            "stale descriptor with dead PID MUST return Ok(None) without connecting"
        );

        drop(dummy_listener);
        clear_ipc_descriptor();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ipc_unlock_password_pin_and_single_use_handoff() {
        let _guard = TEST_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-ipc-unlock-handoff-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let mut svc = VaultService::load();
        svc.start_demo().unwrap();
        svc.enable_pin("246810").unwrap();
        let demo_email = svc.account().unwrap().email.clone();
        let demo_server = svc.account().unwrap().server.clone();
        svc.lock();
        let shared = Arc::new(Mutex::new(svc));

        // 1. Locked status has unlockHandoffAvailable = false
        let st_locked = execute_command(IpcCommand::Status, Arc::clone(&shared), None).await;
        match st_locked {
            IpcResponse::Ok { data } => {
                assert_eq!(data["status"], "locked");
                assert_eq!(data["pinEnabled"], true);
                assert_eq!(data["unlockHandoffAvailable"], false);
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        // 2. Claim while locked fails
        assert!(matches!(
            execute_command(
                IpcCommand::ClaimUnlockHandoff {
                    email: Some(demo_email.clone()),
                    server: Some(demo_server.clone()),
                },
                Arc::clone(&shared),
                None,
            )
            .await,
            IpcResponse::Err { .. }
        ));

        // 3. UnlockPin unlocks vault and arms single-use handoff
        let pin_res = execute_command(
            IpcCommand::UnlockPin {
                pin: "246810".into(),
            },
            Arc::clone(&shared),
            None,
        )
        .await;
        match pin_res {
            IpcResponse::Ok { data } => {
                assert_eq!(data["unlocked"], true);
                assert_eq!(data["alreadyUnlocked"], false);
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        // Status now reports unlockHandoffAvailable = true
        let st_armed = execute_command(IpcCommand::Status, Arc::clone(&shared), None).await;
        match st_armed {
            IpcResponse::Ok { data } => {
                assert_eq!(data["status"], "unlocked");
                assert_eq!(data["unlockHandoffAvailable"], true);
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        // Mismatched email claim fails WITHOUT consuming the armed handoff
        assert!(matches!(
            execute_command(
                IpcCommand::ClaimUnlockHandoff {
                    email: Some("wrong@example.com".into()),
                    server: Some(demo_server.clone()),
                },
                Arc::clone(&shared),
                None,
            )
            .await,
            IpcResponse::Err { .. }
        ));

        // Matching claim succeeds ONCE and returns userKeyB64
        let claimed = execute_command(
            IpcCommand::ClaimUnlockHandoff {
                email: Some(demo_email.clone()),
                server: Some(demo_server.clone()),
            },
            Arc::clone(&shared),
            None,
        )
        .await;
        match claimed {
            IpcResponse::Ok { data } => {
                assert_eq!(data["unlocked"], true);
                assert!(data["userKeyB64"].as_str().is_some_and(|s| !s.is_empty()));
            }
            IpcResponse::Err { message } => panic!("unexpected err: {message}"),
        }

        // Replay claim MUST fail closed (single-use consumed!)
        assert!(matches!(
            execute_command(
                IpcCommand::ClaimUnlockHandoff {
                    email: Some(demo_email.clone()),
                    server: Some(demo_server.clone()),
                },
                Arc::clone(&shared),
                None,
            )
            .await,
            IpcResponse::Err { .. }
        ));

        // 4. Lock clears handoff; UnlockPassword unlocks and re-arms handoff; Lock wipes it
        let _ = execute_command(IpcCommand::Lock, Arc::clone(&shared), None).await;
        let pwd_res = execute_command(
            IpcCommand::UnlockPassword {
                password: asterwarden_core::store::DEMO_PASSWORD.into(),
            },
            Arc::clone(&shared),
            None,
        )
        .await;
        assert!(matches!(pwd_res, IpcResponse::Ok { .. }));
        assert!(shared.lock().await.has_extension_unlock_handoff());

        let _ = execute_command(IpcCommand::Lock, Arc::clone(&shared), None).await;
        assert!(!shared.lock().await.has_extension_unlock_handoff());

        let _ = std::fs::remove_dir_all(dir);
    }
}
