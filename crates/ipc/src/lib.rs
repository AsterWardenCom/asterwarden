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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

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
    ExportVault { format: String, password: Option<String> },
    SendList,
    Sync,
    Lock,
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

pub fn clear_ipc_descriptor() {
    let _ = fs::remove_file(ipc_session_path());
}

fn write_ipc_descriptor(desc: &IpcSessionDescriptor) -> std::io::Result<()> {
    let path = ipc_session_path();
    let json = serde_json::to_string(desc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    fs::write(&path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn read_ipc_descriptor() -> Option<IpcSessionDescriptor> {
    let raw = fs::read_to_string(ipc_session_path()).ok()?;
    serde_json::from_str(&raw).ok()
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

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let vault_ref = Arc::clone(&vault);
            let expected_token = token.clone();
            let hook_ref = on_change.clone();
            tokio::spawn(async move {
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
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    if buf_reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }

    let response = match serde_json::from_str::<IpcRequest>(&line) {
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
    };

    let mut out = serde_json::to_string(&response)
        .unwrap_or_else(|_| r#"{"status":"err","message":"serialization error"}"#.into());
    out.push('\n');
    writer.write_all(out.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn execute_command(
    cmd: IpcCommand,
    vault: Arc<Mutex<VaultService>>,
    on_change: Option<&Arc<dyn Fn() + Send + Sync>>,
) -> IpcResponse {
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
        IpcCommand::UnlockBiometric {
            email,
            server,
            require_biometric,
        } => {
            let mut svc = vault.lock().await;
            let require_bio = require_biometric.unwrap_or(true);

            // If caller specified a target account, ensure Desktop is on that exact account
            // instead of returning another account's key or a mismatched V2 error.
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

            if svc.status() == VaultStatus::Unlocked {
                if require_bio {
                    if let Err(msg) = asterwarden_core::biometric::verify_user(
                        "使用 Windows Hello 解锁 Aster Warden Chrome 插件",
                    )
                    .await
                    {
                        return IpcResponse::Err { message: msg };
                    }
                }
                IpcResponse::Ok {
                    data: serde_json::json!({
                        "unlocked": true,
                        "email": svc.account().map(|a| a.email.clone()),
                        "server": svc.account().map(|a| a.server.clone()),
                        "isV2": svc.is_v2_session(),
                        "userKeyB64": svc.export_session_user_key_b64(),
                        "v2KeyB64": svc.export_session_v2_key_b64(),
                        "itemCount": svc.items.len(),
                    }),
                }
            } else if !require_bio {
                // Passive sync check when Desktop is locked: never pop biometric unsolicited
                IpcResponse::Ok {
                    data: serde_json::json!({
                        "unlocked": false,
                        "status": "locked",
                        "email": svc.account().map(|a| a.email.clone()),
                        "server": svc.account().map(|a| a.server.clone()),
                        "isV2": svc.is_v2_session(),
                    }),
                }
            } else {
                match svc.unlock_with_biometric().await {
                    Ok(()) => {
                        if let Some(cb) = on_change {
                            cb();
                        }
                        IpcResponse::Ok {
                            data: serde_json::json!({
                                "unlocked": true,
                                "email": svc.account().map(|a| a.email.clone()),
                                "server": svc.account().map(|a| a.server.clone()),
                                "isV2": svc.is_v2_session(),
                                "userKeyB64": svc.export_session_user_key_b64(),
                                "v2KeyB64": svc.export_session_v2_key_b64(),
                                "itemCount": svc.items.len(),
                            }),
                        }
                    }
                    Err(e) => IpcResponse::Err {
                        message: e.to_string(),
                    },
                }
            }
        }
        IpcCommand::ExtensionSnapshot => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定".into(),
                };
            }
            IpcResponse::Ok {
                data: serde_json::json!({
                    "account": svc.account(),
                    "items": svc.items,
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
            let items: Vec<VaultItem> = svc.search_items(query.as_deref().unwrap_or(""));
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
            let is_v2 = vault.lock().await.is_v2_session();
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
            let is_v2 = vault.lock().await.is_v2_session();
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
            let is_v2 = vault.lock().await.is_v2_session();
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
            let (is_v2, is_trashed) = {
                let svc = vault.lock().await;
                (
                    svc.is_v2_session(),
                    svc.trashed_items
                        .iter()
                        .any(|i| i.id == id && i.deleted_date.is_some()),
                )
            };
            if !is_trashed {
                return IpcResponse::Err {
                    message: "只能彻底删除回收站中的项目，请先移入回收站".into(),
                };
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
            let is_v2 = vault.lock().await.is_v2_session();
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
        IpcCommand::ExportVault { format, password } => {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked {
                return IpcResponse::Err {
                    message: "桌面端密码库已锁定".into(),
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

    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", desc.port)).await else {
        return Ok(None);
    };

    let req = IpcRequest {
        token: desc.token,
        command,
    };
    let mut payload = serde_json::to_string(&req)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;

    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(Some(resp))
}
