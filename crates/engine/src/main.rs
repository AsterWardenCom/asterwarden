//! AsterWarden Process-Isolated Rust Security Engine (`asterwarden-engine`)
//!
//! 1Password 8 Architecture:
//! - Runs as an isolated native OS child process owned by Electron Main Process.
//! - Holds ALL cryptographic keys (`ZeroizeOnDrop`), SQLite WAL encrypted database,
//!   0ms optimistic sync queue, SignalR WebSocket push sync, Windows Hello / PIN unlock,
//!   built-in OpenSSH Agent, Chrome Native Messaging bridge, and `aw` CLI IPC server.
//! - Communicates with Electron Main Process via line-delimited JSON-RPC over stdin/stdout.

mod clipboard;
mod native_messaging;
mod quick;
mod ssh_agent;
mod webauthn;

use asterwarden_core::{
    api::resolve_endpoints,
    biometric,
    db::{
        clear_unconfirmed_writes, db_file_path_string, get_app_setting, list_unconfirmed_writes,
        set_app_setting,
    },
    generator::{
        evaluate_secret_strength_bits, generate_secret, generate_username, GeneratorOptions,
        UsernameGeneratorOptions,
    },
    portability::{
        export_1password_1pux, export_1password_csv, export_bitwarden_csv,
        export_bitwarden_encrypted_json, export_bitwarden_json, export_chrome_csv_with_stats,
        parse_bitwarden_any_json_import_full,
    },
    psl::is_ip_literal,
    realtime::{spawn_realtime_listener_with_provider, RealtimeEvent},
    send::{NewFileSendParams, NewTextSendParams, UpdateSendParams},
    ssh_keygen::{generate_ssh_keypair, SshKeyAlgorithm},
    store::resolve_safe_attachment_path,
    totp::generate_totp,
    wallet::{derive_wallet_from_mnemonic, generate_wallet, WalletChain},
    watchtower::{analyze_vault_with_breaches, check_breached_passwords},
    AuthRequestState, DevicePollOutcome, ServerConfig, VaultItem, VaultLoginOutcome, VaultService,
    VaultStatus,
};
use asterwarden_ipc::{clear_ipc_descriptor, start_ipc_server_with_hook};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};
use zeroize::Zeroizing;

use crate::clipboard::copy_secret_with_auto_clear;
use crate::native_messaging::{
    install_native_messaging_manifest, refresh_native_messaging_host_if_installed,
    run_native_messaging_host,
};
use crate::ssh_agent::{default_agent_endpoint, spawn_ssh_agent, ApprovalMap};
use crate::webauthn::{perform_browser_webauthn_2fa, perform_native_webauthn_2fa};

#[derive(Debug, Deserialize)]
struct RpcRequest {
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    id: Value,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

const REPROMPT_AUTH_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const MAX_ATTACHMENT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_FAVICON_BYTES: usize = 512 * 1024;
const SAFE_LOCKED_SETTINGS: &[&str] = &["desktop_shell_prefs", "language", "theme", "locale"];

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing to write through symlink",
            ));
        }
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing target parent directory")
    })?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4().simple()));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing to write through symlink",
            ));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn require_unlocked_account(
    svc: &VaultService,
    params: &Value,
    require_param: bool,
) -> Result<String, String> {
    if svc.status() != VaultStatus::Unlocked {
        return Err("Vault is locked".into());
    }
    let active = svc.active_account_id().ok_or("No active account")?;
    let provided = params["accountId"]
        .as_str()
        .or_else(|| params["account_id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match provided {
        Some(acc) if acc != active => Err("Vault locked or account changed".into()),
        Some(acc) => Ok(acc.to_string()),
        None if require_param => Err("Missing accountId".into()),
        None => Ok(active.to_string()),
    }
}

fn is_internal_or_reserved_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty()
        || norm == "localhost"
        || !norm.contains('.')
        || is_ip_literal(&norm)
        || norm.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '?' | '#' | '@' | ':' | '[' | ']')
        })
    {
        return true;
    }
    const BLOCKED_SUFFIXES: &[&str] = &[
        ".local",
        ".internal",
        ".lan",
        ".corp",
        ".home",
        ".arpa",
        ".onion",
        ".localhost",
        ".localdomain",
        ".intranet",
        ".private",
        ".test",
        ".invalid",
        ".example",
    ];
    BLOCKED_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

fn validate_favicon_host(raw_host: &str) -> Result<String, String> {
    let norm = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if is_internal_or_reserved_host(&norm) {
        return Err(format!("不允许请求内部或无效域名的图标: `{raw_host}`"));
    }
    Ok(norm)
}

fn resolve_favicon_fetch_url(
    params: &Value,
    default_icon_base: Option<&str>,
) -> Result<url::Url, String> {
    let parsed = if let Some(raw_url) = params["url"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        let u = url::Url::parse(raw_url).map_err(|e| format!("无效图标 URL: {e}"))?;
        if let Some(segs) = u.path_segments() {
            let seg_vec: Vec<&str> = segs.collect();
            if seg_vec.len() >= 2 && seg_vec.last() == Some(&"icon.png") {
                validate_favicon_host(seg_vec[seg_vec.len() - 2])?;
            }
        }
        u
    } else if let Some(raw_host) = params["host"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        let host = validate_favicon_host(raw_host)?;
        let base = params["iconBaseUrl"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(default_icon_base)
            .unwrap_or("https://icons.bitwarden.net")
            .trim_end_matches('/');
        let built = format!("{base}/{host}/icon.png");
        url::Url::parse(&built).map_err(|e| format!("无效图标服务 URL: {e}"))?
    } else {
        return Err("缺少图标 url 或 host 参数".into());
    };

    if parsed.scheme() != "https" {
        return Err("仅允许通过 HTTPS 获取网站图标".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("图标 URL 不允许包含凭据".into());
    }
    let url_host = parsed
        .host_str()
        .ok_or_else(|| "图标 URL 缺少主机名".to_string())?;
    if is_internal_or_reserved_host(url_host) {
        return Err(format!("禁止请求私有或内部主机图标: `{url_host}`"));
    }
    Ok(parsed)
}

fn is_allowed_favicon_mime(content_type: Option<&str>) -> Option<String> {
    let raw = content_type?.split(';').next()?.trim().to_ascii_lowercase();
    match raw.as_str() {
        "image/png"
        | "image/jpeg"
        | "image/jpg"
        | "image/gif"
        | "image/webp"
        | "image/x-icon"
        | "image/vnd.microsoft.icon"
        | "image/bmp"
        | "image/avif" => Some(raw),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct AuthorizedReprompt {
    account_id: String,
    revision_date: Option<String>,
    local_version: Option<u64>,
    authorized_at: std::time::Instant,
}

#[derive(Default)]
struct RepromptAuthStore {
    entries: std::sync::Mutex<HashMap<String, AuthorizedReprompt>>,
}

impl RepromptAuthStore {
    fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn authorize(&self, account_id: &str, item: &VaultItem) {
        self.authorize_at(account_id, item, std::time::Instant::now());
    }

    fn authorize_at(&self, account_id: &str, item: &VaultItem, now: std::time::Instant) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(
            item.id.clone(),
            AuthorizedReprompt {
                account_id: account_id.to_string(),
                revision_date: item.revision_date.clone(),
                local_version: item.local_version,
                authorized_at: now,
            },
        );
    }

    fn is_authorized(&self, account_id: &str, item: &VaultItem) -> bool {
        self.is_authorized_at(account_id, item, std::time::Instant::now())
    }

    fn is_authorized_at(
        &self,
        account_id: &str,
        item: &VaultItem,
        now: std::time::Instant,
    ) -> bool {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let matches = map.get(&item.id).is_some_and(|entry| {
            entry.account_id == account_id
                && entry.revision_date == item.revision_date
                && entry.local_version == item.local_version
                && now.saturating_duration_since(entry.authorized_at) <= REPROMPT_AUTH_TTL
        });
        if !matches {
            map.remove(&item.id);
        }
        matches
    }

    fn prune_for_vault(&self, svc: &VaultService) {
        if svc.status() != VaultStatus::Unlocked {
            self.clear();
            return;
        }
        let Some(active_account_id) = svc.active_account_id() else {
            self.clear();
            return;
        };
        let now = std::time::Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|item_id, entry| {
            if entry.account_id != active_account_id
                || now.saturating_duration_since(entry.authorized_at) > REPROMPT_AUTH_TTL
            {
                return false;
            }
            svc.items
                .iter()
                .chain(&svc.trashed_items)
                .find(|i| i.id == *item_id)
                .is_some_and(|item| {
                    item.reprompt
                        && item.revision_date == entry.revision_date
                        && item.local_version == entry.local_version
                })
        });
    }
}

#[cfg(test)]
pub(crate) static TEST_DATA_DIR_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EngineRuntime {
    vault: Arc<Mutex<VaultService>>,
    event_tx: mpsc::UnboundedSender<Value>,
    flush_notify: Arc<Notify>,
    realtime_stop: Mutex<Option<watch::Sender<bool>>>,
    ssh_agent_stop: Mutex<Option<watch::Sender<bool>>>,
    ssh_approvals: ApprovalMap,
    passkey_cancel: Mutex<Option<(u64, oneshot::Sender<()>)>>,
    passkey_seq: AtomicU64,
    reprompt_auth: Arc<RepromptAuthStore>,
}

impl EngineRuntime {
    async fn start_passkey_ceremony(&self) -> (u64, oneshot::Receiver<()>) {
        let ceremony_id = self.passkey_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = oneshot::channel();
        if let Some((_, old)) = self.passkey_cancel.lock().await.replace((ceremony_id, tx)) {
            let _ = old.send(());
        }
        (ceremony_id, rx)
    }

    async fn cancel_passkey_ceremony(&self, target_id: Option<u64>) -> bool {
        let mut guard = self.passkey_cancel.lock().await;
        match (target_id, guard.as_ref()) {
            (Some(want), Some((cur, _))) if *cur != want => false,
            (_, Some(_)) => {
                if let Some((_, tx)) = guard.take() {
                    let _ = tx.send(());
                }
                true
            }
            (_, None) => false,
        }
    }

    async fn finish_passkey_ceremony(&self, ceremony_id: u64) {
        let mut guard = self.passkey_cancel.lock().await;
        if guard.as_ref().is_some_and(|(id, _)| *id == ceremony_id) {
            *guard = None;
        }
    }
    async fn snapshot(&self) -> Value {
        let svc = self.vault.lock().await;
        let status = match svc.status() {
            VaultStatus::LoggedOut => "logged_out",
            VaultStatus::Locked => "locked",
            VaultStatus::Unlocked => "unlocked",
        };
        let ssh_running = self.ssh_agent_stop.lock().await.is_some();
        #[cfg(feature = "v2-create")]
        let v2_create = svc.can_create_personal();
        #[cfg(not(feature = "v2-create"))]
        let v2_create = false;
        let unconfirmed_writes = svc
            .active_account_id()
            .map(list_unconfirmed_writes)
            .unwrap_or_default();
        let unconfirmed_pending_ops = svc.unconfirmed_pending_ops();
        json!({
            "status": status,
            "account": svc.account(),
            "readOnly": svc.is_read_only(),
            "hasPremium": svc.has_premium(),
            "encryptionVersion": svc.encryption_version(),
            "serverVersion": svc.account().and_then(|a| a.server_version.clone()),
            "v2Create": v2_create,
            "v2Read": cfg!(feature = "v2-preview"),
            "v2Write": cfg!(feature = "v2-create"),
            "partialDecryptCount": svc.partial_decrypt_count,
            "decryptWarnings": svc.decrypt_warnings,
            "unconfirmedWrites": unconfirmed_writes,
            "unconfirmedPendingOps": unconfirmed_pending_ops,
            "accounts": svc.list_accounts(),
            "idChanges": svc.id_changes(),
            "accountId": svc.active_account_id(),
            "items": svc.items.iter().map(quick::list_item).collect::<Vec<_>>(),
            "trashedItems": svc.trashed_items.iter().map(quick::list_item).collect::<Vec<_>>(),
            "folders": svc.folders,
            "organizations": svc.organizations,
            "collections": svc.collections,
            "sendCount": svc.sends.len(),
            "biometricEnabled": svc.has_biometric_enabled(),
            "pinEnabled": svc.has_pin_enabled(),
            "syncStatus": svc.sync_status(),
            "dbPath": db_file_path_string(),
            "sshAgent": {
                "enabled": ssh_running,
                "endpoint": default_agent_endpoint(),
            },
        })
    }

    async fn emit_vault_updated(&self) {
        let snap = self.snapshot().await;
        let _ = self.event_tx.send(json!({
            "event": "vault_updated",
            "data": snap,
        }));
    }

    async fn emit_sync_status(&self) {
        let mut status = self.vault.lock().await.sync_status();
        status.state = "syncing".into();
        let _ = self.event_tx.send(json!({
            "event": "sync_status",
            "data": status,
        }));
    }

    fn trigger_background_sync(self: &Arc<Self>, min_age_secs: Option<i64>) {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            {
                let svc = engine.vault.lock().await;
                if svc.status() != VaultStatus::Unlocked
                    || svc.sync_in_flight
                    || svc.account().is_none_or(|a| a.is_demo)
                {
                    return;
                }
                if let Some(min_age) = min_age_secs {
                    if let Some(last) = svc.sync_status().last_sync {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        if now - last < min_age {
                            return;
                        }
                    }
                }
            }
            engine.emit_sync_status().await;
            let _ = VaultService::sync_shared(&engine.vault, true).await;
            let needs_srv_ver = {
                engine
                    .vault
                    .lock()
                    .await
                    .account()
                    .is_some_and(|a| a.server_version.is_none())
            };
            if needs_srv_ver {
                let _ = engine.vault.lock().await.refresh_server_version().await;
            }
            engine.emit_vault_updated().await;
        });
    }

    async fn restart_realtime(&self) {
        self.stop_realtime().await;
        let server = {
            let svc = self.vault.lock().await;
            if svc.status() != VaultStatus::Unlocked
                || svc.account().is_none_or(|a| a.is_demo)
            {
                return;
            }
            svc.account().map(|a| a.server.clone())
        };
        let Some(server) = server else {
            return;
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let stop_tx_guard = stop_rx.clone();
        *self.realtime_stop.lock().await = Some(stop_tx);

        let (rt_tx, mut rt_rx) = mpsc::unbounded_channel::<RealtimeEvent>();
        let vault_for_tokens = Arc::clone(&self.vault);
        spawn_realtime_listener_with_provider(
            server,
            move || {
                let v = Arc::clone(&vault_for_tokens);
                async move {
                    let mut svc = v.lock().await;
                    svc.realtime_credentials().await.map(|(_, tok)| tok)
                }
            },
            rt_tx,
            stop_rx,
        );

        let vault_ref = Arc::clone(&self.vault);
        let event_tx = self.event_tx.clone();
        let flush_notify = Arc::clone(&self.flush_notify);

        tokio::spawn(async move {
            while let Some(ev) = rt_rx.recv().await {
                match ev {
                    RealtimeEvent::Connected => {
                        let status = {
                            let mut svc = vault_ref.lock().await;
                            svc.realtime_connected = true;
                            svc.sync_status()
                        };
                        let _ = event_tx.send(json!({ "event": "sync_status", "data": status }));
                    }
                    RealtimeEvent::Disconnected(_msg) => {
                        let status = {
                            let mut svc = vault_ref.lock().await;
                            svc.realtime_connected = false;
                            svc.sync_status()
                        };
                        let _ = event_tx.send(json!({ "event": "sync_status", "data": status }));
                    }
                    RealtimeEvent::AuthRequestPush { request_id: _ } => {
                        let pending = {
                            let mut svc = vault_ref.lock().await;
                            if svc.status() == VaultStatus::Unlocked {
                                svc.list_pending_auth_requests().await.unwrap_or_default()
                            } else {
                                vec![]
                            }
                        };
                        let _ = event_tx.send(json!({
                            "event": "pending_auth_requests",
                            "data": pending,
                        }));
                        if let Some(first) = pending.into_iter().next() {
                            let _ = event_tx.send(json!({
                                "event": "auth_request_push",
                                "data": first,
                            }));
                        }
                    }
                    RealtimeEvent::SyncRequired { reason } => {
                        // Small debounce so rapid multi-item server updates coalesce into one sync
                        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                        if *stop_tx_guard.borrow() {
                            break;
                        }
                        {
                            let svc = vault_ref.lock().await;
                            if svc.status() != VaultStatus::Unlocked || svc.sync_in_flight {
                                continue;
                            }
                            let mut status = svc.sync_status();
                            status.state = "syncing".into();
                            let _ = event_tx.send(json!({"event":"sync_status","data":status}));
                        }
                        let synced = VaultService::sync_shared(&vault_ref, true).await.is_ok();
                        if !synced {
                            let _ = event_tx.send(json!({"event":"sync_failed","data":null}));
                        }
                        if synced {
                            flush_notify.notify_one();
                            let _ = event_tx.send(json!({
                                "event": "realtime_synced",
                                "data": { "reason": reason },
                            }));
                        }
                    }
                }
            }
        });
    }

    async fn stop_realtime(&self) {
        if let Some(tx) = self.realtime_stop.lock().await.take() {
            let _ = tx.send(true);
        }
        let mut svc = self.vault.lock().await;
        svc.realtime_connected = false;
    }

    async fn set_ssh_agent_enabled(&self, enabled: bool) -> Value {
        if enabled {
            let mut guard = self.ssh_agent_stop.lock().await;
            if guard.is_none() {
                let (tx, rx) = watch::channel(false);
                spawn_ssh_agent(
                    Arc::clone(&self.vault),
                    Arc::clone(&self.ssh_approvals),
                    self.event_tx.clone(),
                    rx,
                );
                *guard = Some(tx);
            }
            let _ = set_app_setting("ssh_agent_enabled", "true");
        } else {
            if let Some(tx) = self.ssh_agent_stop.lock().await.take() {
                let _ = tx.send(true);
            }
            let _ = set_app_setting("ssh_agent_enabled", "false");
        }
        json!({
            "enabled": enabled,
            "endpoint": default_agent_endpoint(),
        })
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Mode 1: Chrome / Edge Native Messaging Host bridge
    if std::env::args().any(|a| a == "--native-messaging") {
        return run_native_messaging_host().await;
    }

    // Mode 2: Electron Main Process isolated JSON-RPC Security Engine
    let vault = Arc::new(Mutex::new(VaultService::load()));
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<Value>();
    let ipc_event_tx = event_tx.clone();
    let _ipc_port = start_ipc_server_with_hook(
        Arc::clone(&vault),
        Some(Arc::new(move || {
            let _ = ipc_event_tx.send(json!({ "event": "ipc_vault_changed" }));
        })),
    )
    .await?;
    let flush_notify = Arc::new(Notify::new());

    let engine = Arc::new(EngineRuntime {
        vault: Arc::clone(&vault),
        event_tx: event_tx.clone(),
        flush_notify: Arc::clone(&flush_notify),
        realtime_stop: Mutex::new(None),
        ssh_agent_stop: Mutex::new(None),
        ssh_approvals: Arc::new(Mutex::new(HashMap::new())),
        passkey_cancel: Mutex::new(None),
        passkey_seq: AtomicU64::new(0),
        reprompt_auth: Arc::new(RepromptAuthStore::default()),
    });

    // Keep previously-paired Native Messaging host launcher/copy fresh (essential for Linux AppImage).
    tokio::task::spawn_blocking(|| {
        let _ = refresh_native_messaging_host_if_installed();
    });

    // Auto-start SSH Agent if user previously enabled it
    if get_app_setting("ssh_agent_enabled").as_deref() == Some("true") {
        let _ = engine.set_ssh_agent_enabled(true).await;
    }

    // Dedicated stdout writer task (all responses and events serialized safely without interleaving)
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = out_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    // Forward engine push events to stdout
    {
        let out_for_events = out_tx.clone();
        let engine_for_events = Arc::clone(&engine);
        tokio::spawn(async move {
            while let Some(ev) = event_rx.recv().await {
                if matches!(
                    ev.get("event").and_then(|v| v.as_str()),
                    Some("realtime_synced" | "sync_failed" | "ipc_vault_changed")
                ) {
                    if ev.get("event").and_then(|v| v.as_str()) == Some("ipc_vault_changed") {
                        let unlocked = {
                            let svc = engine_for_events.vault.lock().await;
                            engine_for_events.reprompt_auth.prune_for_vault(&svc);
                            svc.status() == VaultStatus::Unlocked
                        };
                        if unlocked {
                            engine_for_events.restart_realtime().await;
                        } else {
                            engine_for_events.stop_realtime().await;
                        }
                    } else if ev.get("event").and_then(|v| v.as_str()) == Some("realtime_synced") {
                        let svc = engine_for_events.vault.lock().await;
                        engine_for_events.reprompt_auth.prune_for_vault(&svc);
                    }
                    let snap = engine_for_events.snapshot().await;
                    let _ = out_for_events.send(
                        json!({ "event": "vault_updated", "data": snap }).to_string(),
                    );
                }
                if let Ok(line) = serde_json::to_string(&ev) {
                    let _ = out_for_events.send(line);
                }
            }
        });
    }

    // Background Pending Login-with-Device Poller (3s fast fallback + keeps list & badge fresh)
    {
        let engine_ref = Arc::clone(&engine);
        tokio::spawn(async move {
            let mut seen_ids = std::collections::HashSet::<String>::new();
            let mut last_ids = Vec::<String>::new();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let is_unlocked = { engine_ref.vault.lock().await.status() == VaultStatus::Unlocked };
                if !is_unlocked {
                    seen_ids.clear();
                    last_ids.clear();
                    continue;
                }
                let pending = {
                    let mut svc = engine_ref.vault.lock().await;
                    match svc.list_pending_auth_requests().await {
                        Ok(list) => list,
                        Err(asterwarden_core::VaultError::Api(
                            asterwarden_core::api::ApiError::Unauthorized,
                        )) => {
                            svc.expire_session();
                            drop(svc);
                            engine_ref.stop_realtime().await;
                            engine_ref.emit_vault_updated().await;
                            continue;
                        }
                        Err(_) => continue,
                    }
                };
                let cur_ids: Vec<String> = pending.iter().map(|r| r.id.clone()).collect();
                if cur_ids != last_ids {
                    last_ids = cur_ids;
                    let _ = engine_ref.event_tx.send(json!({
                        "event": "pending_auth_requests",
                        "data": pending,
                    }));
                }
                for req in pending {
                    if seen_ids.insert(req.id.clone()) {
                        let _ = engine_ref.event_tx.send(json!({
                            "event": "auth_request_push",
                            "data": req,
                        }));
                    }
                }
            }
        });
    }

    // Lightweight 10-second revision-date watcher: catches organization/collection changes that
    // Vaultwarden does not emit SignalR WebSocket push frames for, while transferring only ~13 bytes
    // when nothing has changed (zero decryption / zero UI updates when unchanged).
    {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                let res = VaultService::check_revision_and_sync_shared(&engine.vault).await;
                match res {
                    Ok(true) => {
                        engine.emit_vault_updated().await;
                    }
                    Err(asterwarden_core::VaultError::Api(
                        asterwarden_core::api::ApiError::Unauthorized,
                    )) => {
                        engine.stop_realtime().await;
                        engine.emit_vault_updated().await;
                    }
                    _ => {}
                }
            }
        });
    }

    // Background Optimistic Sync Queue worker (zero-wait local saves, instant async push + retry!)
    {
        let engine_ref = Arc::clone(&engine);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = engine_ref.flush_notify.notified() => {}
                    _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
                }
                let has_pending = {
                    let svc = engine_ref.vault.lock().await;
                    if svc.status() != VaultStatus::Unlocked
                        || svc.sync_status().pending_count == 0
                    {
                        false
                    } else if let Some(account_id) = svc.active_account_id() {
                        // B07: Skip periodic flush work while queue head awaits manual confirmation.
                        !asterwarden_core::outbox::next(account_id)
                            .ok()
                            .flatten()
                            .is_some_and(|op| asterwarden_core::outbox::is_unconfirmed_create(&op))
                    } else {
                        false
                    }
                };
                if !has_pending {
                    continue;
                }
                engine_ref.emit_sync_status().await;
                let _ = VaultService::sync_shared(&engine_ref.vault, false).await;
                engine_ref.emit_vault_updated().await;
            }
        });
    }

    // Emit initial ready event
    let _ = out_tx.send(
        json!({
            "event": "ready",
            "data": engine.snapshot().await,
        })
        .to_string(),
    );

    // Main NDJSON RPC stdin loop
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let req: RpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = out_tx.send(
                    json!({ "id": null, "ok": false, "error": format!("JSON 解析失败: {e}") })
                        .to_string(),
                );
                continue;
            }
        };

        let engine_clone = Arc::clone(&engine);
        let out_clone = out_tx.clone();
        tokio::spawn(async move {
            let resp = match dispatch_rpc(&engine_clone, &req.method, req.params).await {
                Ok(val) => RpcResponse {
                    id: req.id,
                    ok: true,
                    result: Some(val),
                    error: None,
                },
                Err(err) => RpcResponse {
                    id: req.id,
                    ok: false,
                    result: None,
                    error: Some(err),
                },
            };
            if let Ok(s) = serde_json::to_string(&resp) {
                let _ = out_clone.send(s);
            }
        });
    }

    engine.stop_realtime().await;
    clear_ipc_descriptor();
    Ok(())
}

async fn dispatch_rpc(
    engine: &Arc<EngineRuntime>,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    match method {
        "get_snapshot" => Ok(engine.snapshot().await),
        "quick_snapshot" => Ok(quick::snapshot(&*engine.vault.lock().await)),
        "quick_copy" | "copy_item_field" => {
            quick::copy(&*engine.vault.lock().await, &params, method == "quick_copy")
        }
        "item_detail" | "list_sends" | "search_ids" => {
            let svc = engine.vault.lock().await;
            if svc.status() != VaultStatus::Unlocked
                || svc.active_account_id() != params["accountId"].as_str()
            {
                return Err("Vault locked or account changed".into());
            }
            if method == "list_sends" {
                return Ok(json!(svc.sends));
            }
            let mut items = svc.items.iter().chain(&svc.trashed_items);
            if method == "search_ids" {
                let q = params["query"].as_str().unwrap_or("").trim().to_lowercase();
                let ids: Vec<_> = items
                    .filter(|i| {
                        !i.reprompt
                            && !q.is_empty()
                            && (i.notes.to_lowercase().contains(&q)
                                || i.fields.iter().any(|f| {
                                    !f.hidden
                                        && f.field_type == 0
                                        && !f.name.starts_with("aw:")
                                        && f.value.to_lowercase().contains(&q)
                                })
                                || i.login.as_ref().is_some_and(|l| {
                                    l.uris.iter().any(|u| u.to_lowercase().contains(&q))
                                }))
                    })
                    .map(|i| &i.id)
                    .collect();
                return Ok(json!(ids));
            }
            let requested_id = params["id"].as_str().unwrap_or("");
            let resolved_id = svc.resolve_item_id(requested_id);
            let item = items
                .find(|i| i.id == resolved_id)
                .ok_or("Item not found")?;
            if item.reprompt {
                let account_id = svc.active_account_id().ok_or("No active account")?;
                let provided_pw = params["password"]
                    .as_str()
                    .or_else(|| params["masterPassword"].as_str())
                    .or_else(|| params["master_password"].as_str());
                if let Some(pw) = provided_pw {
                    let raw = Zeroizing::new(pw.to_string());
                    svc.verify_master_password(&raw)
                        .map_err(|e| e.to_string())?;
                    engine.reprompt_auth.authorize(account_id, item);
                } else if !engine.reprompt_auth.is_authorized(account_id, item) {
                    return Err("Master password required".into());
                }
            }
            Ok(json!(item))
        }

        "authorize_item_reprompt" => {
            let item_id = params["itemId"]
                .as_str()
                .or_else(|| params["item_id"].as_str())
                .or_else(|| params["id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing itemId")?
                .to_string();
            let master_password = Zeroizing::new(
                params["masterPassword"]
                    .as_str()
                    .or_else(|| params["master_password"].as_str())
                    .or_else(|| params["password"].as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if master_password.is_empty() {
                return Err("Master password required".into());
            }
            let expected_account_id = {
                let svc = engine.vault.lock().await;
                if svc.status() != VaultStatus::Unlocked {
                    engine.reprompt_auth.clear();
                    return Err("Vault is locked".into());
                }
                let account_id = svc.active_account_id().ok_or("No active account")?.to_string();
                let resolved_id = svc.resolve_item_id(&item_id);
                let exists = svc
                    .items
                    .iter()
                    .chain(&svc.trashed_items)
                    .any(|i| i.id == resolved_id);
                if !exists {
                    return Err("Item not found".into());
                }
                account_id
            };

            let vault_for_verify = Arc::clone(&engine.vault);
            tokio::task::spawn_blocking(move || {
                let svc = vault_for_verify.blocking_lock();
                svc.verify_master_password(&master_password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            let svc = engine.vault.lock().await;
            if svc.status() != VaultStatus::Unlocked
                || svc.active_account_id() != Some(expected_account_id.as_str())
            {
                engine.reprompt_auth.clear();
                return Err("Vault locked or account changed".into());
            }
            let resolved_id = svc.resolve_item_id(&item_id);
            let item = svc
                .items
                .iter()
                .chain(&svc.trashed_items)
                .find(|i| i.id == resolved_id)
                .cloned()
                .ok_or("Item not found")?;
            engine.reprompt_auth.authorize(&expected_account_id, &item);
            Ok(json!({ "item": item }))
        }

        "login" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("").to_string();
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let two_factor = params.get("twoFactor").and_then(|tf| {
                let p = tf["provider"].as_u64()? as u8;
                let t = tf["token"].as_str()?.to_string();
                let r = tf["remember"].as_bool().unwrap_or(true);
                Some((p, t, r))
            });
            let new_dev = params["newDeviceOtp"].as_str().map(str::to_string);

            let outcome = {
                let mut svc = engine.vault.lock().await;
                let tf_ref = two_factor
                    .as_ref()
                    .map(|(p, t, r)| (*p, t.as_str(), *r));
                svc.login(server, &email, &password, tf_ref, new_dev.as_deref())
                    .await
                    .map_err(|e| e.to_string())?
            };
            match outcome {
                VaultLoginOutcome::Unlocked => {
                    engine.vault.lock().await.arm_extension_unlock_handoff();
                    engine.reprompt_auth.clear();
                    let _ = engine.vault.lock().await.refresh_server_version().await;
                    engine.restart_realtime().await;
                    Ok(json!({ "outcome": "unlocked", "snapshot": engine.snapshot().await }))
                }
                VaultLoginOutcome::Challenge(ch) => {
                    Ok(json!({ "outcome": "challenge", "challenge": ch }))
                }
            }
        }

        "login_api_key" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let client_id = params["clientId"].as_str().unwrap_or("").to_string();
            let client_secret = Zeroizing::new(params["clientSecret"].as_str().unwrap_or("").to_string());
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());

            engine
                .vault
                .lock()
                .await
                .login_with_api_key(server, &client_id, &client_secret, &password)
                .await
                .map_err(|e| e.to_string())?;
            engine.vault.lock().await.arm_extension_unlock_handoff();
            engine.reprompt_auth.clear();
            let _ = engine.vault.lock().await.refresh_server_version().await;
            engine.restart_realtime().await;
            Ok(engine.snapshot().await)
        }

        "list_pending_auth_requests" => {
            let list = engine
                .vault
                .lock()
                .await
                .list_pending_auth_requests()
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(list).map_err(|e| e.to_string())?)
        }

        "respond_auth_request" => {
            let request_id = params["requestId"].as_str().unwrap_or("");
            let public_key = params["publicKey"].as_str().unwrap_or("");
            let approved = params["approved"].as_bool().unwrap_or(false);
            engine
                .vault
                .lock()
                .await
                .respond_auth_request(request_id, public_key, approved)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "approved": approved }))
        }

        "start_device_login" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("").to_string();
            let state = engine
                .vault
                .lock()
                .await
                .start_device_login(&server, &email)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(state).map_err(|e| e.to_string())?)
        }

        "poll_device_login" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("").to_string();
            let req: AuthRequestState =
                serde_json::from_value(params["request"].clone()).map_err(|e| e.to_string())?;
            let two_factor = params.get("twoFactor").and_then(|tf| {
                let p = tf["provider"].as_u64()? as u8;
                let t = tf["token"].as_str()?.to_string();
                let r = tf["remember"].as_bool().unwrap_or(true);
                Some((p, t, r))
            });
            let outcome = {
                let mut svc = engine.vault.lock().await;
                let tf_ref = two_factor.as_ref().map(|(p, t, r)| (*p, t.as_str(), *r));
                svc.poll_device_login(server, &email, &req, tf_ref)
                    .await
                    .map_err(|e| e.to_string())?
            };
            match outcome {
                DevicePollOutcome::Approved => {
                    engine.vault.lock().await.arm_extension_unlock_handoff();
                    engine.reprompt_auth.clear();
                    engine.restart_realtime().await;
                    Ok(json!({ "status": "approved", "snapshot": engine.snapshot().await }))
                }
                DevicePollOutcome::Denied => Ok(json!({ "status": "denied" })),
                DevicePollOutcome::Pending => Ok(json!({ "status": "pending" })),
                DevicePollOutcome::Challenge(ch) => Ok(json!({
                    "status": "two_factor_required",
                    "challenge": ch,
                    "providers": ch.providers,
                    "providers2": ch.providers2,
                })),
            }
        }

        "has_remembered_2fa" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("");
            let remembered = engine.vault.lock().await.has_remembered_2fa(&server, email);
            Ok(json!({ "remembered": remembered }))
        }

        "clear_remembered_2fa" => {
            let cleared = if params.get("server").is_some() && params.get("email").is_some() {
                let server: ServerConfig =
                    serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
                let email = params["email"].as_str().unwrap_or("");
                engine.vault.lock().await.clear_remembered_2fa(&server, email);
                true
            } else {
                engine.vault.lock().await.clear_active_remembered_2fa()
            };
            Ok(json!({ "cleared": cleared }))
        }

        "register_account" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("").to_string();
            let name = params["name"].as_str().unwrap_or("").to_string();
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let hint = params["hint"].as_str().map(str::to_string);
            engine
                .vault
                .lock()
                .await
                .register_account(&server, &email, &name, &password, hint.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "registered": true }))
        }

        "send_email_2fa" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("").to_string();
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            engine
                .vault
                .lock()
                .await
                .send_email_2fa(&server, &email, &password)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "sent": true }))
        }

        "webauthn_2fa" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let provider_data = params["providerData"].clone();
            let use_native = params["useNativeDll"].as_bool().unwrap_or(false);
            let web_origin = resolve_endpoints(&server)
                .map_err(|e| e.to_string())?
                .web_vault;

            let (ceremony_id, rx) = engine.start_passkey_ceremony().await;

            let res = if use_native {
                perform_native_webauthn_2fa(&provider_data, &web_origin, rx).await
            } else {
                perform_browser_webauthn_2fa(&provider_data, &web_origin, rx, 120).await
            };
            engine.finish_passkey_ceremony(ceremony_id).await;
            let token_json = res?;
            Ok(json!({ "token": token_json, "ceremonyId": ceremony_id }))
        }

        "cancel_webauthn_2fa" => {
            let target_id = params["ceremonyId"].as_u64();
            let cancelled = engine.cancel_passkey_ceremony(target_id).await;
            Ok(json!({ "cancelled": cancelled }))
        }

        "unlock" => {
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&engine.vault);
            tokio::task::spawn_blocking(move || {
                let mut svc = vault_ref.blocking_lock();
                svc.unlock(&password)?;
                svc.arm_extension_unlock_handoff();
                Ok::<(), asterwarden_core::VaultError>(())
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            engine.reprompt_auth.clear();
            engine.restart_realtime().await;
            engine.flush_notify.notify_one();
            engine.trigger_background_sync(None);
            Ok(engine.snapshot().await)
        }

        "verify_master_password" => {
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&engine.vault);
            tokio::task::spawn_blocking(move || {
                let svc = vault_ref.blocking_lock();
                svc.verify_master_password(&password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            Ok(json!({ "verified": true }))
        }

        "biometric_status" => {
            let avail = biometric::check_availability().await;
            Ok(serde_json::to_value(avail).map_err(|e| e.to_string())?)
        }

        "enable_biometric" => {
            engine
                .vault
                .lock()
                .await
                .enable_biometric()
                .await
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "disable_biometric" => {
            engine
                .vault
                .lock()
                .await
                .disable_biometric()
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "unlock_biometric" => {
            {
                let mut svc = engine.vault.lock().await;
                svc.unlock_with_biometric()
                    .await
                    .map_err(|e| e.to_string())?;
                svc.arm_extension_unlock_handoff();
            }
            engine.reprompt_auth.clear();
            engine.restart_realtime().await;
            engine.flush_notify.notify_one();
            engine.trigger_background_sync(None);
            Ok(engine.snapshot().await)
        }

        "enable_pin" => {
            let pin = Zeroizing::new(params["pin"].as_str().unwrap_or("").to_string());
            engine
                .vault
                .lock()
                .await
                .enable_pin(&pin)
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "disable_pin" => {
            engine
                .vault
                .lock()
                .await
                .disable_pin()
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "unlock_pin" => {
            let pin = Zeroizing::new(params["pin"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&engine.vault);
            tokio::task::spawn_blocking(move || {
                let mut svc = vault_ref.blocking_lock();
                svc.unlock_with_pin(&pin)?;
                svc.arm_extension_unlock_handoff();
                Ok::<(), asterwarden_core::VaultError>(())
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            engine.reprompt_auth.clear();
            engine.restart_realtime().await;
            engine.flush_notify.notify_one();
            engine.trigger_background_sync(None);
            Ok(engine.snapshot().await)
        }

        "switch_account" => {
            let id = params["accountId"].as_str().unwrap_or("").to_string();
            engine.stop_realtime().await;
            {
                let mut svc = engine.vault.lock().await;
                engine.reprompt_auth.clear();
                svc.switch_account(&id).map_err(|e| e.to_string())?;
            }
            Ok(engine.snapshot().await)
        }

        "lock" => {
            engine.stop_realtime().await;
            {
                let mut svc = engine.vault.lock().await;
                svc.lock();
                engine.reprompt_auth.clear();
            }
            Ok(engine.snapshot().await)
        }

        "logout" => {
            engine.stop_realtime().await;
            {
                let mut svc = engine.vault.lock().await;
                engine.reprompt_auth.clear();
                svc.logout().map_err(|e| e.to_string())?;
            }
            Ok(engine.snapshot().await)
        }

        "sync" => {
            engine.emit_sync_status().await;
            let result = VaultService::sync_shared(&engine.vault, true).await;
            if let Err(e) = result {
                engine.emit_vault_updated().await;
                return Err(e.to_string());
            }
            {
                let mut svc = engine.vault.lock().await;
                engine.reprompt_auth.prune_for_vault(&svc);
                let _ = svc.refresh_server_version().await;
            }
            Ok(engine.snapshot().await)
        }

        "sync_if_stale" => {
            let engine_ref = Arc::clone(engine);
            tokio::spawn(async move {
                match VaultService::check_revision_and_sync_shared(&engine_ref.vault).await {
                    Ok(true) => {
                        engine_ref.emit_vault_updated().await;
                    }
                    Err(asterwarden_core::VaultError::Api(
                        asterwarden_core::api::ApiError::Unauthorized,
                    )) => {
                        engine_ref.stop_realtime().await;
                        engine_ref.emit_vault_updated().await;
                    }
                    _ => {}
                }
            });
            Ok(json!({ "scheduled": true }))
        }

        // --- LOCAL-FIRST 0ms OPTIMISTIC MUTATIONS ---
        #[cfg(feature = "v2-create")]
        "v2_project_change" => {
            let mut params = params;
            let account = {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, true)?
            };
            let change: asterwarden_core::ProjectChange =
                serde_json::from_value(params["change"].take())
                    .map_err(|_| "Invalid project change".to_string())?;
            match &change {
                asterwarden_core::ProjectChange::Save { item } => {
                    ensure_reprompt_authorized_for_ids(engine, &params, &[item.id.as_str()]).await?;
                }
                asterwarden_core::ProjectChange::Favorite { id, .. }
                | asterwarden_core::ProjectChange::Archive { id, .. }
                | asterwarden_core::ProjectChange::Trash { id, .. }
                | asterwarden_core::ProjectChange::PermanentDelete { id } => {
                    ensure_reprompt_authorized_for_ids(engine, &params, &[id.as_str()]).await?;
                }
                asterwarden_core::ProjectChange::BatchMoveFolder { ids, .. }
                | asterwarden_core::ProjectChange::BatchSoftDelete { ids }
                | asterwarden_core::ProjectChange::BatchPermanentDelete { ids } => {
                    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
                    ensure_reprompt_authorized_for_ids(engine, &params, &id_refs).await?;
                }
                asterwarden_core::ProjectChange::EmptyTrash => {
                    ensure_reprompt_authorized_for_trash(engine, &params).await?;
                }
                asterwarden_core::ProjectChange::CreateFolder { .. }
                | asterwarden_core::ProjectChange::RenameFolder { .. }
                | asterwarden_core::ProjectChange::DeleteFolder { .. } => {}
            }
            let org_handled = match &change {
                asterwarden_core::ProjectChange::Save { item } if item.organization_id.is_some() => {
                    let saved = engine
                        .vault
                        .lock()
                        .await
                        .save_org_item_v2((**item).clone())
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(saved.id.clone())
                }
                asterwarden_core::ProjectChange::Favorite { id, favorite }
                    if engine.vault.lock().await.is_org_item(id) =>
                {
                    engine
                        .vault
                        .lock()
                        .await
                        .org_item_action_v2(id, "favorite", *favorite)
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(id.clone())
                }
                asterwarden_core::ProjectChange::Archive { id, archived }
                    if engine.vault.lock().await.is_org_item(id) =>
                {
                    engine
                        .vault
                        .lock()
                        .await
                        .org_item_action_v2(id, "archive", *archived)
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(id.clone())
                }
                asterwarden_core::ProjectChange::Trash { id, deleted }
                    if engine.vault.lock().await.is_org_item(id) =>
                {
                    engine
                        .vault
                        .lock()
                        .await
                        .org_item_action_v2(id, "trash", *deleted)
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(id.clone())
                }
                asterwarden_core::ProjectChange::PermanentDelete { id }
                    if engine.vault.lock().await.is_org_item(id) =>
                {
                    engine
                        .vault
                        .lock()
                        .await
                        .org_item_action_v2(id, "permanent_delete", true)
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(id.clone())
                }
                _ => None,
            };
            if let Some(id) = org_handled {
                engine
                    .reprompt_auth
                    .prune_for_vault(&*engine.vault.lock().await);
                engine.emit_vault_updated().await;
                return Ok(json!({ "id": id, "snapshot": engine.snapshot().await }));
            }
            let result = VaultService::change_project(&engine.vault, &account, change).await;
            engine
                .reprompt_auth
                .prune_for_vault(&*engine.vault.lock().await);
            engine.emit_vault_updated().await;
            let id = result.map_err(|e| e.to_string())?;
            Ok(json!({"id": id, "snapshot":engine.snapshot().await}))
        }
        "save_item" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let item: VaultItem =
                serde_json::from_value(params["item"].clone()).map_err(|e| e.to_string())?;
            ensure_reprompt_authorized_for_ids(engine, &params, &[item.id.as_str()]).await?;
            let is_v2 = engine.vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    if item.organization_id.is_some() {
                        let saved = engine
                            .vault
                            .lock()
                            .await
                            .save_org_item_v2(item)
                            .await
                            .map_err(|e| e.to_string())?;
                        engine.emit_vault_updated().await;
                        return Ok(json!({ "item": quick::list_item(&saved), "snapshot": engine.snapshot().await }));
                    }
                    let account = engine
                        .vault
                        .lock()
                        .await
                        .active_account_id()
                        .map(str::to_owned)
                        .ok_or_else(|| "尚未登录任何账号".to_string())?;
                    let id = VaultService::change_project(
                        &engine.vault,
                        &account,
                        asterwarden_core::ProjectChange::Save {
                            item: Box::new(item),
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let saved = engine
                        .vault
                        .lock()
                        .await
                        .items
                        .iter()
                        .find(|i| i.id == id)
                        .cloned();
                    engine.emit_vault_updated().await;
                    return Ok(json!({
                        "id": id,
                        "item": saved.as_ref().map(quick::list_item),
                        "snapshot": engine.snapshot().await
                    }));
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    let _ = item;
                    return Err("当前构建未启用 V2 写入能力（仅支持只读预览）".into());
                }
            }
            let saved = engine
                .vault
                .lock()
                .await
                .save_item_optimistic(item)
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "item": quick::list_item(&saved), "snapshot": engine.snapshot().await }))
        }

        "duplicate_item" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("").to_string();
            ensure_reprompt_authorized_for_ids(engine, &params, &[id.as_str()]).await?;
            let is_v2 = engine.vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, copy) = {
                        let svc = engine.vault.lock().await;
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| "尚未登录任何账号".to_string())?;
                        let orig = svc
                            .items
                            .iter()
                            .find(|i| i.id == id)
                            .ok_or_else(|| "项目不存在".to_string())?;
                        (account, VaultService::prepare_duplicate_item(orig))
                    };
                    let dup = if copy.organization_id.is_some() {
                        engine
                            .vault
                            .lock()
                            .await
                            .save_org_item_v2(copy)
                            .await
                            .map_err(|e| e.to_string())?
                    } else {
                        let new_id = VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::Save {
                                item: Box::new(copy),
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        engine
                            .vault
                            .lock()
                            .await
                            .items
                            .iter()
                            .find(|i| i.id == new_id)
                            .cloned()
                            .ok_or_else(|| "复制后未找到项目".to_string())?
                    };
                    engine.emit_vault_updated().await;
                    return Ok(json!({
                        "item": quick::list_item(&dup),
                        "snapshot": engine.snapshot().await
                    }));
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    let _ = id;
                    return Err("当前构建未启用 V2 写入能力（仅支持只读预览）".into());
                }
            }
            let dup = engine
                .vault
                .lock()
                .await
                .duplicate_item(&id)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "item": quick::list_item(&dup), "snapshot": engine.snapshot().await }))
        }

        "toggle_favorite" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("");
            ensure_reprompt_authorized_for_ids(engine, &params, &[id]).await?;
            let updated = engine
                .vault
                .lock()
                .await
                .toggle_favorite(id)
                .await
                .map_err(|e| e.to_string())?;
            engine
                .reprompt_auth
                .prune_for_vault(&*engine.vault.lock().await);
            engine.flush_notify.notify_one();
            Ok(json!({ "item": quick::list_item(&updated), "snapshot": engine.snapshot().await }))
        }

        "set_archived" => {
            let id = params["id"].as_str().unwrap_or_default().to_string();
            let archived = params["archived"]
                .as_bool()
                .ok_or("Missing archive state")?;
            {
                let svc = engine.vault.lock().await;
                if svc.active_account_id() != params["accountId"].as_str() {
                    return Err("Account changed".into());
                }
            }
            ensure_reprompt_authorized_for_ids(engine, &params, &[id.as_str()]).await?;
            let mut svc = engine.vault.lock().await;
            if svc.active_account_id() != params["accountId"].as_str() {
                return Err("Account changed".into());
            }
            svc.set_archived(&id, archived)
                .map_err(|e| e.to_string())?;
            engine.reprompt_auth.prune_for_vault(&svc);
            drop(svc);
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }
        "delete_item" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("");
            ensure_reprompt_authorized_for_ids(engine, &params, &[id]).await?;
            engine
                .vault
                .lock()
                .await
                .delete_item(id)
                .await
                .map_err(|e| e.to_string())?;
            engine
                .reprompt_auth
                .prune_for_vault(&*engine.vault.lock().await);
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "restore_item" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("");
            ensure_reprompt_authorized_for_ids(engine, &params, &[id]).await?;
            engine
                .vault
                .lock()
                .await
                .restore_item(id)
                .await
                .map_err(|e| e.to_string())?;
            engine
                .reprompt_auth
                .prune_for_vault(&*engine.vault.lock().await);
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "permanent_delete_item" => {
            let id = {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
                let raw_id = params["id"].as_str().unwrap_or("");
                let resolved_id = svc.resolve_item_id(raw_id);
                let is_trashed = svc
                    .trashed_items
                    .iter()
                    .any(|i| i.id == resolved_id && i.deleted_date.is_some());
                if !is_trashed {
                    return Err("只能彻底删除回收站中的项目，请先移入回收站".into());
                }
                resolved_id.to_string()
            };
            ensure_reprompt_authorized_for_ids(engine, &params, &[id.as_str()]).await?;
            #[cfg(feature = "v2-create")]
            {
                let v2_info = {
                    let svc = engine.vault.lock().await;
                    if svc.is_v2_session() {
                        svc.active_account_id()
                            .map(|a| (a.to_owned(), svc.is_org_item(&id)))
                    } else {
                        None
                    }
                };
                if let Some((account, is_org)) = v2_info {
                    if is_org {
                        engine
                            .vault
                            .lock()
                            .await
                            .org_item_action_v2(&id, "permanent_delete", true)
                            .await
                            .map_err(|e| e.to_string())?;
                    } else {
                        VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::PermanentDelete { id },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                    engine.emit_vault_updated().await;
                    return Ok(engine.snapshot().await);
                }
            }
            engine
                .vault
                .lock()
                .await
                .permanent_delete_item(&id)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "batch_move_folder" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let ids: Vec<String> =
                serde_json::from_value(params["ids"].clone()).map_err(|e| e.to_string())?;
            let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            ensure_reprompt_authorized_for_ids(engine, &params, &id_refs).await?;
            let folder_id = params["folderId"].as_str().map(str::to_string);
            let is_v2 = engine.vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, personal_ids, org_ids) = {
                        let svc = engine.vault.lock().await;
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| "尚未登录任何账号".to_string())?;
                        let (personal_ids, org_ids) =
                            svc.split_v2_batch_ids(&ids).map_err(|e| e.to_string())?;
                        (account, personal_ids, org_ids)
                    };
                    if !personal_ids.is_empty() {
                        VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::BatchMoveFolder {
                                ids: personal_ids,
                                folder_id: folder_id.clone(),
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                    if !org_ids.is_empty() {
                        engine
                            .vault
                            .lock()
                            .await
                            .batch_move_folder_org_v2(&org_ids, folder_id)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    engine.emit_vault_updated().await;
                    return Ok(engine.snapshot().await);
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    let _ = (ids, folder_id);
                    return Err("当前构建未启用 V2 写入能力（仅支持只读预览）".into());
                }
            }
            engine
                .vault
                .lock()
                .await
                .batch_move_folder(&ids, folder_id)
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "batch_delete_items" | "batch_soft_delete" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let ids: Vec<String> =
                serde_json::from_value(params["ids"].clone()).map_err(|e| e.to_string())?;
            let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            ensure_reprompt_authorized_for_ids(engine, &params, &id_refs).await?;
            let is_v2 = engine.vault.lock().await.is_v2_session();
            if is_v2 {
                #[cfg(feature = "v2-create")]
                {
                    let (account, personal_ids, org_ids) = {
                        let svc = engine.vault.lock().await;
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| "尚未登录任何账号".to_string())?;
                        let (personal_ids, org_ids) =
                            svc.split_v2_batch_ids(&ids).map_err(|e| e.to_string())?;
                        (account, personal_ids, org_ids)
                    };
                    if !personal_ids.is_empty() {
                        VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::BatchSoftDelete { ids: personal_ids },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                    if !org_ids.is_empty() {
                        engine
                            .vault
                            .lock()
                            .await
                            .batch_soft_delete_org_v2(&org_ids)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    engine.emit_vault_updated().await;
                    return Ok(engine.snapshot().await);
                }
                #[cfg(not(feature = "v2-create"))]
                {
                    let _ = ids;
                    return Err("当前构建未启用 V2 写入能力（仅支持只读预览）".into());
                }
            }
            engine
                .vault
                .lock()
                .await
                .batch_soft_delete(&ids)
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "empty_trash" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            ensure_reprompt_authorized_for_trash(engine, &params).await?;
            #[cfg(feature = "v2-create")]
            {
                let v2_info = {
                    let svc = engine.vault.lock().await;
                    if svc.is_v2_session() {
                        svc.active_account_id().map(|acc| {
                            (acc.to_owned(), svc.v2_eligible_personal_trash_ids().len())
                        })
                    } else {
                        None
                    }
                };
                if let Some((account, eligible_count)) = v2_info {
                    let deleted = if eligible_count > 0 {
                        VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::EmptyTrash,
                        )
                        .await
                        .map_err(|e| e.to_string())?
                        .parse::<usize>()
                        .unwrap_or(eligible_count)
                    } else {
                        0
                    };
                    engine.emit_vault_updated().await;
                    return Ok(json!({ "count": deleted, "snapshot": engine.snapshot().await }));
                }
            }
            let count = engine
                .vault
                .lock()
                .await
                .empty_trash()
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "count": count, "snapshot": engine.snapshot().await }))
        }

        "share_item_to_org" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let item_id = params["itemId"].as_str().unwrap_or("");
            let org_id = params["organizationId"].as_str().unwrap_or("");
            let col_ids: Vec<String> =
                serde_json::from_value(params["collectionIds"].clone()).unwrap_or_default();
            ensure_reprompt_authorized_for_ids(engine, &params, &[item_id]).await?;
            #[cfg(feature = "v2-preview")]
            {
                let is_v2 = engine.vault.lock().await.is_v2_session();
                if is_v2 {
                    let updated = engine
                        .vault
                        .lock()
                        .await
                        .share_item_to_org_v2(item_id, org_id, col_ids)
                        .await
                        .map_err(|e| e.to_string())?;
                    engine.emit_vault_updated().await;
                    return Ok(json!({ "item": quick::list_item(&updated), "snapshot": engine.snapshot().await }));
                }
            }
            let updated = engine
                .vault
                .lock()
                .await
                .share_item_to_org(item_id, org_id, col_ids)
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "item": quick::list_item(&updated), "snapshot": engine.snapshot().await }))
        }

        "update_item_collections" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let item_id = params["itemId"].as_str().unwrap_or("");
            let col_ids: Vec<String> =
                serde_json::from_value(params["collectionIds"].clone()).unwrap_or_default();
            ensure_reprompt_authorized_for_ids(engine, &params, &[item_id]).await?;
            #[cfg(feature = "v2-preview")]
            {
                let is_v2 = engine.vault.lock().await.is_v2_session();
                if is_v2 {
                    engine
                        .vault
                        .lock()
                        .await
                        .update_item_collections_v2(item_id, col_ids)
                        .await
                        .map_err(|e| e.to_string())?;
                    engine.emit_vault_updated().await;
                    return Ok(engine.snapshot().await);
                }
            }
            engine
                .vault
                .lock()
                .await
                .update_item_collections(item_id, col_ids)
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "create_folder" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let name = params["name"].as_str().unwrap_or("");
            let f = engine
                .vault
                .lock()
                .await
                .create_folder(name)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "folder": f, "snapshot": engine.snapshot().await }))
        }

        "rename_folder" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("");
            let name = params["name"].as_str().unwrap_or("");
            let f = engine
                .vault
                .lock()
                .await
                .rename_folder(id, name)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "folder": f, "snapshot": engine.snapshot().await }))
        }

        "delete_folder" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("");
            engine
                .vault
                .lock()
                .await
                .delete_folder(id)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        // --- ATTACHMENTS ---
        "upload_attachment" => {
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            ensure_reprompt_authorized_for_ids(engine, &params, &[cipher_id]).await?;
            let file_path = params["filePath"].as_str().unwrap_or("");
            let meta = tokio::fs::metadata(file_path)
                .await
                .map_err(|e| format!("读取本地文件失败: {e}"))?;
            if !meta.is_file() {
                return Err("附件路径不是有效文件".into());
            }
            if meta.len() > MAX_ATTACHMENT_BYTES {
                return Err("附件大小超过 100 MB 限制".into());
            }
            let bytes = Zeroizing::new(
                tokio::fs::read(file_path)
                    .await
                    .map_err(|e| format!("读取本地文件失败: {e}"))?,
            );
            if bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
                return Err("附件大小超过 100 MB 限制".into());
            }
            let file_name = std::path::Path::new(file_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("attachment.bin")
                .to_string();
            let item = engine
                .vault
                .lock()
                .await
                .upload_attachment(cipher_id, &file_name, &bytes)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "item": quick::list_item(&item), "snapshot": engine.snapshot().await }))
        }

        "download_attachment" => {
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            let attachment_id = params["attachmentId"].as_str().unwrap_or("");
            let save_path = params["savePath"].as_str().map(str::to_string);
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            ensure_reprompt_authorized_for_ids(engine, &params, &[cipher_id]).await?;
            let (file_name, bytes) = engine
                .vault
                .lock()
                .await
                .download_attachment(cipher_id, attachment_id)
                .await
                .map_err(|e| e.to_string())?;
            let bytes = Zeroizing::new(bytes);
            let byte_len = bytes.len();
            let target = match save_path {
                Some(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
                _ => {
                    let base_dir = directories::UserDirs::new()
                        .and_then(|u| u.download_dir().map(|d| d.to_path_buf()))
                        .unwrap_or_else(std::env::temp_dir);
                    resolve_safe_attachment_path(&base_dir, &file_name)
                        .map_err(|e| format!("保存附件路径无效: {e}"))?
                }
            };
            let target_clone = target.clone();
            tokio::task::spawn_blocking(move || write_private_file(&target_clone, &bytes))
                .await
                .map_err(|e| format!("保存附件失败: {e}"))?
                .map_err(|e| format!("保存附件失败: {e}"))?;
            Ok(json!({
                "fileName": file_name,
                "savedPath": target.display().to_string(),
                "bytes": byte_len,
            }))
        }

        "delete_attachment" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            let attachment_id = params["attachmentId"].as_str().unwrap_or("");
            ensure_reprompt_authorized_for_ids(engine, &params, &[cipher_id]).await?;
            engine
                .vault
                .lock()
                .await
                .delete_attachment(cipher_id, attachment_id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        // --- BITWARDEN SEND (Text, File, Edit, Delete, Refresh) ---
        "refresh_sends" => {
            engine
                .vault
                .lock()
                .await
                .refresh_sends()
                .await
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "create_text_send" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let send_params: NewTextSendParams =
                serde_json::from_value(params).map_err(|e| e.to_string())?;
            let created = engine
                .vault
                .lock()
                .await
                .create_text_send(&send_params)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "send": created, "snapshot": engine.snapshot().await }))
        }

        "create_file_send" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let file_path = params["filePath"].as_str().unwrap_or("");
            let meta = tokio::fs::metadata(file_path)
                .await
                .map_err(|e| format!("读取文件失败: {e}"))?;
            if !meta.is_file() {
                return Err("文件路径不是有效文件".into());
            }
            if meta.len() > MAX_ATTACHMENT_BYTES {
                return Err("文件大小超过 100 MB 限制".into());
            }
            let bytes = Zeroizing::new(
                tokio::fs::read(file_path)
                    .await
                    .map_err(|e| format!("读取文件失败: {e}"))?,
            );
            if bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
                return Err("文件大小超过 100 MB 限制".into());
            }
            let file_name = std::path::Path::new(file_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file.bin")
                .to_string();
            let send_params = NewFileSendParams {
                name: params["name"].as_str().unwrap_or(&file_name).to_string(),
                file_name,
                notes: params["notes"].as_str().map(str::to_string),
                deletion_hours: params["deletionHours"].as_i64().unwrap_or(168),
                max_access_count: params["maxAccessCount"].as_u64().map(|n| n as u32),
                password: params["password"].as_str().map(str::to_string),
                hide_email: params["hideEmail"].as_bool().unwrap_or(false),
            };
            let created = engine
                .vault
                .lock()
                .await
                .create_file_send(&send_params, &bytes)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "send": created, "snapshot": engine.snapshot().await }))
        }

        "update_send" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let upd: UpdateSendParams =
                serde_json::from_value(params).map_err(|e| e.to_string())?;
            let updated = engine
                .vault
                .lock()
                .await
                .update_send(&upd)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "send": updated, "snapshot": engine.snapshot().await }))
        }

        "delete_send" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("");
            engine
                .vault
                .lock()
                .await
                .delete_send(id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        // --- TOOLS: TOTP, Generator, Username Generator, SSH Keygen, Watchtower/HIBP ---
        "generate_totp" => {
            let secret = params["secret"].as_str().unwrap_or("");
            let code = generate_totp(secret).ok_or_else(|| "无效 TOTP 密钥".to_string())?;
            Ok(json!({
                "code": code.code,
                "formatted": code.formatted,
                "remainingSecs": code.remaining_secs,
                "period": code.period,
                "progress": code.progress,
            }))
        }

        "argon2id_verifier" => {
            let value = zeroize::Zeroizing::new(params["value"].as_str().unwrap_or("").to_owned());
            let memory_kib = params["memoryKib"].as_u64().unwrap_or(65536) as u32;
            let iterations = params["iterations"].as_u64().unwrap_or(3) as u32;
            let parallelism = params["parallelism"].as_u64().unwrap_or(1) as u32;
            let hash_len = params["hashLen"].as_u64().unwrap_or(32) as usize;
            let salt_len = params["saltLen"].as_u64().unwrap_or(16) as usize;
            let hash = tokio::task::spawn_blocking(move || {
                asterwarden_core::generator::argon2id_verifier_with_params(
                    &value,
                    memory_kib,
                    iterations,
                    parallelism,
                    hash_len,
                    salt_len,
                )
            })
            .await
            .map_err(|_| "Argon2id failed")??;
            Ok(json!(hash))
        }
        "generate_secret" => {
            let opts: GeneratorOptions =
                serde_json::from_value(params).unwrap_or_default();
            let secret = generate_secret(&opts);
            let (bits, label) = evaluate_secret_strength_bits(&secret, Some(&opts));
            Ok(json!({ "secret": secret, "bits": bits, "label": label }))
        }

        "generate_username" => {
            let opts: UsernameGeneratorOptions =
                serde_json::from_value(params).map_err(|e| e.to_string())?;
            let username = generate_username(&opts).await?;
            Ok(json!({ "username": username }))
        }

        "generate_ssh_key" => {
            let (algo, label) = match params["algorithm"].as_str().unwrap_or("ed25519") {
                "rsa4096" => (SshKeyAlgorithm::Rsa4096, "RSA-4096"),
                "rsa2048" => (SshKeyAlgorithm::Rsa2048, "RSA-2048"),
                _ => (SshKeyAlgorithm::Ed25519, "Ed25519"),
            };
            let kp = tokio::task::spawn_blocking(move || generate_ssh_keypair(algo, "asterwarden"))
                .await
                .map_err(|e| e.to_string())??;
            Ok(json!({
                "privateKey": kp.private_key,
                "publicKey": kp.public_key,
                "fingerprint": kp.key_fingerprint,
                "algorithmLabel": label,
            }))
        }

        "generate_crypto_wallet" => {
            let chain_str = params["chain"].as_str().unwrap_or("evm").to_string();
            let chain = WalletChain::from_str_loose(&chain_str)?;
            let word_count = params["wordCount"].as_u64().unwrap_or(12) as usize;
            let passphrase = params["passphrase"].as_str().unwrap_or("").to_string();
            let existing_mnemonic = params["mnemonic"]
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let wallet = tokio::task::spawn_blocking(move || {
                if let Some(phrase) = existing_mnemonic {
                    derive_wallet_from_mnemonic(chain, &phrase, &passphrase)
                } else {
                    generate_wallet(chain, word_count, &passphrase)
                }
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok(serde_json::to_value(&wallet).map_err(|e| e.to_string())?)
        }

        "watchtower_report" => {
            let breaches: HashMap<String, u32> =
                serde_json::from_value(params["breaches"].clone()).unwrap_or_default();
            let items: Vec<VaultItem> = engine
                .vault
                .lock()
                .await
                .items
                .iter()
                .filter(|i| !i.reprompt)
                .cloned()
                .collect();
            let report = analyze_vault_with_breaches(&items, &breaches);
            Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
        }

        "check_hibp" => {
            let items: Vec<VaultItem> = engine
                .vault
                .lock()
                .await
                .items
                .iter()
                .filter(|i| !i.reprompt)
                .cloned()
                .collect();
            let breaches = check_breached_passwords(&items).await?;
            let report = analyze_vault_with_breaches(&items, &breaches);
            Ok(json!({ "breaches": breaches, "report": report }))
        }

        // --- EXPORT & IMPORT (Plain JSON, CSV, 1PUX, Password-Protected Encrypted JSON) ---
        "export_vault" => {
            let master_password = Zeroizing::new(
                params["masterPassword"]
                    .as_str()
                    .or_else(|| params["master_password"].as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if master_password.is_empty() {
                return Err("REPROMPT_REQUIRED: 导出密码库必须验证主密码".into());
            }
            {
                let svc = engine.vault.lock().await;
                if let Err(e) = require_unlocked_account(&svc, &params, false) {
                    if svc.status() != VaultStatus::Unlocked {
                        engine.reprompt_auth.clear();
                    }
                    return Err(e);
                }
            }
            let vault_for_verify = Arc::clone(&engine.vault);
            tokio::task::spawn_blocking(move || {
                let svc = vault_for_verify.blocking_lock();
                svc.verify_master_password(&master_password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            let format = params["format"].as_str().unwrap_or("json");
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let save_path = params["savePath"].as_str().map(str::to_string);
            let allow_partial = params["allowPartialExport"].as_bool() == Some(true);
            let (items, folders, email) = {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
                if svc.partial_decrypt_count > 0 && !allow_partial {
                    return Err("PARTIAL_VAULT_EXPORT_BLOCKED: Some items failed to decrypt; resolve sync/decryption issues before exporting a backup.".into());
                }
                (
                    svc.items.clone(),
                    svc.folders.clone(),
                    svc.account().map(|a| a.email.clone()).unwrap_or_default(),
                )
            };
            let (bytes, ext, exported_count, skipped_count): (Zeroizing<Vec<u8>>, &str, usize, usize) =
                match format {
                    "csv" => (
                        Zeroizing::new(export_bitwarden_csv(&items, &folders).into_bytes()),
                        "csv",
                        items.len(),
                        0,
                    ),
                    "1pux" => (
                        Zeroizing::new(export_1password_1pux(&items, &folders, &email)),
                        "1pux",
                        items.len(),
                        0,
                    ),
                    "1password_csv" => (
                        Zeroizing::new(export_1password_csv(&items).into_bytes()),
                        "1password.csv",
                        items.len(),
                        0,
                    ),
                    "chrome_csv" => {
                        let (csv, exported, skipped) = export_chrome_csv_with_stats(&items);
                        (Zeroizing::new(csv.into_bytes()), "chrome.csv", exported, skipped)
                    }
                    "encrypted_json" => (
                        Zeroizing::new(
                            export_bitwarden_encrypted_json(&items, &folders, &password)?
                                .into_bytes(),
                        ),
                        "encrypted.json",
                        items.len(),
                        0,
                    ),
                    _ => (
                        Zeroizing::new(export_bitwarden_json(&items, &folders).into_bytes()),
                        "json",
                        items.len(),
                        0,
                    ),
                };
            let target = match save_path {
                Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
                _ => {
                    let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
                    directories::UserDirs::new()
                        .and_then(|u| u.document_dir().map(|d| d.to_path_buf()))
                        .unwrap_or_else(std::env::temp_dir)
                        .join(format!("asterwarden-export-{ts}.{ext}"))
                }
            };
            let target_clone = target.clone();
            tokio::task::spawn_blocking(move || write_private_file(&target_clone, &bytes))
                .await
                .map_err(|e| format!("写入导出文件失败: {e}"))?
                .map_err(|e| format!("写入导出文件失败: {e}"))?;
            Ok(json!({
                "path": target.display().to_string(),
                "count": exported_count,
                "skippedCount": skipped_count,
            }))
        }

        "import_vault" => {
            {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?;
            }
            let path = params["filePath"].as_str().unwrap_or("");
            let password = params["password"].as_str();
            let raw = tokio::fs::read_to_string(path)
                .await
                .map_err(|e| format!("读取导入文件失败: {e}"))?;
            let parsed = parse_bitwarden_any_json_import_full(&raw, password)?;
            let total = parsed.items.len();
            let mut imported = 0usize;
            let mut failed = 0usize;
            let mut unconfirmed = 0usize;
            let mut errors: Vec<Value> = Vec::new();
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let svc = engine.vault.lock().await;
                    if svc.is_v2_session() {
                        svc.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    let mut folder_id_map: HashMap<String, String> = HashMap::new();
                    for folder in parsed.folders {
                        let existing_id = {
                            let svc = engine.vault.lock().await;
                            svc.folders
                                .iter()
                                .find(|f| f.name.trim().eq_ignore_ascii_case(folder.name.trim()))
                                .map(|f| f.id.clone())
                        };
                        if let Some(real_id) = existing_id {
                            folder_id_map.insert(folder.id, real_id);
                        } else if let Ok(created_id) = VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::CreateFolder {
                                name: folder.name.clone(),
                            },
                        )
                        .await
                        {
                            folder_id_map.insert(folder.id, created_id);
                        }
                    }

                    for (idx, mut item) in parsed.items.into_iter().enumerate() {
                        let remapped_folder = item
                            .folder_id
                            .as_deref()
                            .and_then(|old_id| folder_id_map.get(old_id))
                            .cloned();
                        let was_archived = item.archived_date.take().is_some();
                        item.id.clear();
                        item.folder_id = remapped_folder;
                        item.organization_id = None;
                        item.collection_ids.clear();
                        item.attachments.clear();
                        item.revision_date = None;
                        item.deleted_date = None;
                        match VaultService::change_project(
                            &engine.vault,
                            &account,
                            asterwarden_core::ProjectChange::Save {
                                item: Box::new(item),
                            },
                        )
                        .await
                        {
                            Ok(created_id) => {
                                if was_archived {
                                    if let Err(arch_err) = VaultService::change_project(
                                        &engine.vault,
                                        &account,
                                        asterwarden_core::ProjectChange::Archive {
                                            id: created_id,
                                            archived: true,
                                        },
                                    )
                                    .await
                                    {
                                        let (status, reason) =
                                            classify_import_error(&arch_err.to_string());
                                        if status == "unconfirmed" {
                                            unconfirmed += 1;
                                        } else {
                                            failed += 1;
                                        }
                                        errors.push(json!({
                                            "index": idx + 1,
                                            "status": status,
                                            "reason": reason,
                                        }));
                                        continue;
                                    }
                                }
                                imported += 1;
                            }
                            Err(e) => {
                                let (status, reason) = classify_import_error(&e.to_string());
                                if status == "unconfirmed" {
                                    unconfirmed += 1;
                                } else {
                                    failed += 1;
                                }
                                errors.push(json!({
                                    "index": idx + 1,
                                    "status": status,
                                    "reason": reason,
                                }));
                            }
                        }
                    }
                    engine.emit_vault_updated().await;
                    return Ok(json!({
                        "ok": failed == 0 && unconfirmed == 0,
                        "imported": imported,
                        "failed": failed,
                        "unconfirmed": unconfirmed,
                        "total": total,
                        "errors": errors,
                        "snapshot": engine.snapshot().await,
                    }));
                }
            }
            {
                let mut svc = engine.vault.lock().await;
                let mut folder_id_map: HashMap<String, String> = HashMap::new();
                for folder in parsed.folders {
                    if let Some(existing) = svc
                        .folders
                        .iter()
                        .find(|f| f.name.trim().eq_ignore_ascii_case(folder.name.trim()))
                    {
                        folder_id_map.insert(folder.id, existing.id.clone());
                    } else if let Ok(created) = svc.create_folder(&folder.name).await {
                        folder_id_map.insert(folder.id, created.id);
                    }
                }
                for (idx, mut item) in parsed.items.into_iter().enumerate() {
                    item.folder_id = item
                        .folder_id
                        .as_deref()
                        .and_then(|old_id| folder_id_map.get(old_id))
                        .cloned();
                    item.id.clear();
                    item.organization_id = None;
                    item.collection_ids.clear();
                    item.attachments.clear();
                    item.revision_date = None;
                    item.deleted_date = None;
                    match svc.save_item_optimistic(item) {
                        Ok(_) => imported += 1,
                        Err(e) => {
                            let (status, reason) = classify_import_error(&e.to_string());
                            if status == "unconfirmed" {
                                unconfirmed += 1;
                            } else {
                                failed += 1;
                            }
                            errors.push(json!({
                                "index": idx + 1,
                                "status": status,
                                "reason": reason,
                            }));
                        }
                    }
                }
            }
            if imported > 0 {
                engine.flush_notify.notify_one();
            }
            Ok(json!({
                "ok": failed == 0 && unconfirmed == 0,
                "imported": imported,
                "failed": failed,
                "unconfirmed": unconfirmed,
                "total": total,
                "errors": errors,
                "snapshot": engine.snapshot().await,
            }))
        }

        "inspect_unconfirmed_create" => {
            let seq = params["seq"].as_i64().ok_or("Missing seq")?;
            let result = VaultService::inspect_unconfirmed_create_shared(&engine.vault, seq)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(result).map_err(|e| e.to_string())
        }

        "resolve_unconfirmed_op" => {
            let seq = params["seq"].as_i64().ok_or("Missing seq")?;
            let discard = params["discard"].as_bool().unwrap_or(false);
            let matched_remote_id = params["matchedRemoteId"]
                .as_str()
                .or_else(|| params["matched_remote_id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let matched_remote_revision = params["matchedRemoteRevision"]
                .as_str()
                .or_else(|| params["matched_remote_revision"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expected_attempts = params["expectedAttempts"]
                .as_i64()
                .or_else(|| params["expected_attempts"].as_i64());
            let expected_decision_token = params["expectedDecisionToken"]
                .as_str()
                .or_else(|| params["expected_decision_token"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (should_flush, should_pull) = {
                let mut svc = engine.vault.lock().await;
                let account_id = require_unlocked_account(&svc, &params, false)?;
                svc.resolve_unconfirmed_pending_op(
                    &account_id,
                    seq,
                    discard,
                    matched_remote_id,
                    matched_remote_revision,
                    expected_attempts,
                    expected_decision_token,
                )
                .map_err(|e| e.to_string())?;
                let active = svc.active_account_id() == Some(account_id.as_str());
                let pending = svc.sync_status().pending_count;
                let is_unlocked_non_demo = active
                    && svc.status() == VaultStatus::Unlocked
                    && svc.account().is_some_and(|a| !a.is_demo);
                (
                    is_unlocked_non_demo && (!discard || pending > 0),
                    is_unlocked_non_demo && discard && pending == 0,
                )
            };
            if should_flush {
                engine.flush_notify.notify_one();
            } else if should_pull {
                let engine_ref = Arc::clone(&engine);
                tokio::spawn(async move {
                    let _ = VaultService::sync_shared(&engine_ref.vault, true).await;
                    engine_ref.emit_vault_updated().await;
                });
            }
            engine.emit_vault_updated().await;
            Ok(json!({ "ok": true, "snapshot": engine.snapshot().await }))
        }

        "clear_unconfirmed_writes" => {
            let account_id = {
                let svc = engine.vault.lock().await;
                require_unlocked_account(&svc, &params, false)?
            };
            clear_unconfirmed_writes(&account_id).map_err(|e| e.to_string())?;
            engine.emit_vault_updated().await;
            Ok(json!({ "ok": true, "snapshot": engine.snapshot().await }))
        }

        // --- SSH AGENT, NATIVE MESSAGING, CLIPBOARD, SETTINGS, FAVICON ---
        "set_ssh_agent" => {
            if engine.vault.lock().await.status() != VaultStatus::Unlocked {
                return Err("Vault is locked".into());
            }
            let enabled = params["enabled"].as_bool().unwrap_or(false);
            Ok(engine.set_ssh_agent_enabled(enabled).await)
        }

        "respond_ssh_sign" => {
            let req_id = params["requestId"].as_str().unwrap_or("");
            let approved = params["approved"].as_bool().unwrap_or(false);
            if let Some(tx) = engine.ssh_approvals.lock().await.remove(req_id) {
                let _ = tx.send(approved);
            }
            Ok(json!({ "responded": true }))
        }

        "install_native_messaging" => {
            let ext_id = params["extensionId"].as_str().unwrap_or("");
            let manifest_path = install_native_messaging_manifest(ext_id)?;
            Ok(json!({ "manifestPath": manifest_path }))
        }

        "copy_secret" => {
            let value = params["value"].as_str().unwrap_or("").to_string();
            let clear_secs = params["clearSecs"].as_u64().unwrap_or(30);
            copy_secret_with_auto_clear(value, clear_secs)?;
            Ok(json!({ "copied": true }))
        }

        "get_setting" => {
            let key = params["key"].as_str().unwrap_or("");
            let val = get_app_setting(key)
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .unwrap_or(Value::Null);
            Ok(json!({ "value": val }))
        }

        "set_setting" => {
            let key = params["key"].as_str().unwrap_or("");
            let unlocked = engine.vault.lock().await.status() == VaultStatus::Unlocked;
            if !unlocked && !SAFE_LOCKED_SETTINGS.contains(&key) {
                return Err("Vault is locked: cannot modify security setting while locked".into());
            }
            let val_str = serde_json::to_string(&params["value"]).map_err(|e| e.to_string())?;
            set_app_setting(key, &val_str).map_err(|e| e.to_string())?;
            Ok(json!({ "saved": true }))
        }

        "fetch_favicon" => {
            let default_icon_base = {
                let svc = engine.vault.lock().await;
                svc.account().and_then(|acc| {
                    if acc.is_demo {
                        return None;
                    }
                    match acc.server.preset {
                        asterwarden_core::ServerPreset::Eu => {
                            Some("https://icons.bitwarden.eu".to_string())
                        }
                        asterwarden_core::ServerPreset::Custom => acc
                            .server
                            .base_url
                            .as_deref()
                            .map(|b| format!("{}/icons", b.trim().trim_end_matches('/'))),
                        asterwarden_core::ServerPreset::Us => {
                            Some("https://icons.bitwarden.net".to_string())
                        }
                    }
                })
            };
            let fetch_url = resolve_favicon_fetch_url(&params, default_icon_base.as_deref())?;
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .map_err(|e| format!("初始化图标请求客户端失败: {e}"))?;
            let mut resp = client
                .get(fetch_url)
                .send()
                .await
                .map_err(|e| format!("获取图标失败: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("图标服务返回异常状态: {}", resp.status()));
            }
            if let Some(len) = resp.content_length() {
                if len > MAX_FAVICON_BYTES as u64 {
                    return Err("图标大小超过 512 KB 限制".into());
                }
            }
            let mime = is_allowed_favicon_mime(
                resp.headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
            )
            .ok_or_else(|| "图标响应 Content-Type 不受支持".to_string())?;
            let mut bytes = Vec::with_capacity(8192);
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| format!("读取图标响应失败: {e}"))?
            {
                if bytes.len().saturating_add(chunk.len()) > MAX_FAVICON_BYTES {
                    return Err("图标大小超过 512 KB 限制".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            if bytes.is_empty() {
                return Err("图标响应为空".into());
            }
            let data_uri = format!("data:{mime};base64,{}", B64.encode(&bytes));
            Ok(json!({ "dataUri": data_uri }))
        }

        _ => Err(format!("未知引擎方法: {method}")),
    }
}

fn classify_import_error(err: &str) -> (&'static str, String) {
    if err.contains("V2_WRITE_UNCONFIRMED") || err.contains("UNCONFIRMED") {
        (
            "unconfirmed",
            "V2_WRITE_UNCONFIRMED: Server write status uncertain; sync and verify before retrying."
                .into(),
        )
    } else if err.contains("V2_CONFLICT") || err.contains("CONFLICT:") {
        ("failed", "Conflict detected during save.".into())
    } else if err.contains("read-only") || err.contains("只读") {
        ("failed", "Vault is read-only.".into())
    } else if err.contains("401")
        || err.contains("过期")
        || err.contains("Locked")
        || err.contains("锁定")
    {
        ("failed", "Session locked or expired.".into())
    } else {
        ("failed", err.chars().take(120).collect())
    }
}

async fn ensure_reprompt_authorized_for_ids(
    engine: &EngineRuntime,
    params: &Value,
    ids: &[&str],
) -> Result<(), String> {
    let expected_account_id = {
        let svc = engine.vault.lock().await;
        let protected: Vec<&VaultItem> = ids
            .iter()
            .filter(|id| !id.trim().is_empty())
            .filter_map(|id| {
                let resolved_id = svc.resolve_item_id(id);
                svc.items
                    .iter()
                    .chain(&svc.trashed_items)
                    .find(|i| i.id == resolved_id && i.reprompt)
            })
            .collect();
        if protected.is_empty() {
            return Ok(());
        }
        if svc.status() != VaultStatus::Unlocked {
            engine.reprompt_auth.clear();
            return Err("Vault is locked".into());
        }
        let account_id = svc.active_account_id().ok_or("No active account")?;
        if protected
            .iter()
            .all(|item| engine.reprompt_auth.is_authorized(account_id, item))
        {
            return Ok(());
        }
        account_id.to_string()
    };

    let inline_mp = params["masterPassword"]
        .as_str()
        .or_else(|| params["master_password"].as_str())
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()));
    let Some(mp) = inline_mp else {
        return Err("REPROMPT_REQUIRED: Master password verification required".into());
    };

    let vault_for_verify = Arc::clone(&engine.vault);
    tokio::task::spawn_blocking(move || {
        let svc = vault_for_verify.blocking_lock();
        svc.verify_master_password(&mp)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;

    let svc = engine.vault.lock().await;
    if svc.status() != VaultStatus::Unlocked
        || svc.active_account_id() != Some(expected_account_id.as_str())
    {
        engine.reprompt_auth.clear();
        return Err("Vault locked or account changed".into());
    }
    for id in ids {
        let resolved_id = svc.resolve_item_id(id);
        if let Some(item) = svc
            .items
            .iter()
            .chain(&svc.trashed_items)
            .find(|i| i.id == resolved_id && i.reprompt)
        {
            engine.reprompt_auth.authorize(&expected_account_id, item);
        }
    }
    Ok(())
}

async fn ensure_reprompt_authorized_for_trash(
    engine: &EngineRuntime,
    params: &Value,
) -> Result<(), String> {
    let ids: Vec<String> = {
        let svc = engine.vault.lock().await;
        svc.trashed_items
            .iter()
            .filter(|i| i.reprompt)
            .map(|i| i.id.clone())
            .collect()
    };
    if ids.is_empty() {
        return Ok(());
    }
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    ensure_reprompt_authorized_for_ids(engine, params, &id_refs).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use asterwarden_core::store::{set_data_dir_override, DEMO_PASSWORD};
    use asterwarden_core::{CipherType, DecryptedLogin, DecryptedUri};

    fn make_reprompt_item(id: &str, pwd: &str, trashed: bool) -> VaultItem {
        VaultItem {
            id: id.into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: format!("Protected {id}"),
            notes: "SECRET_NOTES".into(),
            favorite: false,
            reprompt: true,
            login: Some(DecryptedLogin {
                username: "alice@example.com".into(),
                password: pwd.into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec!["https://protected.example.com".into()],
                uri_items: vec![DecryptedUri {
                    uri: "https://protected.example.com".into(),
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
            revision_date: Some("2026-06-01T00:00:00Z".into()),
            deleted_date: trashed.then(|| "2026-06-01T00:00:00Z".into()),
            archived_date: None,
            local_version: None,
        }
    }

    #[test]
    fn reprompt_auth_store_expires_after_five_minutes() {
        let store = RepromptAuthStore::default();
        let item = make_reprompt_item("ttl-1", "P@ssw0rd12345", false);
        let t0 = std::time::Instant::now();
        store.authorize_at("acc-1", &item, t0);
        assert!(store.is_authorized_at("acc-1", &item, t0 + std::time::Duration::from_secs(299)));
        assert!(!store.is_authorized_at("acc-1", &item, t0 + std::time::Duration::from_secs(301)));
    }

    #[tokio::test]
    async fn engine_enforces_reprompt_across_mutations_trash_attachments_export_and_watchtower() {
        let _guard = crate::TEST_DATA_DIR_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "aw-engine-h06-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        let active_dir = asterwarden_core::store::data_dir();
        let _ = std::fs::create_dir_all(&active_dir);

        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rep_item = vault
            .save_item_optimistic(make_reprompt_item("", "123456", false))
            .unwrap();
        let rep_id = rep_item.id.clone();
        let trashed_rep = make_reprompt_item("trashed-rep-1", "123456", true);
        vault.trashed_items.push(trashed_rep);
        let account_id = vault.active_account_id().unwrap().to_string();

        let (event_tx, _rx) = mpsc::unbounded_channel();
        let engine = Arc::new(EngineRuntime {
            vault: Arc::new(Mutex::new(vault)),
            event_tx,
            flush_notify: Arc::new(Notify::new()),
            realtime_stop: Mutex::new(None),
            ssh_agent_stop: Mutex::new(None),
            ssh_approvals: Default::default(),
            passkey_cancel: Mutex::new(None),
            passkey_seq: AtomicU64::new(0),
            reprompt_auth: Arc::new(RepromptAuthStore::default()),
        });

        // 1. Watchtower excludes reprompt items
        let wt = dispatch_rpc(&engine, "watchtower_report", json!({}))
            .await
            .unwrap();
        let wt_issues = wt["issues"].as_array().unwrap();
        assert!(!wt_issues.iter().any(|iss| iss["item_id"] == rep_id));

        // 2. Unauthorized mutations / trash / attachments / share / collections fail with REPROMPT_REQUIRED
        let cases = vec![
            ("save_item", json!({ "item": rep_item })),
            ("duplicate_item", json!({ "id": rep_id })),
            ("toggle_favorite", json!({ "id": rep_id })),
            ("set_archived", json!({ "accountId": account_id, "id": rep_id, "archived": true })),
            ("delete_item", json!({ "id": rep_id })),
            ("restore_item", json!({ "id": "trashed-rep-1" })),
            ("permanent_delete_item", json!({ "id": "trashed-rep-1" })),
            ("batch_move_folder", json!({ "ids": [rep_id], "folderId": null })),
            ("batch_delete_items", json!({ "ids": [rep_id] })),
            ("empty_trash", json!({})),
            ("share_item_to_org", json!({ "itemId": rep_id, "organizationId": "org-1", "collectionIds": [] })),
            ("update_item_collections", json!({ "itemId": rep_id, "collectionIds": [] })),
            ("upload_attachment", json!({ "cipherId": rep_id, "filePath": "nonexistent.bin" })),
            ("download_attachment", json!({ "cipherId": rep_id, "attachmentId": "att-1" })),
            ("delete_attachment", json!({ "cipherId": rep_id, "attachmentId": "att-1" })),
        ];
        for (method, params) in cases {
            let err = dispatch_rpc(&engine, method, params).await.unwrap_err();
            assert!(
                err.contains("REPROMPT_REQUIRED"),
                "method {method} should require reprompt, got: {err}"
            );
        }

        // 3. export_vault rejects missing or wrong masterPassword, succeeds with valid masterPassword
        let export_out = dir.join("export.json");
        assert!(
            dispatch_rpc(
                &engine,
                "export_vault",
                json!({ "format": "json", "savePath": export_out })
            )
            .await
            .unwrap_err()
            .contains("REPROMPT_REQUIRED")
        );
        assert!(
            dispatch_rpc(
                &engine,
                "export_vault",
                json!({ "format": "json", "masterPassword": "wrong", "savePath": export_out })
            )
            .await
            .is_err()
        );
        let ok_exp = dispatch_rpc(
            &engine,
            "export_vault",
            json!({ "format": "json", "masterPassword": DEMO_PASSWORD, "savePath": export_out }),
        )
        .await
        .unwrap();
        assert!(ok_exp["count"].as_u64().unwrap_or(0) > 0);

        // 4. authorize_item_reprompt rejects wrong password and authorizes on valid password
        assert!(
            dispatch_rpc(
                &engine,
                "authorize_item_reprompt",
                json!({ "itemId": rep_id, "masterPassword": "wrong" })
            )
            .await
            .is_err()
        );
        let auth_res = dispatch_rpc(
            &engine,
            "authorize_item_reprompt",
            json!({ "itemId": rep_id, "masterPassword": DEMO_PASSWORD }),
        )
        .await
        .unwrap();
        assert_eq!(auth_res["item"]["login"]["password"], "123456");

        // Now authorized mutation succeeds
        let fav_res = dispatch_rpc(&engine, "toggle_favorite", json!({ "id": rep_id }))
            .await
            .unwrap();
        assert_eq!(fav_res["item"]["favorite"], true);

        // Lock clears reprompt authorization
        dispatch_rpc(&engine, "lock", json!({})).await.unwrap();
        assert!(
            dispatch_rpc(&engine, "toggle_favorite", json!({ "id": rep_id }))
                .await
                .is_err()
        );

        // 5. Post-sync `local-*` ID mapped through `id_changes` must NOT bypass reprompt on save_item / set_archived
        dispatch_rpc(&engine, "unlock", json!({ "password": DEMO_PASSWORD }))
            .await
            .unwrap();
        let stale_local_id = "local-stale-rep-1";
        engine
            .vault
            .lock()
            .await
            .register_id_change_for_test(stale_local_id, &rep_id);

        let mut stale_save = rep_item.clone();
        stale_save.id = stale_local_id.into();
        stale_save.notes = "TAMPERED_VIA_LOCAL_ID".into();
        let save_err = dispatch_rpc(&engine, "save_item", json!({ "item": stale_save }))
            .await
            .unwrap_err();
        assert!(
            save_err.contains("REPROMPT_REQUIRED"),
            "post-sync local-* save_item must require reprompt, got: {save_err}"
        );

        let arch_err = dispatch_rpc(
            &engine,
            "set_archived",
            json!({ "accountId": account_id, "id": stale_local_id, "archived": true }),
        )
        .await
        .unwrap_err();
        assert!(
            arch_err.contains("REPROMPT_REQUIRED"),
            "post-sync local-* set_archived must require reprompt, got: {arch_err}"
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn engine_pin_lockout_and_passphrase_strength_work() {
        let _guard = crate::TEST_DATA_DIR_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("aw-engine-h08-h09-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        let active_dir = asterwarden_core::store::data_dir();
        let _ = std::fs::create_dir_all(&active_dir);

        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let (event_tx, _rx) = mpsc::unbounded_channel();
        let engine = Arc::new(EngineRuntime {
            vault: Arc::new(Mutex::new(vault)),
            event_tx,
            flush_notify: Arc::new(Notify::new()),
            realtime_stop: Mutex::new(None),
            ssh_agent_stop: Mutex::new(None),
            ssh_approvals: Default::default(),
            passkey_cancel: Mutex::new(None),
            passkey_seq: AtomicU64::new(0),
            reprompt_auth: Arc::new(RepromptAuthStore::default()),
        });

        // H09: passphrase strength reflects EFF 7776 wordlist (~65 bits for 5 words), not >100 char bits
        let generated = dispatch_rpc(
            &engine,
            "generate_secret",
            json!({
                "mode": "passphrase",
                "length": 14,
                "uppercase": true,
                "lowercase": true,
                "numbers": true,
                "symbols": false,
                "wordCount": 5,
                "separator": "-",
                "capitalize": false,
                "includeNumber": false
            }),
        )
        .await
        .unwrap();
        let secret = generated["secret"].as_str().unwrap();
        assert_eq!(secret.split('-').count(), 5);
        let bits = generated["bits"].as_u64().unwrap();
        assert!((60..=70).contains(&bits), "expected ~65 bits, got {bits}");

        // H08: enable_pin, lock, reject disable_pin/disable_biometric while locked, 5 wrong PINs wipe PIN
        dispatch_rpc(&engine, "enable_pin", json!({ "pin": "123456" }))
            .await
            .unwrap();
        dispatch_rpc(&engine, "lock", json!({})).await.unwrap();

        assert!(dispatch_rpc(&engine, "disable_pin", json!({})).await.is_err());
        assert!(dispatch_rpc(&engine, "disable_biometric", json!({})).await.is_err());

        for i in 1..=4 {
            let err = dispatch_rpc(&engine, "unlock_pin", json!({ "pin": "000000" }))
                .await
                .unwrap_err();
            assert!(!err.contains("PIN_WIPED:"), "attempt {i} should not wipe yet: {err}");
        }
        let wiped_err = dispatch_rpc(&engine, "unlock_pin", json!({ "pin": "000000" }))
            .await
            .unwrap_err();
        assert!(
            wiped_err.contains("PIN_WIPED:"),
            "5th wrong PIN must propagate PIN_WIPED:, got: {wiped_err}"
        );
        // Even correct PIN is now rejected because PIN was wiped
        assert!(dispatch_rpc(&engine, "unlock_pin", json!({ "pin": "123456" }))
            .await
            .is_err());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn engine_enforces_account_id_size_cap_locked_settings_passkey_ceremony_and_favicon() {
        let _guard = crate::TEST_DATA_DIR_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("aw-engine-m2-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        let active_dir = asterwarden_core::store::data_dir();
        let _ = std::fs::create_dir_all(&active_dir);

        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let item_id = vault.items[0].id.clone();
        let account_id = vault.active_account_id().unwrap().to_string();
        let (event_tx, _rx) = mpsc::unbounded_channel();
        let engine = Arc::new(EngineRuntime {
            vault: Arc::new(Mutex::new(vault)),
            event_tx,
            flush_notify: Arc::new(Notify::new()),
            realtime_stop: Mutex::new(None),
            ssh_agent_stop: Mutex::new(None),
            ssh_approvals: Default::default(),
            passkey_cancel: Mutex::new(None),
            passkey_seq: AtomicU64::new(0),
            reprompt_auth: Arc::new(RepromptAuthStore::default()),
        });

        // ENG-M03: passkey ceremony-ID isolation
        let (id1, mut rx1) = engine.start_passkey_ceremony().await;
        let (id2, mut rx2) = engine.start_passkey_ceremony().await;
        assert!(id2 > id1);
        assert!(rx1.try_recv().is_ok(), "starting ceremony 2 cancels ceremony 1");
        assert!(!engine.cancel_passkey_ceremony(Some(id1)).await);
        assert!(rx2.try_recv().is_err(), "cancelling id1 must not cancel id2");
        engine.finish_passkey_ceremony(id1).await;
        assert!(engine.cancel_passkey_ceremony(Some(id2)).await);
        assert!(rx2.try_recv().is_ok());

        // ENG-M06: >100 MiB file rejected via metadata pre-check in upload_attachment and create_file_send
        let big_file = dir.join("huge.bin");
        {
            let f = std::fs::File::create(&big_file).unwrap();
            f.set_len(MAX_ATTACHMENT_BYTES + 1).unwrap();
        }
        let up_err = dispatch_rpc(
            &engine,
            "upload_attachment",
            json!({ "cipherId": item_id, "filePath": big_file }),
        )
        .await
        .unwrap_err();
        assert!(up_err.contains("100 MB"), "got: {up_err}");

        let send_err = dispatch_rpc(
            &engine,
            "create_file_send",
            json!({ "filePath": big_file }),
        )
        .await
        .unwrap_err();
        assert!(send_err.contains("100 MB"), "got: {send_err}");
        let _ = std::fs::remove_file(&big_file);

        // ENG-M05: accountId mismatch rejected on clear_unconfirmed_writes & export_vault & v2_project_change
        assert!(
            dispatch_rpc(
                &engine,
                "clear_unconfirmed_writes",
                json!({ "accountId": "other-account-id" }),
            )
            .await
            .is_err()
        );
        assert!(
            dispatch_rpc(
                &engine,
                "export_vault",
                json!({
                    "accountId": "other-account-id",
                    "masterPassword": DEMO_PASSWORD,
                    "format": "json",
                }),
            )
            .await
            .is_err()
        );
        #[cfg(feature = "v2-create")]
        assert!(
            dispatch_rpc(
                &engine,
                "v2_project_change",
                json!({
                    "accountId": "other-account-id",
                    "change": { "op": "CreateFolder", "name": "x" },
                }),
            )
            .await
            .is_err()
        );

        // ENG-M08: write_private_file refuses symlinks & sets 0o600 on Unix
        let priv_path = dir.join("private_export.json");
        write_private_file(&priv_path, b"{\"ok\":true}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&priv_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let symlink_target = dir.join("symlink_export.json");
        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&priv_path, &symlink_target).is_ok();
        #[cfg(windows)]
        let sym_ok = std::os::windows::fs::symlink_file(&priv_path, &symlink_target).is_ok();
        if sym_ok {
            let sym_err = write_private_file(&symlink_target, b"pwn").unwrap_err();
            assert_eq!(sym_err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        // ENG-L02: locked set_setting rejects security keys while allowing UI shell prefs
        dispatch_rpc(&engine, "lock", json!({})).await.unwrap();
        assert!(
            dispatch_rpc(
                &engine,
                "set_setting",
                json!({ "key": "ssh_agent_enabled", "value": true }),
            )
            .await
            .is_err()
        );
        assert!(
            dispatch_rpc(
                &engine,
                "set_ssh_agent",
                json!({ "enabled": true }),
            )
            .await
            .is_err()
        );
        assert!(
            dispatch_rpc(
                &engine,
                "clear_unconfirmed_writes",
                json!({ "accountId": account_id }),
            )
            .await
            .is_err()
        );
        assert!(
            dispatch_rpc(
                &engine,
                "set_setting",
                json!({ "key": "desktop_shell_prefs", "value": { "theme": "dark" } }),
            )
            .await
            .is_ok()
        );

        // DSK-M02: fetch_favicon URL/host & MIME validation
        assert!(resolve_favicon_fetch_url(&json!({ "host": "github.com" }), None).is_ok());
        for bad_host in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.10",
            "localhost",
            "intranet.internal",
            "printer.local",
            "hidden.onion",
            "singlelabel",
        ] {
            assert!(
                resolve_favicon_fetch_url(&json!({ "host": bad_host }), None).is_err(),
                "host {bad_host} must be rejected"
            );
        }
        assert!(
            resolve_favicon_fetch_url(&json!({ "url": "http://icons.bitwarden.net/github.com/icon.png" }), None)
                .is_err()
        );
        assert!(
            resolve_favicon_fetch_url(&json!({ "url": "https://icons.bitwarden.net/10.0.0.1/icon.png" }), None)
                .is_err()
        );
        assert!(is_allowed_favicon_mime(Some("image/png; charset=utf-8")).is_some());
        assert!(is_allowed_favicon_mime(Some("text/html")).is_none());
        assert!(is_allowed_favicon_mime(Some("image/svg+xml")).is_none());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn engine_permanent_delete_resolves_stale_local_ids_for_both_reprompt_and_normal_items() {
        let _guard = crate::TEST_DATA_DIR_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("aw-engine-perm-del-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        let active_dir = asterwarden_core::store::data_dir();
        let _ = std::fs::create_dir_all(&active_dir);

        let mut vault = VaultService::load();
        vault.start_demo().unwrap();

        let mut normal_trashed = make_reprompt_item("srv-trash-normal", "pw-norm", true);
        normal_trashed.reprompt = false;
        let rep_trashed = make_reprompt_item("srv-trash-rep", "pw-rep", true);
        vault.trashed_items.push(normal_trashed);
        vault.trashed_items.push(rep_trashed);
        vault.register_id_change_for_test("local-trash-normal", "srv-trash-normal");
        vault.register_id_change_for_test("local-trash-rep", "srv-trash-rep");

        let (event_tx, _rx) = mpsc::unbounded_channel();
        let engine = Arc::new(EngineRuntime {
            vault: Arc::new(Mutex::new(vault)),
            event_tx,
            flush_notify: Arc::new(Notify::new()),
            realtime_stop: Mutex::new(None),
            ssh_agent_stop: Mutex::new(None),
            ssh_approvals: Default::default(),
            passkey_cancel: Mutex::new(None),
            passkey_seq: AtomicU64::new(0),
            reprompt_auth: Arc::new(RepromptAuthStore::default()),
        });

        // 1. Stale local-* ID pointing to reprompt:true trashed item must fail with REPROMPT_REQUIRED
        let rep_err = dispatch_rpc(
            &engine,
            "permanent_delete_item",
            json!({ "id": "local-trash-rep" }),
        )
        .await
        .unwrap_err();
        assert!(rep_err.contains("REPROMPT_REQUIRED"), "got: {rep_err}");

        // After authorizing reprompt, permanent_delete_item with stale local-* ID succeeds
        dispatch_rpc(
            &engine,
            "authorize_item_reprompt",
            json!({ "itemId": "srv-trash-rep", "masterPassword": DEMO_PASSWORD }),
        )
        .await
        .unwrap();
        dispatch_rpc(
            &engine,
            "permanent_delete_item",
            json!({ "id": "local-trash-rep" }),
        )
        .await
        .unwrap();
        assert!(!engine
            .vault
            .lock()
            .await
            .trashed_items
            .iter()
            .any(|i| i.id == "srv-trash-rep"));

        // 2. Stale local-* ID pointing to reprompt:false trashed item succeeds directly
        dispatch_rpc(
            &engine,
            "permanent_delete_item",
            json!({ "id": "local-trash-normal" }),
        )
        .await
        .unwrap();
        assert!(!engine
            .vault
            .lock()
            .await
            .trashed_items
            .iter()
            .any(|i| i.id == "srv-trash-normal"));

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}
