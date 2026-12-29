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
        evaluate_strength_bits, generate_secret, generate_username, GeneratorOptions,
        UsernameGeneratorOptions,
    },
    portability::{
        export_1password_1pux, export_1password_csv, export_bitwarden_csv,
        export_bitwarden_encrypted_json, export_bitwarden_json, export_chrome_csv_with_stats,
        parse_bitwarden_any_json_import_full,
    },
    realtime::{spawn_realtime_listener_with_provider, RealtimeEvent},
    send::{NewFileSendParams, NewTextSendParams, UpdateSendParams},
    ssh_keygen::{generate_ssh_keypair, SshKeyAlgorithm},
    wallet::{derive_wallet_from_mnemonic, generate_wallet, WalletChain},
    totp::generate_totp,
    watchtower::{analyze_vault_with_breaches, check_breached_passwords},
    AuthRequestState, DevicePollOutcome, ServerConfig, VaultItem, VaultLoginOutcome, VaultService,
    VaultStatus,
};
use asterwarden_ipc::{clear_ipc_descriptor, start_ipc_server_with_hook};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};
use zeroize::Zeroizing;

use crate::clipboard::copy_secret_with_auto_clear;
use crate::native_messaging::{install_native_messaging_manifest, run_native_messaging_host};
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

struct EngineRuntime {
    vault: Arc<Mutex<VaultService>>,
    event_tx: mpsc::UnboundedSender<Value>,
    flush_notify: Arc<Notify>,
    realtime_stop: Mutex<Option<watch::Sender<bool>>>,
    ssh_agent_stop: Mutex<Option<watch::Sender<bool>>>,
    ssh_approvals: ApprovalMap,
    passkey_cancel: Mutex<Option<oneshot::Sender<()>>>,
}

impl EngineRuntime {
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
                            engine_for_events.vault.lock().await.status() == VaultStatus::Unlocked
                        };
                        if unlocked {
                            engine_for_events.restart_realtime().await;
                        } else {
                            engine_for_events.stop_realtime().await;
                        }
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
            let item = items
                .find(|i| Some(i.id.as_str()) == params["id"].as_str())
                .ok_or("Item not found")?;
            if item.reprompt {
                let raw = Zeroizing::new(
                    params["password"]
                        .as_str()
                        .ok_or("Master password required")?
                        .to_string(),
                );
                svc.verify_master_password(&raw)
                    .map_err(|e| e.to_string())?;
            }
            Ok(json!(item))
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

            let (tx, rx) = oneshot::channel();
            if let Some(old) = engine.passkey_cancel.lock().await.replace(tx) {
                let _ = old.send(());
            }

            let res = if use_native {
                perform_native_webauthn_2fa(&provider_data, &web_origin, rx).await
            } else {
                perform_browser_webauthn_2fa(&provider_data, &web_origin, rx, 120).await
            };
            *engine.passkey_cancel.lock().await = None;
            let token_json = res?;
            Ok(json!({ "token": token_json }))
        }

        "cancel_webauthn_2fa" => {
            if let Some(tx) = engine.passkey_cancel.lock().await.take() {
                let _ = tx.send(());
            }
            Ok(json!({ "cancelled": true }))
        }

        "unlock" => {
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&engine.vault);
            tokio::task::spawn_blocking(move || {
                let mut svc = vault_ref.blocking_lock();
                svc.unlock(&password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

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
            engine
                .vault
                .lock()
                .await
                .unlock_with_biometric()
                .await
                .map_err(|e| e.to_string())?;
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
                svc.unlock_with_pin(&pin)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            engine.restart_realtime().await;
            engine.flush_notify.notify_one();
            engine.trigger_background_sync(None);
            Ok(engine.snapshot().await)
        }

        "switch_account" => {
            let id = params["accountId"].as_str().unwrap_or("").to_string();
            engine.stop_realtime().await;
            engine
                .vault
                .lock()
                .await
                .switch_account(&id)
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "lock" => {
            engine.stop_realtime().await;
            engine.vault.lock().await.lock();
            Ok(engine.snapshot().await)
        }

        "logout" => {
            engine.stop_realtime().await;
            engine
                .vault
                .lock()
                .await
                .logout()
                .map_err(|e| e.to_string())?;
            Ok(engine.snapshot().await)
        }

        "sync" => {
            engine.emit_sync_status().await;
            let result = VaultService::sync_shared(&engine.vault, true).await;
            if let Err(e) = result {
                engine.emit_vault_updated().await;
                return Err(e.to_string());
            }
            let _ = engine.vault.lock().await.refresh_server_version().await;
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
            let change: asterwarden_core::ProjectChange =
                serde_json::from_value(params["change"].take())
                    .map_err(|_| "Invalid project change".to_string())?;
            let account = params["accountId"].as_str().ok_or("Missing account")?;
            let org_handled = match &change {
                asterwarden_core::ProjectChange::Save { item } if item.organization_id.is_some() => {
                    let saved = engine
                        .vault
                        .lock()
                        .await
                        .save_org_item_v2((**item).clone())
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(saved.id)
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
                engine.emit_vault_updated().await;
                return Ok(json!({ "id": id, "snapshot": engine.snapshot().await }));
            }
            let result = VaultService::change_project(&engine.vault, account, change).await;
            engine.emit_vault_updated().await;
            let id = result.map_err(|e| e.to_string())?;
            Ok(json!({"id": id, "snapshot":engine.snapshot().await}))
        }
        "save_item" => {
            let item: VaultItem =
                serde_json::from_value(params["item"].clone()).map_err(|e| e.to_string())?;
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
            let id = params["id"].as_str().unwrap_or("").to_string();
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
            let id = params["id"].as_str().unwrap_or("");
            let updated = engine
                .vault
                .lock()
                .await
                .toggle_favorite(id)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(json!({ "item": quick::list_item(&updated), "snapshot": engine.snapshot().await }))
        }

        "set_archived" => {
            let mut svc = engine.vault.lock().await;
            if svc.active_account_id() != params["accountId"].as_str() {
                return Err("Account changed".into());
            }
            svc.set_archived(
                params["id"].as_str().unwrap_or_default(),
                params["archived"]
                    .as_bool()
                    .ok_or("Missing archive state")?,
            )
            .map_err(|e| e.to_string())?;
            drop(svc);
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }
        "delete_item" => {
            let id = params["id"].as_str().unwrap_or("");
            engine
                .vault
                .lock()
                .await
                .delete_item(id)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "restore_item" => {
            let id = params["id"].as_str().unwrap_or("");
            engine
                .vault
                .lock()
                .await
                .restore_item(id)
                .await
                .map_err(|e| e.to_string())?;
            engine.flush_notify.notify_one();
            Ok(engine.snapshot().await)
        }

        "permanent_delete_item" => {
            let id = params["id"].as_str().unwrap_or("").to_string();
            let is_trashed = engine
                .vault
                .lock()
                .await
                .trashed_items
                .iter()
                .any(|i| i.id == id && i.deleted_date.is_some());
            if !is_trashed {
                return Err("只能彻底删除回收站中的项目，请先移入回收站".into());
            }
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
            let ids: Vec<String> =
                serde_json::from_value(params["ids"].clone()).map_err(|e| e.to_string())?;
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
            let ids: Vec<String> =
                serde_json::from_value(params["ids"].clone()).map_err(|e| e.to_string())?;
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
            let item_id = params["itemId"].as_str().unwrap_or("");
            let org_id = params["organizationId"].as_str().unwrap_or("");
            let col_ids: Vec<String> =
                serde_json::from_value(params["collectionIds"].clone()).unwrap_or_default();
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
            let item_id = params["itemId"].as_str().unwrap_or("");
            let col_ids: Vec<String> =
                serde_json::from_value(params["collectionIds"].clone()).unwrap_or_default();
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
            let file_path = params["filePath"].as_str().unwrap_or("");
            let bytes = tokio::fs::read(file_path)
                .await
                .map_err(|e| format!("读取本地文件失败: {e}"))?;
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
            let (file_name, bytes) = engine
                .vault
                .lock()
                .await
                .download_attachment(cipher_id, attachment_id)
                .await
                .map_err(|e| e.to_string())?;
            let target = match save_path {
                Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
                _ => directories::UserDirs::new()
                    .and_then(|u| u.download_dir().map(|d| d.to_path_buf()))
                    .unwrap_or_else(std::env::temp_dir)
                    .join(&file_name),
            };
            tokio::fs::write(&target, &bytes)
                .await
                .map_err(|e| format!("保存附件失败: {e}"))?;
            Ok(json!({
                "fileName": file_name,
                "savedPath": target.display().to_string(),
                "bytes": bytes.len(),
            }))
        }

        "delete_attachment" => {
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            let attachment_id = params["attachmentId"].as_str().unwrap_or("");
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
            let file_path = params["filePath"].as_str().unwrap_or("");
            let bytes = tokio::fs::read(file_path)
                .await
                .map_err(|e| format!("读取文件失败: {e}"))?;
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
            let (bits, label) = evaluate_strength_bits(&secret);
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
            let items = engine.vault.lock().await.items.clone();
            let report = analyze_vault_with_breaches(&items, &breaches);
            Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
        }

        "check_hibp" => {
            let items = engine.vault.lock().await.items.clone();
            let breaches = check_breached_passwords(&items).await?;
            let report = analyze_vault_with_breaches(&items, &breaches);
            Ok(json!({ "breaches": breaches, "report": report }))
        }

        // --- EXPORT & IMPORT (Plain JSON, CSV, 1PUX, Password-Protected Encrypted JSON) ---
        "export_vault" => {
            let format = params["format"].as_str().unwrap_or("json");
            let password = params["password"].as_str().unwrap_or("");
            let save_path = params["savePath"].as_str().map(str::to_string);
            let allow_partial = params["allowPartialExport"].as_bool() == Some(true);
            let (items, folders, email) = {
                let svc = engine.vault.lock().await;
                if svc.partial_decrypt_count > 0 && !allow_partial {
                    return Err("PARTIAL_VAULT_EXPORT_BLOCKED: Some items failed to decrypt; resolve sync/decryption issues before exporting a backup.".into());
                }
                (
                    svc.items.clone(),
                    svc.folders.clone(),
                    svc.account().map(|a| a.email.clone()).unwrap_or_default(),
                )
            };
            let (bytes, ext, exported_count, skipped_count): (Vec<u8>, &str, usize, usize) =
                match format {
                    "csv" => (
                        export_bitwarden_csv(&items, &folders).into_bytes(),
                        "csv",
                        items.len(),
                        0,
                    ),
                    "1pux" => (
                        export_1password_1pux(&items, &folders, &email),
                        "1pux",
                        items.len(),
                        0,
                    ),
                    "1password_csv" => (
                        export_1password_csv(&items).into_bytes(),
                        "1password.csv",
                        items.len(),
                        0,
                    ),
                    "chrome_csv" => {
                        let (csv, exported, skipped) = export_chrome_csv_with_stats(&items);
                        (csv.into_bytes(), "chrome.csv", exported, skipped)
                    }
                    "encrypted_json" => (
                        export_bitwarden_encrypted_json(&items, &folders, password)?.into_bytes(),
                        "encrypted.json",
                        items.len(),
                        0,
                    ),
                    _ => (
                        export_bitwarden_json(&items, &folders).into_bytes(),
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
            tokio::fs::write(&target, &bytes)
                .await
                .map_err(|e| format!("写入导出文件失败: {e}"))?;
            Ok(json!({
                "path": target.display().to_string(),
                "count": exported_count,
                "skippedCount": skipped_count,
            }))
        }

        "import_vault" => {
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
                let account_id = params["accountId"]
                    .as_str()
                    .or_else(|| params["account_id"].as_str())
                    .map(str::to_owned)
                    .or_else(|| svc.active_account_id().map(str::to_owned))
                    .ok_or("No active account")?;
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
                params["accountId"]
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| svc.active_account_id().map(str::to_owned))
                    .ok_or("No active account")?
            };
            clear_unconfirmed_writes(&account_id).map_err(|e| e.to_string())?;
            engine.emit_vault_updated().await;
            Ok(json!({ "ok": true, "snapshot": engine.snapshot().await }))
        }

        // --- SSH AGENT, NATIVE MESSAGING, CLIPBOARD, SETTINGS ---
        "set_ssh_agent" => {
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
            let val_str = serde_json::to_string(&params["value"]).map_err(|e| e.to_string())?;
            set_app_setting(key, &val_str).map_err(|e| e.to_string())?;
            Ok(json!({ "saved": true }))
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
