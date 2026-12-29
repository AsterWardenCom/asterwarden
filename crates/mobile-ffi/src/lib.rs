//! Aster Warden Mobile FFI Bridge (Android JNI + iOS C-ABI)
//!
//! Single shared Rust core bridge for native Android (Kotlin / Jetpack Compose)
//! and iOS (Swift / SwiftUI). Every cryptographic operation, SQLite WAL read/write,
//! Bitwarden / Vaultwarden sync, TOTP calculation, and FIDO CXP/CXF import/export
//! executes purely inside native Rust memory.

use asterwarden_core::{
    cxf::{export_cxf_with_report, import_cxf_with_folders},
    db::{clear_unconfirmed_writes, get_app_setting, list_unconfirmed_writes, set_app_setting},
    generator::{
        evaluate_secret_strength_bits, generate_secret, generate_username, GeneratorMode,
        GeneratorOptions, UsernameGeneratorOptions,
    },
    portability::{
        export_1password_1pux_base64, export_1password_csv, export_bitwarden_csv,
        export_bitwarden_encrypted_json, export_bitwarden_json, export_chrome_csv_with_stats,
        parse_bitwarden_any_json_import_full,
    },
    realtime::{spawn_realtime_listener_with_provider, RealtimeEvent},
    send::{NewFileSendParams, NewTextSendParams},
    ssh_keygen::{generate_ssh_keypair, SshKeyAlgorithm},
    wallet::{derive_wallet_from_mnemonic, generate_wallet, WalletChain},
    store::{data_dir, set_data_dir_override},
    totp::generate_totp,
    watchtower::{analyze_vault_with_breaches, check_breached_passwords},
    AuthRequestState, ServerConfig, VaultFolder, VaultItem, VaultLoginOutcome, VaultService,
    VaultStatus,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch, Mutex};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy)]
struct BootTimestamp {
    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "ios",
        target_os = "macos"
    ))]
    since_boot: std::time::Duration,
    #[cfg(not(any(
        target_os = "android",
        target_os = "linux",
        target_os = "ios",
        target_os = "macos"
    )))]
    instant: std::time::Instant,
    #[cfg(not(any(
        target_os = "android",
        target_os = "linux",
        target_os = "ios",
        target_os = "macos"
    )))]
    wall: std::time::SystemTime,
}

impl BootTimestamp {
    fn now() -> Self {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
            let since_boot = if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
                std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
            } else {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
            };
            Self { since_boot }
        }
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            #[repr(C)]
            struct MachTimebaseInfo {
                numer: u32,
                denom: u32,
            }
            unsafe extern "C" {
                fn mach_continuous_time() -> u64;
                fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
            }
            let mut info = MachTimebaseInfo { numer: 0, denom: 0 };
            let rc = unsafe { mach_timebase_info(&mut info) };
            let since_boot = if rc == 0 && info.denom > 0 {
                let ticks = unsafe { mach_continuous_time() };
                let nanos = ((ticks as u128) * (info.numer as u128)) / (info.denom as u128);
                std::time::Duration::from_nanos(nanos.min(u64::MAX as u128) as u64)
            } else {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
            };
            Self { since_boot }
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "ios",
            target_os = "macos"
        )))]
        {
            Self {
                instant: std::time::Instant::now(),
                wall: std::time::SystemTime::now(),
            }
        }
    }

    fn saturating_duration_since(self, earlier: Self) -> std::time::Duration {
        #[cfg(any(
            target_os = "android",
            target_os = "linux",
            target_os = "ios",
            target_os = "macos"
        ))]
        {
            self.since_boot.saturating_sub(earlier.since_boot)
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "ios",
            target_os = "macos"
        )))]
        {
            let inst_elapsed = self.instant.saturating_duration_since(earlier.instant);
            let wall_elapsed = self
                .wall
                .duration_since(earlier.wall)
                .unwrap_or_default();
            inst_elapsed.max(wall_elapsed)
        }
    }

    #[cfg(test)]
    fn advance(self, delta: std::time::Duration) -> Self {
        #[cfg(any(
            target_os = "android",
            target_os = "linux",
            target_os = "ios",
            target_os = "macos"
        ))]
        {
            Self {
                since_boot: self.since_boot.saturating_add(delta),
            }
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "ios",
            target_os = "macos"
        )))]
        {
            Self {
                instant: self.instant + delta,
                wall: self.wall + delta,
            }
        }
    }
}

struct AutoLockState {
    auto_lock_minutes: i32,
    backgrounded_at: Option<BootTimestamp>,
}

impl Default for AutoLockState {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            backgrounded_at: None,
        }
    }
}

const REPROMPT_AUTH_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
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

    fn prune_for_vault(&self, v: &VaultService) {
        if v.status() != VaultStatus::Unlocked {
            self.clear();
            return;
        }
        let Some(active_account_id) = v.active_account_id() else {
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
            v.items
                .iter()
                .chain(&v.trashed_items)
                .find(|i| i.id == *item_id)
                .is_some_and(|item| {
                    item.reprompt
                        && item.revision_date == entry.revision_date
                        && item.local_version == entry.local_version
                })
        });
    }
}

struct MobileRuntime {
    rt: Runtime,
    vault: Arc<Mutex<VaultService>>,
    realtime_stop: Mutex<Option<watch::Sender<bool>>>,
    realtime_seq: Arc<AtomicU64>,
    auto_lock: std::sync::Mutex<AutoLockState>,
    reprompt_auth: Arc<RepromptAuthStore>,
}

static RUNTIME: OnceLock<MobileRuntime> = OnceLock::new();
static INIT_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
const MAX_ATTACHMENT_BYTES: u64 = 100 * 1024 * 1024;
const SAFE_LOCKED_SETTINGS: &[&str] = &["mobile_prefs", "language", "theme", "locale"];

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
        .unwrap_or("attachment");
    let pid = std::process::id();
    let seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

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
    v: &VaultService,
    params: &Value,
    require_param: bool,
) -> Result<String, String> {
    if v.status() != VaultStatus::Unlocked {
        return Err("Vault is locked".into());
    }
    let active = v.active_account_id().ok_or("No active account")?;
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

fn paths_match(a: &std::path::Path, b: &std::path::Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn enforce_auto_lock_locked(
    vault: &mut VaultService,
    auto_lock: &mut AutoLockState,
    reprompt_auth: &RepromptAuthStore,
) -> bool {
    enforce_auto_lock_locked_at(vault, auto_lock, reprompt_auth, BootTimestamp::now())
}

fn enforce_auto_lock_locked_at(
    vault: &mut VaultService,
    auto_lock: &mut AutoLockState,
    reprompt_auth: &RepromptAuthStore,
    now: BootTimestamp,
) -> bool {
    if vault.status() != VaultStatus::Unlocked {
        auto_lock.backgrounded_at = None;
        reprompt_auth.clear();
        return false;
    }
    if auto_lock.auto_lock_minutes < 0 {
        return false;
    }
    if let Some(bg_at) = auto_lock.backgrounded_at {
        let threshold = std::time::Duration::from_secs(
            (auto_lock.auto_lock_minutes as u64).saturating_mul(60),
        );
        if auto_lock.auto_lock_minutes == 0
            || now.saturating_duration_since(bg_at) >= threshold
        {
            vault.lock();
            auto_lock.backgrounded_at = None;
            reprompt_auth.clear();
            return true;
        }
    }
    false
}

fn handle_foregrounded_locked_at(
    vault: &mut VaultService,
    auto_lock: &mut AutoLockState,
    reprompt_auth: &RepromptAuthStore,
    new_auto_lock_minutes: i32,
    now: BootTimestamp,
) -> bool {
    // Enforce auto-lock using the EXISTING timeout policy BEFORE applying the new policy.
    let locked = enforce_auto_lock_locked_at(vault, auto_lock, reprompt_auth, now);
    auto_lock.auto_lock_minutes = new_auto_lock_minutes;
    auto_lock.backgrounded_at = None;
    locked
}

async fn enforce_auto_lock(runtime: &MobileRuntime) -> bool {
    let locked_now = {
        let mut v = runtime.vault.lock().await;
        let mut al = runtime
            .auto_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        enforce_auto_lock_locked(&mut v, &mut al, &runtime.reprompt_auth)
    };
    if locked_now {
        stop_mobile_realtime(runtime).await;
    }
    locked_now
}

pub fn notify_backgrounded(auto_lock_minutes: i32) -> String {
    let Ok(rt) = init_runtime(None) else {
        return json!({ "status": "logged_out" }).to_string();
    };
    rt.rt.block_on(async {
        let locked_now = {
            let mut v = rt.vault.lock().await;
            let mut al = rt.auto_lock.lock().unwrap_or_else(|e| e.into_inner());
            al.auto_lock_minutes = auto_lock_minutes;
            al.backgrounded_at = Some(BootTimestamp::now());
            if auto_lock_minutes == 0 {
                enforce_auto_lock_locked(&mut v, &mut al, &rt.reprompt_auth)
            } else {
                false
            }
        };
        if locked_now {
            stop_mobile_realtime(rt).await;
        }
        let v = rt.vault.lock().await;
        snapshot_json(&v).to_string()
    })
}

pub fn notify_foregrounded(auto_lock_minutes: i32) -> String {
    let Ok(rt) = init_runtime(None) else {
        return json!({ "status": "logged_out" }).to_string();
    };
    rt.rt.block_on(async {
        let locked_now = {
            let mut v = rt.vault.lock().await;
            let mut al = rt.auto_lock.lock().unwrap_or_else(|e| e.into_inner());
            handle_foregrounded_locked_at(
                &mut v,
                &mut al,
                &rt.reprompt_auth,
                auto_lock_minutes,
                BootTimestamp::now(),
            )
        };
        if locked_now {
            stop_mobile_realtime(rt).await;
        }
        let v = rt.vault.lock().await;
        snapshot_json(&v).to_string()
    })
}

pub fn set_auto_lock_minutes(auto_lock_minutes: i32) {
    if let Ok(rt) = init_runtime(None) {
        let mut al = rt.auto_lock.lock().unwrap_or_else(|e| e.into_inner());
        al.auto_lock_minutes = auto_lock_minutes;
    }
}

pub fn enforce_auto_lock_snapshot() -> String {
    let Ok(rt) = init_runtime(None) else {
        return json!({ "status": "logged_out" }).to_string();
    };
    rt.rt.block_on(async {
        enforce_auto_lock(rt).await;
        let v = rt.vault.lock().await;
        snapshot_json(&v).to_string()
    })
}

fn init_runtime(data_path: Option<String>) -> Result<&'static MobileRuntime, String> {
    let requested = data_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(existing) = RUNTIME.get() {
        if let Some(req_path) = requested {
            let expected = INIT_DATA_DIR.get().cloned().unwrap_or_else(data_dir);
            if !paths_match(&req_path, &expected) {
                return Err("Mobile runtime already initialized with a different data_dir".into());
            }
        }
        return Ok(existing);
    }
    if let Some(p) = requested {
        set_data_dir_override(p);
    }
    let active_dir = data_dir();
    let _ = INIT_DATA_DIR.set(active_dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to initialize Tokio runtime: {e}"))?;
    let vault = Arc::new(Mutex::new(VaultService::load()));
    let _ = RUNTIME.set(MobileRuntime {
        rt,
        vault,
        realtime_stop: Mutex::new(None),
        realtime_seq: Arc::new(AtomicU64::new(0)),
        auto_lock: std::sync::Mutex::new(AutoLockState::default()),
        reprompt_auth: Arc::new(RepromptAuthStore::default()),
    });
    Ok(RUNTIME.get().expect("runtime initialized"))
}

async fn stop_mobile_realtime(runtime: &MobileRuntime) {
    if let Some(tx) = runtime.realtime_stop.lock().await.take() {
        let _ = tx.send(true);
    }
    runtime.vault.lock().await.realtime_connected = false;
}

async fn start_mobile_realtime(runtime: &MobileRuntime) {
    if runtime.realtime_stop.lock().await.is_some() {
        return;
    }
    let server = {
        let svc = runtime.vault.lock().await;
        if svc.status() != VaultStatus::Unlocked || svc.account().is_none_or(|a| a.is_demo) {
            return;
        }
        svc.account().map(|a| a.server.clone())
    };
    let Some(server) = server else {
        return;
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let stop_guard = stop_rx.clone();
    *runtime.realtime_stop.lock().await = Some(stop_tx);

    let (rt_tx, mut rt_rx) = mpsc::unbounded_channel::<RealtimeEvent>();
    let vault_for_tokens = Arc::clone(&runtime.vault);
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

    let vault_ref = Arc::clone(&runtime.vault);
    let seq_ref = Arc::clone(&runtime.realtime_seq);
    let reprompt_ref = Arc::clone(&runtime.reprompt_auth);
    tokio::spawn(async move {
        while let Some(ev) = rt_rx.recv().await {
            match ev {
                RealtimeEvent::Connected => {
                    vault_ref.lock().await.realtime_connected = true;
                }
                RealtimeEvent::Disconnected(_) => {
                    vault_ref.lock().await.realtime_connected = false;
                }
                RealtimeEvent::SyncRequired { .. } | RealtimeEvent::AuthRequestPush { .. } => {
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    if *stop_guard.borrow() {
                        break;
                    }
                    let should_sync = {
                        let svc = vault_ref.lock().await;
                        svc.status() == VaultStatus::Unlocked && !svc.sync_in_flight
                    };
                    if should_sync && VaultService::sync_shared(&vault_ref, true).await.is_ok() {
                        let svc = vault_ref.lock().await;
                        reprompt_ref.prune_for_vault(&svc);
                        seq_ref.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });
}

#[cfg(feature = "v2-create")]
fn v2_create_enabled(v: &VaultService) -> bool {
    v.can_create_personal()
}

#[cfg(not(feature = "v2-create"))]
fn v2_create_enabled(_v: &VaultService) -> bool {
    false
}

/// Redact sensitive fields from master-password-reprompt items before serializing to UI snapshots
/// or autofill suggestions. Only safe display metadata and structural `aw:` markers are retained.
fn redact_reprompt_item(item: &VaultItem) -> VaultItem {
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

fn require_item_reprompt_authorized(
    v: &VaultService,
    reprompt_auth: &RepromptAuthStore,
    item_id: &str,
) -> Result<(), String> {
    if item_id.trim().is_empty() {
        return Ok(());
    }
    let resolved_id = v.resolve_item_id(item_id);
    let Some(existing) = v
        .items
        .iter()
        .chain(&v.trashed_items)
        .find(|i| i.id == resolved_id)
    else {
        return Ok(());
    };
    if !existing.reprompt {
        return Ok(());
    }
    if v.status() != VaultStatus::Unlocked {
        reprompt_auth.clear();
        return Err("Vault is locked".into());
    }
    let account_id = v.active_account_id().ok_or("No active account")?;
    if !reprompt_auth.is_authorized(account_id, existing) {
        return Err("REPROMPT_REQUIRED: Master password verification required".into());
    }
    Ok(())
}

enum DetectedImportFormat {
    Cxf,
    BitwardenJson,
    Other,
}

fn detect_import_format(content: &str) -> DetectedImportFormat {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return DetectedImportFormat::Other;
    };
    let Some(obj) = val.as_object() else {
        return DetectedImportFormat::Other;
    };
    if obj.get("accounts").is_some_and(Value::is_array)
        && obj.get("version").is_some_and(Value::is_object)
    {
        return DetectedImportFormat::Cxf;
    }
    if obj.get("encrypted").and_then(Value::as_bool) == Some(true)
        || obj.get("items").is_some_and(Value::is_array)
    {
        return DetectedImportFormat::BitwardenJson;
    }
    DetectedImportFormat::Other
}

async fn import_folders_and_items_into_vault(
    vault: &Arc<Mutex<VaultService>>,
    import_folders: Vec<VaultFolder>,
    items: Vec<VaultItem>,
    warnings: Vec<String>,
) -> Result<Value, String> {
    let total = items.len();
    let mut imported = 0usize;
    let mut failed = 0usize;
    let mut unconfirmed = 0usize;
    let mut errors: Vec<Value> = Vec::new();

    #[cfg(feature = "v2-create")]
    {
        let v2_acc = {
            let v = vault.lock().await;
            if v.is_v2_session() {
                v.active_account_id().map(str::to_owned)
            } else {
                None
            }
        };
        if let Some(account) = v2_acc {
            let mut folder_id_map: HashMap<String, String> = HashMap::new();
            for folder in import_folders {
                let existing_id = {
                    let v = vault.lock().await;
                    v.folders
                        .iter()
                        .find(|f| f.name.trim().eq_ignore_ascii_case(folder.name.trim()))
                        .map(|f| f.id.clone())
                };
                if let Some(real_id) = existing_id {
                    folder_id_map.insert(folder.id, real_id);
                } else if let Ok(created_id) = VaultService::change_project(
                    vault,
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

            for (idx, mut item) in items.into_iter().enumerate() {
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
                    vault,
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
                                vault,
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
            return Ok(json!({
                "ok": failed == 0 && unconfirmed == 0,
                "imported": imported,
                "failed": failed,
                "unconfirmed": unconfirmed,
                "total": total,
                "errors": errors,
                "warnings": warnings,
                "snapshot": snapshot_json(&*vault.lock().await),
            }));
        }
    }

    let mut v = vault.lock().await;
    let mut folder_id_map: HashMap<String, String> = HashMap::new();
    for folder in import_folders {
        if let Some(existing) = v
            .folders
            .iter()
            .find(|f| f.name.trim().eq_ignore_ascii_case(folder.name.trim()))
        {
            folder_id_map.insert(folder.id, existing.id.clone());
        } else if let Ok(created) = v.create_folder(&folder.name).await {
            folder_id_map.insert(folder.id, created.id);
        }
    }
    for (idx, mut item) in items.into_iter().enumerate() {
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
        match v.save_item_optimistic(item) {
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
    if imported > 0 {
        let _ = v.flush_pending_ops().await;
    }
    Ok(json!({
        "ok": failed == 0 && unconfirmed == 0,
        "imported": imported,
        "failed": failed,
        "unconfirmed": unconfirmed,
        "total": total,
        "errors": errors,
        "warnings": warnings,
        "snapshot": snapshot_json(&v),
    }))
}

fn snapshot_json(v: &VaultService) -> Value {
    let status = match v.status() {
        VaultStatus::LoggedOut => "logged_out",
        VaultStatus::Locked => "locked",
        VaultStatus::Unlocked => "unlocked",
    };
    let unconfirmed_writes = v
        .active_account_id()
        .map(list_unconfirmed_writes)
        .unwrap_or_default();
    let unconfirmed_pending_ops = v.unconfirmed_pending_ops();
    let redacted_items: Vec<VaultItem> = v.items.iter().map(redact_reprompt_item).collect();
    let redacted_trashed_items: Vec<VaultItem> =
        v.trashed_items.iter().map(redact_reprompt_item).collect();
    json!({
        "status": status,
        "accountId": v.active_account_id(),
        "readOnly": v.is_read_only(),
        "hasPremium": v.has_premium(),
        "encryptionVersion": v.encryption_version(),
        "serverVersion": v.account().and_then(|a| a.server_version.clone()),
        "v2Create": v2_create_enabled(v),
        "v2Read": cfg!(feature = "v2-preview"),
        "v2Write": cfg!(feature = "v2-create"),
        "partialDecryptCount": v.partial_decrypt_count,
        "decryptWarnings": v.decrypt_warnings,
        "unconfirmedWrites": unconfirmed_writes,
        "unconfirmedPendingOps": unconfirmed_pending_ops,
        "account": v.account(),
        "accounts": v.list_accounts(),
        "items": redacted_items,
        "trashedItems": redacted_trashed_items,
        "folders": v.folders,
        "organizations": v.organizations,
        "collections": v.collections,
        "sends": v.sends,
        "biometricEnabled": v.has_biometric_enabled(),
        "pinEnabled": v.has_pin_enabled(),
        "syncStatus": v.sync_status(),
        "dbPath": data_dir().join("asterwarden.db").display().to_string(),
    })
}

async fn dispatch_async(
    vault: Arc<Mutex<VaultService>>,
    reprompt_auth: Arc<RepromptAuthStore>,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    match method {
        "get_snapshot" => {
            let v = vault.lock().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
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
                let v = vault.lock().await;
                if v.status() != VaultStatus::Unlocked {
                    reprompt_auth.clear();
                    return Err("Vault is locked".into());
                }
                let account_id = v.active_account_id().ok_or("No active account")?.to_string();
                let resolved_id = v.resolve_item_id(&item_id);
                let exists = v
                    .items
                    .iter()
                    .chain(&v.trashed_items)
                    .any(|i| i.id == resolved_id);
                if !exists {
                    return Err("Item not found".into());
                }
                account_id
            };

            let vault_for_verify = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let svc = vault_for_verify.blocking_lock();
                svc.verify_master_password(&master_password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            let v = vault.lock().await;
            if v.status() != VaultStatus::Unlocked
                || v.active_account_id() != Some(expected_account_id.as_str())
            {
                reprompt_auth.clear();
                return Err("Vault locked or account changed".into());
            }
            let resolved_id = v.resolve_item_id(&item_id);
            let item = v
                .items
                .iter()
                .chain(&v.trashed_items)
                .find(|i| i.id == resolved_id)
                .cloned()
                .ok_or("Item not found")?;
            reprompt_auth.authorize(&expected_account_id, &item);
            Ok(json!({ "item": item }))
        }

        "get_authorized_item" => {
            let item_id = params["itemId"]
                .as_str()
                .or_else(|| params["item_id"].as_str())
                .or_else(|| params["id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing itemId")?;
            let v = vault.lock().await;
            if v.status() != VaultStatus::Unlocked {
                reprompt_auth.clear();
                return Err("Vault is locked".into());
            }
            let account_id = v.active_account_id().ok_or("No active account")?;
            let resolved_id = v.resolve_item_id(item_id);
            let item = v
                .items
                .iter()
                .chain(&v.trashed_items)
                .find(|i| i.id == resolved_id)
                .ok_or("Item not found")?;
            if item.reprompt && !reprompt_auth.is_authorized(account_id, item) {
                return Err("REPROMPT_REQUIRED: Master password verification required".into());
            }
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

            let mut v = vault.lock().await;
            let tf_ref = two_factor
                .as_ref()
                .map(|(p, t, r)| (*p, t.as_str(), *r));
            match v
                .login(server, &email, &password, tf_ref, new_dev.as_deref())
                .await
                .map_err(|e| e.to_string())?
            {
                VaultLoginOutcome::Unlocked => {
                    reprompt_auth.clear();
                    let _ = v.refresh_server_version().await;
                    Ok(json!({
                        "outcome": "authenticated",
                        "snapshot": snapshot_json(&v),
                    }))
                }
                VaultLoginOutcome::Challenge(ch) => {
                    if ch.kind == "new_device" {
                        Ok(json!({
                            "outcome": "new_device_required",
                            "message": ch.message,
                        }))
                    } else {
                        Ok(json!({
                            "outcome": "two_factor_required",
                            "providers": ch.providers,
                            "providers2": ch.providers2,
                        }))
                    }
                }
            }
        }

        "send_email_2fa" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("");
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let v = vault.lock().await;
            v.send_email_2fa(&server, email, &password)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "sent": true }))
        }

        "start_device_login" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("");
            let v = vault.lock().await;
            let req = v
                .start_device_login(&server, email)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(req).map_err(|e| e.to_string())?)
        }

        "poll_device_login" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("");
            let req: AuthRequestState =
                serde_json::from_value(params["request"].clone()).map_err(|e| e.to_string())?;
            let two_factor = params.get("twoFactor").and_then(|tf| {
                let p = tf["provider"].as_u64()? as u8;
                let t = tf["token"].as_str()?.to_string();
                let r = tf["remember"].as_bool().unwrap_or(true);
                Some((p, t, r))
            });
            let mut v = vault.lock().await;
            let tf_ref = two_factor.as_ref().map(|(p, t, r)| (*p, t.as_str(), *r));
            let outcome = v
                .poll_device_login(server, email, &req, tf_ref)
                .await
                .map_err(|e| e.to_string())?;
            match outcome {
                asterwarden_core::DevicePollOutcome::Approved => {
                    reprompt_auth.clear();
                    Ok(json!({ "status": "approved", "snapshot": snapshot_json(&v) }))
                }
                asterwarden_core::DevicePollOutcome::Denied => Ok(json!({ "status": "denied" })),
                asterwarden_core::DevicePollOutcome::Pending => Ok(json!({ "status": "pending" })),
                asterwarden_core::DevicePollOutcome::Challenge(ch) => Ok(json!({
                    "status": "two_factor_required",
                    "providers": ch.providers,
                    "providers2": ch.providers2,
                })),
            }
        }

        "has_remembered_2fa" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let email = params["email"].as_str().unwrap_or("");
            let v = vault.lock().await;
            Ok(json!({ "remembered": v.has_remembered_2fa(&server, email) }))
        }

        "clear_remembered_2fa" => {
            let v = vault.lock().await;
            let cleared = if params.get("server").is_some() && params.get("email").is_some() {
                let server: ServerConfig =
                    serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
                let email = params["email"].as_str().unwrap_or("");
                v.clear_remembered_2fa(&server, email);
                true
            } else {
                v.clear_active_remembered_2fa()
            };
            Ok(json!({ "cleared": cleared }))
        }

        "login_api_key" => {
            let server: ServerConfig =
                serde_json::from_value(params["server"].clone()).map_err(|e| e.to_string())?;
            let client_id = params["clientId"].as_str().unwrap_or("").to_string();
            let client_secret =
                Zeroizing::new(params["clientSecret"].as_str().unwrap_or("").to_string());
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let mut v = vault.lock().await;
            v.login_with_api_key(server, &client_id, &client_secret, &password)
                .await
                .map_err(|e| e.to_string())?;
            reprompt_auth.clear();
            let _ = v.refresh_server_version().await;
            Ok(snapshot_json(&v))
        }

        "list_pending_auth_requests" => {
            let mut v = vault.lock().await;
            let list = v
                .list_pending_auth_requests()
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(list).map_err(|e| e.to_string())?)
        }

        "respond_auth_request" => {
            let request_id = params["requestId"].as_str().unwrap_or("");
            let public_key = params["publicKey"].as_str().unwrap_or("");
            let approved = params["approved"].as_bool().unwrap_or(false);
            let mut v = vault.lock().await;
            v.respond_auth_request(request_id, public_key, approved)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "approved": approved }))
        }

        "unlock" => {
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let mut v = vault_ref.blocking_lock();
                v.unlock(&password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            let v = vault.lock().await;
            reprompt_auth.clear();
            Ok(snapshot_json(&v))
        }

        "unlock_with_key" => {
            let account_id = params["accountId"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing accountId".to_string())?;
            let key_b64 = Zeroizing::new(params["userKeyB64"].as_str().unwrap_or("").to_string());
            let mut v = vault.lock().await;
            if v.active_account_id() != Some(account_id) {
                return Err("Account mismatch for unlock_with_key".into());
            }
            v.unlock_with_key_b64(&key_b64).map_err(|e| e.to_string())?;
            reprompt_auth.clear();
            Ok(snapshot_json(&v))
        }

        "export_user_key_for_biometric" => {
            let master_password = Zeroizing::new(
                params["masterPassword"]
                    .as_str()
                    .or_else(|| params["master_password"].as_str())
                    .or_else(|| params["password"].as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if master_password.is_empty() {
                return Err("REPROMPT_REQUIRED: Master password required to export biometric key".into());
            }
            let expected_account_id = {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?
            };
            let vault_for_verify = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let svc = vault_for_verify.blocking_lock();
                svc.verify_master_password(&master_password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            let v = vault.lock().await;
            if v.status() != VaultStatus::Unlocked
                || v.active_account_id() != Some(expected_account_id.as_str())
            {
                return Err("Vault locked or account changed".into());
            }
            let key = Zeroizing::new(if v.is_v2_session() {
                v.export_session_v2_key_b64()
                    .map(|k| format!("v2:{k}"))
                    .ok_or_else(|| "Vault is locked".to_string())?
            } else {
                v.export_session_user_key_b64()
                    .ok_or_else(|| "Vault is locked".to_string())?
            });
            Ok(json!({ "userKeyB64": key.as_str() }))
        }

        "unlock_pin" => {
            let pin = Zeroizing::new(params["pin"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let mut v = vault_ref.blocking_lock();
                v.unlock_with_pin(&pin)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            let v = vault.lock().await;
            reprompt_auth.clear();
            Ok(snapshot_json(&v))
        }

        "enable_pin" => {
            let pin = Zeroizing::new(params["pin"].as_str().unwrap_or("").to_string());
            let vault_ref = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let mut v = vault_ref.blocking_lock();
                v.enable_pin(&pin)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            let v = vault.lock().await;
            Ok(snapshot_json(&v))
        }

        "disable_pin" => {
            let mut v = vault.lock().await;
            v.disable_pin().map_err(|e| e.to_string())?;
            Ok(snapshot_json(&v))
        }

        "lock" => {
            if let Some(rt) = RUNTIME.get() {
                stop_mobile_realtime(rt).await;
            }
            let mut v = vault.lock().await;
            v.lock();
            reprompt_auth.clear();
            Ok(snapshot_json(&v))
        }

        "logout" => {
            if let Some(rt) = RUNTIME.get() {
                stop_mobile_realtime(rt).await;
            }
            let mut v = vault.lock().await;
            reprompt_auth.clear();
            v.logout().map_err(|e| e.to_string())?;
            Ok(snapshot_json(&v))
        }

        "switch_account" => {
            if let Some(rt) = RUNTIME.get() {
                stop_mobile_realtime(rt).await;
            }
            let id = params["accountId"].as_str().unwrap_or("");
            let mut v = vault.lock().await;
            reprompt_auth.clear();
            v.switch_account(id).map_err(|e| e.to_string())?;
            Ok(snapshot_json(&v))
        }

        "start_realtime" => {
            if let Some(rt) = RUNTIME.get() {
                start_mobile_realtime(rt).await;
            }
            Ok(json!({ "ok": true }))
        }

        "stop_realtime" => {
            if let Some(rt) = RUNTIME.get() {
                stop_mobile_realtime(rt).await;
            }
            Ok(json!({ "ok": true }))
        }

        "realtime_seq" => {
            let seq = RUNTIME
                .get()
                .map(|rt| rt.realtime_seq.load(Ordering::SeqCst))
                .unwrap_or(0);
            let connected = vault.lock().await.realtime_connected;
            Ok(json!({ "seq": seq, "connected": connected }))
        }

        "check_revision_sync" => {
            match VaultService::check_revision_and_sync_shared(&vault).await {
                Ok(true) => {
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    Ok(json!({
                        "changed": true,
                        "snapshot": snapshot_json(&v),
                    }))
                }
                Ok(false) => Ok(json!({ "changed": false })),
                Err(asterwarden_core::VaultError::Api(
                    asterwarden_core::api::ApiError::Unauthorized,
                )) => {
                    reprompt_auth.clear();
                    Ok(json!({
                        "changed": true,
                        "snapshot": snapshot_json(&*vault.lock().await),
                    }))
                }
                Err(_) => Ok(json!({ "changed": false })),
            }
        }

        "sync" | "flush_pending" => {
            if method == "flush_pending" {
                let paused = {
                    let v = vault.lock().await;
                    v.active_account_id().is_some_and(|id| {
                        asterwarden_core::outbox::next(id)
                            .ok()
                            .flatten()
                            .is_some_and(|op| asterwarden_core::outbox::is_unconfirmed_create(&op))
                    })
                };
                if paused {
                    return Ok(snapshot_json(&*vault.lock().await));
                }
            }
            let result = VaultService::sync_shared(&vault, method == "sync").await;
            if method == "sync" {
                result.map_err(|e| e.to_string())?;
                let _ = vault.lock().await.refresh_server_version().await;
            }
            let v = vault.lock().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }

        #[cfg(feature = "v2-create")]
        "v2_project_change" => {
            let mut params = params;
            let change: asterwarden_core::ProjectChange =
                serde_json::from_value(params["change"].take())
                    .map_err(|_| "Invalid project change".to_string())?;
            let account = {
                let v = vault.lock().await;
                let account = require_unlocked_account(&v, &params, false)?;
                match &change {
                    asterwarden_core::ProjectChange::Save { item } => {
                        require_item_reprompt_authorized(&v, &reprompt_auth, &item.id)?;
                    }
                    asterwarden_core::ProjectChange::Archive { id, .. }
                    | asterwarden_core::ProjectChange::Favorite { id, .. }
                    | asterwarden_core::ProjectChange::Trash { id, .. }
                    | asterwarden_core::ProjectChange::PermanentDelete { id } => {
                        require_item_reprompt_authorized(&v, &reprompt_auth, id)?;
                    }
                    asterwarden_core::ProjectChange::BatchMoveFolder { ids, .. }
                    | asterwarden_core::ProjectChange::BatchSoftDelete { ids }
                    | asterwarden_core::ProjectChange::BatchPermanentDelete { ids } => {
                        for id in ids {
                            require_item_reprompt_authorized(&v, &reprompt_auth, id)?;
                        }
                    }
                    asterwarden_core::ProjectChange::EmptyTrash => {
                        for id in v.v2_eligible_personal_trash_ids() {
                            require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
                        }
                    }
                    asterwarden_core::ProjectChange::CreateFolder { .. }
                    | asterwarden_core::ProjectChange::RenameFolder { .. }
                    | asterwarden_core::ProjectChange::DeleteFolder { .. } => {}
                }
                account
            };
            let id = VaultService::change_project(&vault, &account, change)
                .await
                .map_err(|e| e.to_string())?;
            let v = vault.lock().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(json!({ "id": id, "snapshot": snapshot_json(&v) }))
        }

        "save_item" => {
            let item: VaultItem =
                serde_json::from_value(params["item"].clone()).map_err(|e| e.to_string())?;
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, &item.id)?;
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    if item.organization_id.is_some() {
                        let saved = vault
                            .lock()
                            .await
                            .save_org_item_v2(item)
                            .await
                            .map_err(|e| e.to_string())?;
                        let v = vault.lock().await;
                        reprompt_auth.prune_for_vault(&v);
                        return Ok(json!({
                            "id": saved.id,
                            "item": redact_reprompt_item(&saved),
                            "snapshot": snapshot_json(&v),
                        }));
                    }
                    let id = VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::Save {
                            item: Box::new(item),
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    let saved = v.items.iter().find(|i| i.id == id).map(redact_reprompt_item);
                    return Ok(json!({ "id": id, "item": saved, "snapshot": snapshot_json(&v) }));
                }
            }
            let mut v = vault.lock().await;
            let saved = v.save_item_optimistic(item).map_err(|e| e.to_string())?;
            if params["deferSync"] != true {
                drop(v);
                let _ = VaultService::sync_shared(&vault, false).await;
                v = vault.lock().await;
            }
            reprompt_auth.prune_for_vault(&v);
            Ok(json!({ "item": redact_reprompt_item(&saved), "snapshot": snapshot_json(&v) }))
        }

        "set_archived" => {
            let id = params["id"].as_str().unwrap_or_default().to_owned();
            let archived = params["archived"]
                .as_bool()
                .ok_or("Missing archive state")?;
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::Archive { id, archived },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(snapshot_json(&v));
                }
            }
            let mut v = vault.lock().await;
            v.set_archived(&id, archived).map_err(|e| e.to_string())?;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }
        "toggle_favorite" => {
            let id = params["id"].as_str().unwrap_or("").to_owned();
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_info = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        let fav = v
                            .items
                            .iter()
                            .find(|i| i.id == id)
                            .map(|i| !i.favorite);
                        v.active_account_id().map(|a| (a.to_owned(), fav))
                    } else {
                        None
                    }
                };
                if let Some((account, Some(favorite))) = v2_info {
                    VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::Favorite {
                            id: id.clone(),
                            favorite,
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    let updated = v.items.iter().find(|i| i.id == id).map(redact_reprompt_item);
                    return Ok(json!({ "item": updated, "snapshot": snapshot_json(&v) }));
                }
            }
            let mut v = vault.lock().await;
            let updated = v.toggle_favorite(&id).await.map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(json!({ "item": redact_reprompt_item(&updated), "snapshot": snapshot_json(&v) }))
        }

        "delete_item" => {
            let id = params["id"].as_str().unwrap_or("").to_owned();
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::Trash { id, deleted: true },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(snapshot_json(&v));
                }
            }
            let mut v = vault.lock().await;
            v.delete_item(&id).await.map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }

        "restore_item" => {
            let id = params["id"].as_str().unwrap_or("").to_owned();
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::Trash { id, deleted: false },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(snapshot_json(&v));
                }
            }
            let mut v = vault.lock().await;
            v.restore_item(&id).await.map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }

        "permanent_delete_item" => {
            let id = params["id"].as_str().unwrap_or("").to_owned();
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                let resolved_id = v.resolve_item_id(&id);
                let is_trashed = v
                    .trashed_items
                    .iter()
                    .any(|i| i.id == resolved_id && i.deleted_date.is_some());
                if !is_trashed {
                    return Err("只能彻底删除回收站中的项目，请先移入回收站".into());
                }
                require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_info = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id()
                            .map(|a| (a.to_owned(), v.is_org_item(&id)))
                    } else {
                        None
                    }
                };
                if let Some((account, is_org)) = v2_info {
                    if is_org {
                        vault
                            .lock()
                            .await
                            .org_item_action_v2(&id, "permanent_delete", true)
                            .await
                            .map_err(|e| e.to_string())?;
                    } else {
                        VaultService::change_project(
                            &vault,
                            &account,
                            asterwarden_core::ProjectChange::PermanentDelete { id },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(snapshot_json(&v));
                }
            }
            let mut v = vault.lock().await;
            v.permanent_delete_item(&id)
                .await
                .map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }

        "empty_trash" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                #[cfg(feature = "v2-create")]
                if v.is_v2_session() {
                    for id in v.v2_eligible_personal_trash_ids() {
                        require_item_reprompt_authorized(&v, &reprompt_auth, &id)?;
                    }
                } else {
                    for item in &v.trashed_items {
                        if item.reprompt {
                            require_item_reprompt_authorized(&v, &reprompt_auth, &item.id)?;
                        }
                    }
                }
                #[cfg(not(feature = "v2-create"))]
                for item in &v.trashed_items {
                    if item.reprompt {
                        require_item_reprompt_authorized(&v, &reprompt_auth, &item.id)?;
                    }
                }
            }
            #[cfg(feature = "v2-create")]
            {
                let v2_info = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(|acc| {
                            (acc.to_owned(), v.v2_eligible_personal_trash_ids().len())
                        })
                    } else {
                        None
                    }
                };
                if let Some((account, eligible_count)) = v2_info {
                    let deleted = if eligible_count > 0 {
                        VaultService::change_project(
                            &vault,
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
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(json!({ "count": deleted, "snapshot": snapshot_json(&v) }));
                }
            }
            let mut v = vault.lock().await;
            let count = v.empty_trash().map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(json!({ "count": count, "snapshot": snapshot_json(&v) }))
        }

        "create_folder" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let name = params["name"].as_str().unwrap_or("").to_owned();
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    let id = VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::CreateFolder { name },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    let folder = v.folders.iter().find(|f| f.id == id).cloned();
                    return Ok(json!({ "folder": folder, "snapshot": snapshot_json(&v) }));
                }
            }
            let mut v = vault.lock().await;
            let folder = v.create_folder(&name).await.map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            Ok(json!({ "folder": folder, "snapshot": snapshot_json(&v) }))
        }

        "rename_folder" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("").to_owned();
            let name = params["name"].as_str().unwrap_or("").to_owned();
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::RenameFolder { id, name },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    return Ok(snapshot_json(&*vault.lock().await));
                }
            }
            let mut v = vault.lock().await;
            v.rename_folder(&id, &name).await.map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            Ok(snapshot_json(&v))
        }

        "delete_folder" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let id = params["id"].as_str().unwrap_or("").to_owned();
            #[cfg(feature = "v2-create")]
            {
                let v2_acc = {
                    let v = vault.lock().await;
                    if v.is_v2_session() {
                        v.active_account_id().map(str::to_owned)
                    } else {
                        None
                    }
                };
                if let Some(account) = v2_acc {
                    VaultService::change_project(
                        &vault,
                        &account,
                        asterwarden_core::ProjectChange::DeleteFolder { id },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    return Ok(snapshot_json(&*vault.lock().await));
                }
            }
            let mut v = vault.lock().await;
            v.delete_folder(&id).await.map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            Ok(snapshot_json(&v))
        }

        "upload_attachment" => {
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            let file_path = params["filePath"].as_str().unwrap_or("");
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, cipher_id)?;
            }
            let file_path_owned = file_path.to_string();
            let bytes = tokio::task::spawn_blocking(move || -> Result<Zeroizing<Vec<u8>>, String> {
                let meta = std::fs::metadata(&file_path_owned)
                    .map_err(|e| format!("读取附件文件失败: {e}"))?;
                if !meta.is_file() {
                    return Err("附件路径不是有效文件".into());
                }
                if meta.len() > MAX_ATTACHMENT_BYTES {
                    return Err("附件大小超过 100 MB 限制".into());
                }
                let data = std::fs::read(&file_path_owned)
                    .map_err(|e| format!("读取附件文件失败: {e}"))?;
                if data.len() as u64 > MAX_ATTACHMENT_BYTES {
                    return Err("附件大小超过 100 MB 限制".into());
                }
                Ok(Zeroizing::new(data))
            })
            .await
            .map_err(|e| e.to_string())??;
            let file_name = params["fileName"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    std::path::Path::new(file_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("attachment.bin")
                        .to_string()
                });
            let mut v = vault.lock().await;
            let item = v
                .upload_attachment(cipher_id, &file_name, &bytes)
                .await
                .map_err(|e| e.to_string())?;
            reprompt_auth.prune_for_vault(&v);
            Ok(json!({ "item": redact_reprompt_item(&item), "snapshot": snapshot_json(&v) }))
        }

        "download_attachment" => {
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            let attachment_id = params["attachmentId"].as_str().unwrap_or("");
            let save_path = params["savePath"].as_str().unwrap_or("").trim().to_string();
            let (file_name, plain) = {
                let mut v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, cipher_id)?;
                v.download_attachment(cipher_id, attachment_id)
                    .await
                    .map_err(|e| e.to_string())?
            };
            let plain = Zeroizing::new(plain);
            let byte_len = plain.len();
            if !save_path.is_empty() {
                let save_path_clone = save_path.clone();
                tokio::task::spawn_blocking(move || {
                    write_private_file(std::path::Path::new(&save_path_clone), &plain)
                })
                .await
                .map_err(|e| format!("保存解密附件失败: {e}"))?
                .map_err(|e| format!("保存解密附件失败: {e}"))?;
                Ok(json!({ "fileName": file_name, "bytes": byte_len, "savedPath": save_path }))
            } else {
                use base64::Engine;
                let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*plain));
                Ok(json!({ "fileName": file_name, "bytes": byte_len, "dataBase64": b64.as_str() }))
            }
        }

        "delete_attachment" => {
            let cipher_id = params["cipherId"].as_str().unwrap_or("");
            let attachment_id = params["attachmentId"].as_str().unwrap_or("");
            let mut v = vault.lock().await;
            require_unlocked_account(&v, &params, false)?;
            require_item_reprompt_authorized(&v, &reprompt_auth, cipher_id)?;
            v.delete_attachment(cipher_id, attachment_id)
                .await
                .map_err(|e| e.to_string())?;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }

        "generate_totp" => {
            let secret = params["secret"].as_str().unwrap_or("");
            let res = generate_totp(secret).ok_or_else(|| "Invalid TOTP secret".to_string())?;
            Ok(json!({
                "code": res.code,
                "formatted": res.formatted,
                "remainingSeconds": res.remaining_secs,
                "period": res.period,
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
            let mode = match params["mode"].as_str().unwrap_or("password") {
                "passphrase" => GeneratorMode::Passphrase,
                "pin" => GeneratorMode::Pin,
                _ => GeneratorMode::Password,
            };
            let sep = params["separator"]
                .as_str()
                .and_then(|s| s.chars().next())
                .unwrap_or('-');
            let opts = GeneratorOptions {
                mode,
                length: params["length"].as_u64().unwrap_or(14) as usize,
                uppercase: params["uppercase"].as_bool().unwrap_or(true),
                lowercase: params["lowercase"].as_bool().unwrap_or(true),
                numbers: params["numbers"].as_bool().unwrap_or(true),
                symbols: params["symbols"].as_bool().unwrap_or(false),
                min_numbers: params["minNumbers"].as_u64().unwrap_or(1) as usize,
                min_symbols: params["minSymbols"].as_u64().unwrap_or(1) as usize,
                avoid_ambiguous: params["avoidAmbiguous"].as_bool().unwrap_or(false),
                word_count: params["wordCount"].as_u64().unwrap_or(5) as usize,
                separator: sep,
                capitalize: params["capitalize"].as_bool().unwrap_or(false),
                include_number: params["includeNumber"].as_bool().unwrap_or(false),
            };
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

        "generate_ssh_keypair" => {
            let algo = match params["algorithm"].as_str().unwrap_or("ed25519") {
                "rsa4096" => SshKeyAlgorithm::Rsa4096,
                "rsa2048" => SshKeyAlgorithm::Rsa2048,
                _ => SshKeyAlgorithm::Ed25519,
            };
            let kp = tokio::task::spawn_blocking(move || generate_ssh_keypair(algo, "asterwarden"))
                .await
                .map_err(|e| e.to_string())??;
            Ok(json!({
                "privateKey": kp.private_key,
                "publicKey": kp.public_key,
                "fingerprint": kp.key_fingerprint,
            }))
        }

        "generate_crypto_wallet" => {
            let chain_str = params["chain"].as_str().unwrap_or("evm");
            let chain = WalletChain::from_str_loose(chain_str)?;
            let word_count = params["wordCount"].as_u64().unwrap_or(12) as usize;
            let passphrase = Zeroizing::new(params["passphrase"].as_str().unwrap_or("").to_string());
            let existing = params["mnemonic"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_string()));
            let wallet = tokio::task::spawn_blocking(move || {
                if let Some(phrase) = existing {
                    derive_wallet_from_mnemonic(chain, &phrase, &passphrase)
                } else {
                    generate_wallet(chain, word_count, &passphrase)
                }
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok(serde_json::to_value(&wallet).map_err(|e| e.to_string())?)
        }

        "watchtower" => {
            let v = vault.lock().await;
            let non_reprompt: Vec<VaultItem> =
                v.items.iter().filter(|i| !i.reprompt).cloned().collect();
            let report = analyze_vault_with_breaches(&non_reprompt, &HashMap::new());
            Ok(json!({ "report": report }))
        }

        "check_hibp" => {
            let items: Vec<VaultItem> = {
                vault
                    .lock()
                    .await
                    .items
                    .iter()
                    .filter(|i| !i.reprompt)
                    .cloned()
                    .collect()
            };
            let breaches = check_breached_passwords(&items).await?;
            let report = analyze_vault_with_breaches(&items, &breaches);
            Ok(json!({ "report": report }))
        }

        "refresh_sends" => {
            let mut v = vault.lock().await;
            v.refresh_sends().await.map_err(|e| e.to_string())?;
            Ok(snapshot_json(&v))
        }

        "create_text_send" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let send_params = NewTextSendParams {
                name: params["name"].as_str().unwrap_or("").to_string(),
                text: params["text"].as_str().unwrap_or("").to_string(),
                notes: params["notes"].as_str().map(str::to_string),
                hidden: params["hidden"].as_bool().unwrap_or(false),
                deletion_hours: params["deletionHours"].as_i64().unwrap_or(168),
                max_access_count: params["maxAccessCount"].as_u64().map(|n| n as u32),
                password: params["password"].as_str().map(str::to_string),
                hide_email: params["hideEmail"].as_bool().unwrap_or(false),
            };
            let mut v = vault.lock().await;
            let send = v
                .create_text_send(&send_params)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "send": send, "snapshot": snapshot_json(&v) }))
        }

        "create_file_send" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let file_path = params["filePath"].as_str().unwrap_or("");
            let file_path_owned = file_path.to_string();
            let file_bytes = tokio::task::spawn_blocking(move || -> Result<Zeroizing<Vec<u8>>, String> {
                let meta = std::fs::metadata(&file_path_owned)
                    .map_err(|e| format!("读取文件失败: {e}"))?;
                if !meta.is_file() {
                    return Err("文件路径不是有效文件".into());
                }
                if meta.len() > MAX_ATTACHMENT_BYTES {
                    return Err("文件大小超过 100 MB 限制".into());
                }
                let data = std::fs::read(&file_path_owned)
                    .map_err(|e| format!("读取文件失败: {e}"))?;
                if data.len() as u64 > MAX_ATTACHMENT_BYTES {
                    return Err("文件大小超过 100 MB 限制".into());
                }
                Ok(Zeroizing::new(data))
            })
            .await
            .map_err(|e| e.to_string())??;
            let file_name = params["fileName"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    std::path::Path::new(file_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file.bin")
                        .to_string()
                });
            let send_params = NewFileSendParams {
                name: params["name"].as_str().unwrap_or(&file_name).to_string(),
                file_name,
                notes: params["notes"].as_str().map(str::to_string),
                deletion_hours: params["deletionHours"].as_i64().unwrap_or(168),
                max_access_count: params["maxAccessCount"].as_u64().map(|n| n as u32),
                password: params["password"].as_str().map(str::to_string),
                hide_email: params["hideEmail"].as_bool().unwrap_or(false),
            };
            let mut v = vault.lock().await;
            let send = v
                .create_file_send(&send_params, &file_bytes)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "send": send, "snapshot": snapshot_json(&v) }))
        }

        "delete_send" => {
            let id = params["id"].as_str().unwrap_or("");
            let mut v = vault.lock().await;
            require_unlocked_account(&v, &params, false)?;
            v.delete_send(id).await.map_err(|e| e.to_string())?;
            Ok(snapshot_json(&v))
        }

        "match_for_origin" => {
            let web_domain = params["webDomain"].as_str();
            let android_package = params["androidPackage"].as_str();
            let v = vault.lock().await;
            let matched = v.match_items_for_origin(web_domain, android_package);
            let enriched: Vec<Value> = matched
                .into_iter()
                .map(|item| {
                    if item.reprompt {
                        let redacted = redact_reprompt_item(&item);
                        json!({
                            "item": redacted,
                            "totpCode": Value::Null,
                            "totpFormatted": Value::Null,
                            "totpRemaining": Value::Null,
                        })
                    } else {
                        let totp_res = item
                            .login
                            .as_ref()
                            .filter(|l| !l.totp.trim().is_empty())
                            .and_then(|l| generate_totp(&l.totp));
                        json!({
                            "item": item,
                            "totpCode": totp_res.as_ref().map(|r| &r.code),
                            "totpFormatted": totp_res.as_ref().map(|r| &r.formatted),
                            "totpRemaining": totp_res.as_ref().map(|r| r.remaining_secs),
                        })
                    }
                })
                .collect();
            Ok(json!({
                "status": match v.status() {
                    VaultStatus::LoggedOut => "logged_out",
                    VaultStatus::Locked => "locked",
                    VaultStatus::Unlocked => "unlocked",
                },
                "matches": enriched,
            }))
        }

        "export_cxf" => {
            let master_password = Zeroizing::new(
                params["masterPassword"]
                    .as_str()
                    .or_else(|| params["master_password"].as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if master_password.is_empty() {
                return Err("REPROMPT_REQUIRED: Master password required to export vault".into());
            }
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let vault_for_verify = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let v = vault_for_verify.blocking_lock();
                v.verify_master_password(&master_password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            let v = vault.lock().await;
            require_unlocked_account(&v, &params, false)?;
            let email = v
                .account()
                .map(|a| a.email.as_str())
                .unwrap_or("user@asterwarden.local");
            let (content, report) = export_cxf_with_report(&v.items, &v.folders, email);
            let warnings = report.warnings();
            Ok(json!({
                "content": content,
                "count": v.items.len(),
                "lossReport": report,
                "warnings": warnings,
            }))
        }

        "import_cxf" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let content = params["content"].as_str().unwrap_or("");
            let parsed = import_cxf_with_folders(content)?;
            import_folders_and_items_into_vault(&vault, parsed.folders, parsed.items, parsed.warnings).await
        }

        "export_vault" => {
            let master_password = Zeroizing::new(
                params["masterPassword"]
                    .as_str()
                    .or_else(|| params["master_password"].as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if master_password.is_empty() {
                return Err("REPROMPT_REQUIRED: Master password required to export vault".into());
            }
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let vault_for_verify = Arc::clone(&vault);
            tokio::task::spawn_blocking(move || {
                let v = vault_for_verify.blocking_lock();
                v.verify_master_password(&master_password)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

            let format = params["format"].as_str().unwrap_or("json").to_string();
            let password = Zeroizing::new(params["password"].as_str().unwrap_or("").to_string());
            let allow_partial = params["allowPartialExport"].as_bool() == Some(true);
            let (items, folders, email) = {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                if v.partial_decrypt_count > 0 && !allow_partial {
                    return Err("PARTIAL_VAULT_EXPORT_BLOCKED: Some items failed to decrypt; resolve sync/decryption issues before exporting a backup.".into());
                }
                (
                    v.items.clone(),
                    v.folders.clone(),
                    v.account().map(|a| a.email.clone()).unwrap_or_default(),
                )
            };
            tokio::task::spawn_blocking(move || -> Result<Value, String> {
                let mut loss_report = Value::Null;
                let mut warnings: Vec<String> = Vec::new();
                let (content, is_base64, exported_count, skipped_count) = match format.as_str() {
                    "csv" => (
                        export_bitwarden_csv(&items, &folders),
                        false,
                        items.len(),
                        0,
                    ),
                    "1pux" => (
                        export_1password_1pux_base64(&items, &folders, &email),
                        true,
                        items.len(),
                        0,
                    ),
                    "1password_csv" => (export_1password_csv(&items), false, items.len(), 0),
                    "chrome_csv" => {
                        let (csv, exported, skipped) = export_chrome_csv_with_stats(&items);
                        (csv, false, exported, skipped)
                    }
                    "encrypted_json" => (
                        export_bitwarden_encrypted_json(&items, &folders, &password)?,
                        false,
                        items.len(),
                        0,
                    ),
                    "cxf" => {
                        let (cxf_json, report) = export_cxf_with_report(&items, &folders, &email);
                        warnings = report.warnings();
                        loss_report = serde_json::to_value(&report).unwrap_or(Value::Null);
                        (cxf_json, false, items.len(), 0)
                    }
                    _ => (
                        export_bitwarden_json(&items, &folders),
                        false,
                        items.len(),
                        0,
                    ),
                };
                let mut resp = json!({
                    "content": content,
                    "count": exported_count,
                    "skippedCount": skipped_count,
                    "isBase64": is_base64,
                });
                if !loss_report.is_null() {
                    resp["lossReport"] = loss_report;
                }
                if !warnings.is_empty() {
                    resp["warnings"] = json!(warnings);
                }
                Ok(resp)
            })
            .await
            .map_err(|e| e.to_string())?
        }

        "share_item_to_org" => {
            let item_id = params["itemId"].as_str().unwrap_or("");
            let org_id = params["organizationId"].as_str().unwrap_or("");
            let col_ids: Vec<String> =
                serde_json::from_value(params["collectionIds"].clone()).unwrap_or_default();
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, item_id)?;
            }
            #[cfg(feature = "v2-preview")]
            {
                if vault.lock().await.is_v2_session() {
                    let updated = vault
                        .lock()
                        .await
                        .share_item_to_org_v2(item_id, org_id, col_ids)
                        .await
                        .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(json!({ "item": redact_reprompt_item(&updated), "snapshot": snapshot_json(&v) }));
                }
            }
            let mut v = vault.lock().await;
            let updated = v
                .share_item_to_org(item_id, org_id, col_ids)
                .map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(json!({ "item": redact_reprompt_item(&updated), "snapshot": snapshot_json(&v) }))
        }

        "update_item_collections" => {
            let item_id = params["itemId"].as_str().unwrap_or("");
            let col_ids: Vec<String> =
                serde_json::from_value(params["collectionIds"].clone()).unwrap_or_default();
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
                require_item_reprompt_authorized(&v, &reprompt_auth, item_id)?;
            }
            #[cfg(feature = "v2-preview")]
            {
                if vault.lock().await.is_v2_session() {
                    vault
                        .lock()
                        .await
                        .update_item_collections_v2(item_id, col_ids)
                        .await
                        .map_err(|e| e.to_string())?;
                    let v = vault.lock().await;
                    reprompt_auth.prune_for_vault(&v);
                    return Ok(snapshot_json(&v));
                }
            }
            let mut v = vault.lock().await;
            v.update_item_collections(item_id, col_ids)
                .map_err(|e| e.to_string())?;
            let _ = v.flush_pending_ops().await;
            reprompt_auth.prune_for_vault(&v);
            Ok(snapshot_json(&v))
        }

        "import_vault" => {
            {
                let v = vault.lock().await;
                require_unlocked_account(&v, &params, false)?;
            }
            let content = params["content"].as_str().unwrap_or("");
            let password = params["password"].as_str();
            let (import_folders, items, warnings) = match detect_import_format(content) {
                DetectedImportFormat::Cxf => {
                    let parsed = import_cxf_with_folders(content)?;
                    (parsed.folders, parsed.items, parsed.warnings)
                }
                DetectedImportFormat::BitwardenJson => {
                    let parsed = parse_bitwarden_any_json_import_full(content, password)?;
                    (parsed.folders, parsed.items, Vec::new())
                }
                DetectedImportFormat::Other => {
                    let parsed = parse_bitwarden_any_json_import_full(content, password)?;
                    (parsed.folders, parsed.items, Vec::new())
                }
            };
            import_folders_and_items_into_vault(&vault, import_folders, items, warnings).await
        }

        "verify_persisted_passkey" => {
            let item_id = params["itemId"]
                .as_str()
                .or_else(|| params["item_id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let credential_id = params["credentialId"]
                .as_str()
                .or_else(|| params["credential_id"].as_str())
                .unwrap_or("")
                .trim();
            let v = vault.lock().await;
            let check = v
                .verify_persisted_passkey(item_id, credential_id)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(check).map_err(|e| e.to_string())
        }

        "inspect_unconfirmed_create" => {
            let seq = params["seq"].as_i64().ok_or("Missing seq")?;
            let result = VaultService::inspect_unconfirmed_create_shared(&vault, seq)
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
            let mut v = vault.lock().await;
            let account_id = require_unlocked_account(&v, &params, false)?;
            v.resolve_unconfirmed_pending_op(
                &account_id,
                seq,
                discard,
                matched_remote_id,
                matched_remote_revision,
                expected_attempts,
                expected_decision_token,
            )
            .map_err(|e| e.to_string())?;
            let active_unlocked = v.active_account_id() == Some(account_id.as_str())
                && v.status() == VaultStatus::Unlocked
                && v.account().is_some_and(|a| !a.is_demo);
            if active_unlocked {
                if !discard || v.sync_status().pending_count > 0 {
                    let _ = v.flush_pending_ops().await;
                } else if discard {
                    let _ = v.sync().await;
                }
            }
            Ok(json!({ "ok": true, "snapshot": snapshot_json(&v) }))
        }

        "clear_unconfirmed_writes" => {
            let v = vault.lock().await;
            let account_id = require_unlocked_account(&v, &params, false)?;
            clear_unconfirmed_writes(&account_id).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "snapshot": snapshot_json(&v) }))
        }

        "notify_backgrounded" => {
            let mins = params["autoLockMinutes"].as_i64().unwrap_or(15) as i32;
            if let Some(rt) = RUNTIME.get() {
                let locked_now = {
                    let mut v = rt.vault.lock().await;
                    let mut al = rt.auto_lock.lock().unwrap_or_else(|e| e.into_inner());
                    al.auto_lock_minutes = mins;
                    al.backgrounded_at = Some(BootTimestamp::now());
                    if mins == 0 {
                        enforce_auto_lock_locked(&mut v, &mut al, &rt.reprompt_auth)
                    } else {
                        false
                    }
                };
                if locked_now {
                    stop_mobile_realtime(rt).await;
                }
            }
            Ok(snapshot_json(&*vault.lock().await))
        }

        "notify_foregrounded" => {
            let mins = params["autoLockMinutes"].as_i64().unwrap_or(15) as i32;
            if let Some(rt) = RUNTIME.get() {
                let locked_now = {
                    let mut v = rt.vault.lock().await;
                    let mut al = rt.auto_lock.lock().unwrap_or_else(|e| e.into_inner());
                    handle_foregrounded_locked_at(
                        &mut v,
                        &mut al,
                        &rt.reprompt_auth,
                        mins,
                        BootTimestamp::now(),
                    )
                };
                if locked_now {
                    stop_mobile_realtime(rt).await;
                }
            }
            Ok(snapshot_json(&*vault.lock().await))
        }

        "set_auto_lock_minutes" => {
            let mins = params["autoLockMinutes"].as_i64().unwrap_or(15) as i32;
            if let Some(rt) = RUNTIME.get() {
                let mut al = rt.auto_lock.lock().unwrap_or_else(|e| e.into_inner());
                al.auto_lock_minutes = mins;
            }
            Ok(json!({ "ok": true }))
        }

        "enforce_auto_lock" => {
            if let Some(rt) = RUNTIME.get() {
                enforce_auto_lock(rt).await;
            }
            Ok(snapshot_json(&*vault.lock().await))
        }

        "get_setting" => {
            let key = params["key"].as_str().unwrap_or("");
            let val = get_app_setting(key);
            let parsed = val
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .unwrap_or(Value::Null);
            Ok(json!({ "value": parsed }))
        }

        "set_setting" => {
            let key = params["key"].as_str().unwrap_or("");
            let unlocked = vault.lock().await.status() == VaultStatus::Unlocked;
            if !unlocked && !SAFE_LOCKED_SETTINGS.contains(&key) {
                return Err("Vault is locked: cannot modify security setting while locked".into());
            }
            let val_str =
                serde_json::to_string(&params["value"]).unwrap_or_else(|_| "null".into());
            set_app_setting(key, &val_str).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true }))
        }

        other => Err(format!("Unknown mobile RPC method: {other}")),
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

pub fn verify_persisted_passkey(
    item_id: Option<&str>,
    credential_id: &str,
) -> Result<String, String> {
    let rt = init_runtime(None)?;
    let vault = rt.vault.clone();
    rt.rt.block_on(async {
        enforce_auto_lock(rt).await;
        let v = vault.lock().await;
        let res = v
            .verify_persisted_passkey(item_id, credential_id)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&res).map_err(|e| e.to_string())
    })
}

pub fn inspect_unconfirmed_create(seq: i64) -> Result<String, String> {
    let rt = init_runtime(None)?;
    let vault = rt.vault.clone();
    rt.rt.block_on(async {
        enforce_auto_lock(rt).await;
        let res = VaultService::inspect_unconfirmed_create_shared(&vault, seq)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&res).map_err(|e| e.to_string())
    })
}

pub fn invoke_json(method: &str, params_json: &str) -> String {
    let rt = match init_runtime(None) {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "error": e }).to_string(),
    };
    let params: Value = serde_json::from_str(params_json).unwrap_or_else(|_| json!({}));
    let vault = rt.vault.clone();
    let reprompt_auth = rt.reprompt_auth.clone();
    match rt.rt.block_on(async {
        if !matches!(
            method,
            "notify_backgrounded" | "notify_foregrounded" | "set_auto_lock_minutes"
        ) {
            enforce_auto_lock(rt).await;
        }
        dispatch_async(vault, reprompt_auth, method, params).await
    }) {
        Ok(data) => json!({ "ok": true, "data": data }).to_string(),
        Err(error) => json!({ "ok": false, "error": error }).to_string(),
    }
}

// --- C-ABI Exports (Ready for iOS Swift & Universal FFI) ---

fn ffi_invoke_guarded<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> String,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(out) => CString::new(out)
            .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"NUL byte"}"#).unwrap())
            .into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"Internal FFI panic"}"#)
            .expect("static panic json has no NUL")
            .into_raw(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn aw_mobile_init(data_dir_ptr: *const c_char) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir = if data_dir_ptr.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(data_dir_ptr) }
                .to_str()
                .ok()
                .map(str::to_string)
        };
        if init_runtime(dir).is_ok() { 0 } else { -1 }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn aw_mobile_invoke(
    method_ptr: *const c_char,
    params_ptr: *const c_char,
) -> *mut c_char {
    ffi_invoke_guarded(|| {
        let method = if method_ptr.is_null() {
            ""
        } else {
            unsafe { CStr::from_ptr(method_ptr) }
                .to_str()
                .unwrap_or("")
        };
        let params = if params_ptr.is_null() {
            "{}"
        } else {
            unsafe { CStr::from_ptr(params_ptr) }
                .to_str()
                .unwrap_or("{}")
        };
        invoke_json(method, params)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn aw_mobile_free(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() {
            let cstr = unsafe { CString::from_raw(ptr) };
            let mut bytes = cstr.into_bytes_with_nul();
            bytes.zeroize();
        }
    }));
}

// --- Android JNI Entrypoints (`dev.asterwarden.android.core.NativeBridge`) ---

#[cfg(target_os = "android")]
mod android_jni {
    use super::{
        enforce_auto_lock_snapshot, init_runtime, invoke_json, notify_backgrounded,
        notify_foregrounded, set_auto_lock_minutes,
    };
    use jni::objects::{JClass, JString};
    use jni::sys::{jint, jstring};
    use jni::JNIEnv;

    fn read_jstring(env: &mut JNIEnv, s: &JString) -> Option<String> {
        if s.is_null() {
            return None;
        }
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return None;
        }
        match env.get_string(s) {
            Ok(jstr) => Some(jstr.into()),
            Err(_) => {
                let _ = env.exception_clear();
                None
            }
        }
    }

    fn return_jstring(env: &mut JNIEnv, val: &str) -> jstring {
        if env.exception_check().unwrap_or(true) {
            return std::ptr::null_mut();
        }
        env.new_string(val)
            .map(|s| s.into_raw())
            .unwrap_or_else(|_| {
                let _ = env.exception_clear();
                std::ptr::null_mut()
            })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_asterwarden_android_core_NativeBridge_nativeInit(
        mut env: JNIEnv,
        _class: JClass,
        data_dir: JString,
    ) -> jstring {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = read_jstring(&mut env, &data_dir).unwrap_or_default();
            let res = match init_runtime(Some(dir)) {
                Ok(_) => r#"{"ok":true}"#.to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
            };
            return_jstring(&mut env, &res)
        }))
        .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_asterwarden_android_core_NativeBridge_nativeInvoke(
        mut env: JNIEnv,
        _class: JClass,
        method: JString,
        params_json: JString,
    ) -> jstring {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(method_s) = read_jstring(&mut env, &method) else {
                return return_jstring(
                    &mut env,
                    r#"{"ok":false,"error":"Invalid method string"}"#,
                );
            };
            let params_s = read_jstring(&mut env, &params_json).unwrap_or_else(|| "{}".into());
            let out = invoke_json(&method_s, &params_s);
            return_jstring(&mut env, &out)
        }))
        .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_asterwarden_android_core_NativeBridge_nativeNotifyBackgrounded(
        mut env: JNIEnv,
        _class: JClass,
        auto_lock_minutes: jint,
    ) -> jstring {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let out = notify_backgrounded(auto_lock_minutes);
            return_jstring(&mut env, &out)
        }))
        .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_asterwarden_android_core_NativeBridge_nativeNotifyForegrounded(
        mut env: JNIEnv,
        _class: JClass,
        auto_lock_minutes: jint,
    ) -> jstring {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let out = notify_foregrounded(auto_lock_minutes);
            return_jstring(&mut env, &out)
        }))
        .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_asterwarden_android_core_NativeBridge_nativeSetAutoLockMinutes(
        _env: JNIEnv,
        _class: JClass,
        auto_lock_minutes: jint,
    ) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            set_auto_lock_minutes(auto_lock_minutes);
        }));
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_asterwarden_android_core_NativeBridge_nativeEnforceAutoLock(
        mut env: JNIEnv,
        _class: JClass,
    ) -> jstring {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let out = enforce_auto_lock_snapshot();
            return_jstring(&mut env, &out)
        }))
        .unwrap_or(std::ptr::null_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static DATA_DIR_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn monotonic_auto_lock_enforces_immediate_and_expired_timeouts() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aw-ffi-autolock-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        assert_eq!(vault.status(), VaultStatus::Unlocked);

        let reprompt_auth = RepromptAuthStore::default();
        let bg = BootTimestamp::now();
        // -1 (unlimited) never locks even after 8 hours
        let mut state = AutoLockState {
            auto_lock_minutes: -1,
            backgrounded_at: Some(bg),
        };
        assert!(!enforce_auto_lock_locked_at(
            &mut vault,
            &mut state,
            &reprompt_auth,
            bg.advance(std::time::Duration::from_secs(8 * 3600)),
        ));
        assert_eq!(vault.status(), VaultStatus::Unlocked);

        // 0 (immediate) locks right away
        state.auto_lock_minutes = 0;
        state.backgrounded_at = Some(BootTimestamp::now());
        assert!(enforce_auto_lock_locked(&mut vault, &mut state, &reprompt_auth));
        assert_eq!(vault.status(), VaultStatus::Locked);
        assert!(state.backgrounded_at.is_none());

        // Re-unlock and simulate 8 hours of device sleep exceeding 1-min timeout
        vault.unlock(asterwarden_core::store::DEMO_PASSWORD).unwrap();
        assert_eq!(vault.status(), VaultStatus::Unlocked);
        let sleep_bg = BootTimestamp::now();
        state.auto_lock_minutes = 1;
        state.backgrounded_at = Some(sleep_bg);
        let after_sleep = sleep_bg.advance(std::time::Duration::from_secs(8 * 3600));
        assert!(enforce_auto_lock_locked_at(
            &mut vault,
            &mut state,
            &reprompt_auth,
            after_sleep,
        ));
        assert_eq!(vault.status(), VaultStatus::Locked);

        // Foregrounding with new autoLockMinutes = -1 AFTER expiration must STILL lock using prior policy
        vault.unlock(asterwarden_core::store::DEMO_PASSWORD).unwrap();
        assert_eq!(vault.status(), VaultStatus::Unlocked);
        let fg_bg = BootTimestamp::now();
        state.auto_lock_minutes = 1;
        state.backgrounded_at = Some(fg_bg);
        let fg_now = fg_bg.advance(std::time::Duration::from_secs(120));
        assert!(handle_foregrounded_locked_at(
            &mut vault,
            &mut state,
            &reprompt_auth,
            -1,
            fg_now,
        ));
        assert_eq!(vault.status(), VaultStatus::Locked);
        assert_eq!(state.auto_lock_minutes, -1);
        assert!(state.backgrounded_at.is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ffi_catch_unwind_and_free_handle_panics_and_zeroize() {
        let panicked_ptr = ffi_invoke_guarded(|| panic!("simulated ffi panic"));
        assert!(!panicked_ptr.is_null());
        let msg = unsafe { CStr::from_ptr(panicked_ptr) }.to_str().unwrap().to_owned();
        assert_eq!(msg, r#"{"ok":false,"error":"Internal FFI panic"}"#);
        aw_mobile_free(panicked_ptr);
        aw_mobile_free(std::ptr::null_mut());
    }

    #[test]
    fn mobile_ffi_pin_lockout_and_passphrase_strength() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("aw-ffi-h08-h09-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();
            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            // H09: passphrase default wordCount == 5 and ~65 bits
            let generated = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "generate_secret",
                json!({ "mode": "passphrase" }),
            )
            .await
            .unwrap();
            let secret = generated["secret"].as_str().unwrap();
            assert_eq!(secret.split('-').count(), 5);
            let bits = generated["bits"].as_u64().unwrap();
            assert!((60..=70).contains(&bits), "expected ~65 bits, got {bits}");

            // H08: enable_pin, lock, reject disable_pin when locked, 5 failures -> PIN_WIPED:
            dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "enable_pin",
                json!({ "pin": "123456" }),
            )
            .await
            .unwrap();
            dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "lock",
                json!({}),
            )
            .await
            .unwrap();
            assert!(dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "disable_pin",
                json!({}),
            )
            .await
            .is_err());

            for _ in 1..=4 {
                assert!(dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "unlock_pin",
                    json!({ "pin": "999999" }),
                )
                .await
                .is_err());
            }
            let wiped = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "unlock_pin",
                json!({ "pin": "999999" }),
            )
            .await
            .unwrap_err();
            assert!(wiped.contains("PIN_WIPED:"), "got: {wiped}");
        });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn verify_persisted_passkey_reads_from_disk_via_ffi_dispatch() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "aw-ffi-passkey-{}-{nanos}",
            std::process::id(),
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();
            let mut draft = svc
                .items
                .iter()
                .find(|i| i.login.is_some())
                .unwrap()
                .clone();
            draft.id.clear();
            draft.revision_date = None;
            draft.local_version = None;
            draft.name = "FFI Passkey Item".into();
            if let Some(l) = draft.login.as_mut() {
                l.has_passkey = true;
                l.fido2_credentials_modified = true;
                l.fido2_credentials = vec![asterwarden_core::DecryptedFido2Credential {
                    credential_id: "ffi-cred-123".into(),
                    key_type: "public-key".into(),
                    key_algorithm: "ECDSA".into(),
                    key_curve: "P-256".into(),
                    key_value: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFFI".into(),
                    rp_id: "ffi.example.test".into(),
                    user_handle: "dXNlcg==".into(),
                    user_name: "alice@ffi.test".into(),
                    counter: "0".into(),
                    rp_name: "FFI Example".into(),
                    user_display_name: "Alice".into(),
                    discoverable: "true".into(),
                    creation_date: "2026-06-01T00:00:00Z".into(),
                }];
            }
            let saved = svc.save_item_optimistic(draft).unwrap();
            // Clear in-memory items to ensure FFI dispatch verifies directly from encrypted SQLite
            svc.items.clear();
            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            let ok_res = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "verify_persisted_passkey",
                json!({ "itemId": saved.id, "credentialId": "ffi-cred-123" }),
            )
            .await
            .unwrap();
            assert_eq!(ok_res["persisted"], true);
            assert_eq!(ok_res["itemId"], saved.id);

            let miss_res = dispatch_async(
                shared,
                reprompt_auth,
                "verify_persisted_passkey",
                json!({ "itemId": saved.id, "credentialId": "missing-cred" }),
            )
            .await
            .unwrap();
            assert_eq!(miss_res["persisted"], false);
            assert!(miss_res["itemId"].is_null());
        });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reprompt_redaction_authorization_and_invalidation() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "aw-ffi-reprompt-{}-{nanos}",
            std::process::id(),
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();

            // Create a reprompt-protected SecureNote (with template marker + custom field) and a reprompt Login
            let note = svc
                .save_item_optimistic(VaultItem {
                    id: String::new(),
                    organization_id: None,
                    folder_id: None,
                    collection_ids: vec![],
                    cipher_type: asterwarden_core::CipherType::SecureNote,
                    name: "Protected Note".into(),
                    notes: "TOP_SECRET_NOTE_BODY".into(),
                    favorite: false,
                    reprompt: true,
                    login: None,
                    card: None,
                    identity: None,
                    ssh_key: None,
                    fields: vec![
                        asterwarden_core::DecryptedField {
                            name: "aw:template".into(),
                            value: "crypto_wallet".into(),
                            hidden: false,
                            field_type: 0,
                            linked_id: None,
                        },
                        asterwarden_core::DecryptedField {
                            name: "Seed Phrase".into(),
                            value: "abandon ability able about".into(),
                            hidden: true,
                            field_type: 1,
                            linked_id: None,
                        },
                        asterwarden_core::DecryptedField {
                            name: "Address".into(),
                            value: "0xSECRETWALLETADDR".into(),
                            hidden: false,
                            field_type: 0,
                            linked_id: None,
                        },
                    ],
                    password_history: vec![],
                    attachments: vec![],
                    creation_date: None,
                    revision_date: Some("2026-06-01T00:00:00Z".into()),
                    deleted_date: None,
                    archived_date: None,
                    local_version: None,
                })
                .unwrap();

            let login_item = svc
                .save_item_optimistic(VaultItem {
                    id: String::new(),
                    organization_id: None,
                    folder_id: None,
                    collection_ids: vec![],
                    cipher_type: asterwarden_core::CipherType::Login,
                    name: "Protected Bank".into(),
                    notes: "BANK_PIN_9999".into(),
                    favorite: false,
                    reprompt: true,
                    login: Some(asterwarden_core::DecryptedLogin {
                        username: "alice@bank.test".into(),
                        password: "SUPER_SECRET_PASSWORD".into(),
                        totp: "MZXW6YTBOI777777".into(),
                        uris: vec!["https://bank.test".into()],
                        uri_items: vec![asterwarden_core::DecryptedUri {
                            uri: "https://bank.test".into(),
                            match_type: None,
                        }],
                        has_passkey: true,
                        password_revision_date: None,
                        fido2_credentials: vec![asterwarden_core::DecryptedFido2Credential {
                            credential_id: "pk-1".into(),
                            key_type: "public-key".into(),
                            key_algorithm: "ECDSA".into(),
                            key_curve: "P-256".into(),
                            key_value: "PRIVATE_KEY_MATERIAL".into(),
                            rp_id: "bank.test".into(),
                            user_handle: "dXNlcg==".into(),
                            user_name: "alice@bank.test".into(),
                            counter: "0".into(),
                            rp_name: "Bank".into(),
                            user_display_name: "Alice".into(),
                            discoverable: "true".into(),
                            creation_date: "2026-06-01T00:00:00Z".into(),
                        }],
                        fido2_credentials_modified: false,
                    }),
                    card: None,
                    identity: None,
                    ssh_key: None,
                    fields: vec![],
                    password_history: vec![asterwarden_core::DecryptedPasswordHistory {
                        password: "OLD_SECRET_PASSWORD".into(),
                        last_used_date: "2025-01-01T00:00:00Z".into(),
                    }],
                    attachments: vec![],
                    creation_date: None,
                    revision_date: Some("2026-06-01T00:00:00Z".into()),
                    deleted_date: None,
                    archived_date: None,
                    local_version: None,
                })
                .unwrap();

            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            // 1. Snapshot redacts sensitive fields of reprompt items
            let snap = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "get_snapshot",
                json!({}),
            )
            .await
            .unwrap();
            let snap_str = snap.to_string();
            assert!(!snap_str.contains("TOP_SECRET_NOTE_BODY"));
            assert!(!snap_str.contains("abandon ability able about"));
            assert!(!snap_str.contains("0xSECRETWALLETADDR"));
            assert!(!snap_str.contains("SUPER_SECRET_PASSWORD"));
            assert!(!snap_str.contains("MZXW6YTBOI777777"));
            assert!(!snap_str.contains("PRIVATE_KEY_MATERIAL"));
            assert!(!snap_str.contains("OLD_SECRET_PASSWORD"));
            // ENG-M07: username and URIs MUST also be redacted for reprompt items
            assert!(!snap_str.contains("alice@bank.test"));
            assert!(!snap_str.contains("bank.test"));
            assert!(snap_str.contains("crypto_wallet"));

            // 1b. match_for_origin redacts password/totp for reprompt logins
            let match_res = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "match_for_origin",
                json!({ "webDomain": "bank.test" }),
            )
            .await
            .unwrap();
            assert!(!match_res.to_string().contains("SUPER_SECRET_PASSWORD"));
            assert!(!match_res.to_string().contains("MZXW6YTBOI777777"));
            assert!(match_res["matches"][0]["totpCode"].is_null());

            // 2. Unauthorized get_authorized_item and save_item are rejected
            let unauth_get = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "get_authorized_item",
                json!({ "itemId": note.id }),
            )
            .await;
            assert!(unauth_get.unwrap_err().contains("REPROMPT_REQUIRED"));

            let mut edited_note = note.clone();
            edited_note.notes = "TAMPERED".into();
            let unauth_save = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "save_item",
                json!({ "item": edited_note, "deferSync": true }),
            )
            .await;
            assert!(unauth_save.unwrap_err().contains("REPROMPT_REQUIRED"));

            // 3. Wrong master password is rejected and does NOT authorize
            let wrong_pw = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "authorize_item_reprompt",
                json!({ "itemId": note.id, "masterPassword": "definitely-wrong-password" }),
            )
            .await;
            assert!(wrong_pw.is_err());
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "get_authorized_item",
                    json!({ "itemId": note.id }),
                )
                .await
                .is_err()
            );

            // 4. Correct master password returns full unredacted item and authorizes session
            let auth_ok = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "authorize_item_reprompt",
                json!({
                    "itemId": note.id,
                    "masterPassword": asterwarden_core::store::DEMO_PASSWORD,
                }),
            )
            .await
            .unwrap();
            assert_eq!(auth_ok["item"]["notes"], "TOP_SECRET_NOTE_BODY");
            assert_eq!(auth_ok["item"]["fields"][1]["value"], "abandon ability able about");

            let fetched = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "get_authorized_item",
                json!({ "itemId": note.id }),
            )
            .await
            .unwrap();
            assert_eq!(fetched["item"]["notes"], "TOP_SECRET_NOTE_BODY");

            // 5. Revision change invalidates authorization immediately
            {
                let mut svc = shared.lock().await;
                svc.items
                    .iter_mut()
                    .find(|i| i.id == note.id)
                    .unwrap()
                    .revision_date = Some("2026-06-02T00:00:00Z".into());
            }
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "get_authorized_item",
                    json!({ "itemId": note.id }),
                )
                .await
                .unwrap_err()
                .contains("REPROMPT_REQUIRED")
            );

            // Re-authorize login_item, then lock -> unlock: authorization MUST be cleared!
            let auth_login = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "authorize_item_reprompt",
                json!({
                    "itemId": login_item.id,
                    "masterPassword": asterwarden_core::store::DEMO_PASSWORD,
                }),
            )
            .await
            .unwrap();
            assert_eq!(auth_login["item"]["login"]["password"], "SUPER_SECRET_PASSWORD");
            assert_eq!(auth_login["item"]["login"]["totp"], "MZXW6YTBOI777777");

            dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "lock",
                json!({}),
            )
            .await
            .unwrap();
            dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "unlock",
                json!({ "password": asterwarden_core::store::DEMO_PASSWORD }),
            )
            .await
            .unwrap();
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "get_authorized_item",
                    json!({ "itemId": login_item.id }),
                )
                .await
                .unwrap_err()
                .contains("REPROMPT_REQUIRED")
            );

            // 6. Account switch / account_id mismatch invalidates authorization
            dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "authorize_item_reprompt",
                json!({
                    "itemId": login_item.id,
                    "masterPassword": asterwarden_core::store::DEMO_PASSWORD,
                }),
            )
            .await
            .unwrap();
            // Simulate account switch error or success clearing auth
            let _ = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "switch_account",
                json!({ "accountId": "nonexistent-other-account" }),
            )
            .await;
            assert!(
                dispatch_async(
                    shared,
                    reprompt_auth,
                    "get_authorized_item",
                    json!({ "itemId": login_item.id }),
                )
                .await
                .unwrap_err()
                .contains("REPROMPT_REQUIRED")
            );
        });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn structured_import_detects_cxf_and_bitwarden_json_and_preserves_cxf_folders() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "aw-ffi-cxf-import-{}-{nanos}",
            std::process::id(),
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        // Bitwarden JSON whose note happens to mention "accounts" and "collections" must NOT be misclassified as CXF!
        let bw_tricky = json!({
            "encrypted": false,
            "folders": [],
            "items": [{
                "type": 2,
                "name": "Tricky Note",
                "notes": "Contains \"accounts\" and \"collections\" strings"
            }]
        })
        .to_string();
        assert!(matches!(
            detect_import_format(&bw_tricky),
            DetectedImportFormat::BitwardenJson
        ));

        let cxf_doc = json!({
            "version": { "major": 1, "minor": 0 },
            "exporter": "Test",
            "timestamp": 1700000000,
            "accounts": [{
                "id": "acc-1",
                "userName": "demo@example.com",
                "email": "demo@example.com",
                "collections": [{ "id": "col-finance", "title": "Finance" }],
                "items": [{
                    "id": "ci-1",
                    "title": "Brokerage",
                    "collectionIds": ["col-finance"],
                    "credentials": [{
                        "type": "basic-auth",
                        "userName": { "value": "trader" },
                        "password": { "value": "Secret123!" }
                    }]
                }]
            }]
        })
        .to_string();
        assert!(matches!(
            detect_import_format(&cxf_doc),
            DetectedImportFormat::Cxf
        ));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();
            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            let res = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "import_vault",
                json!({ "content": cxf_doc }),
            )
            .await
            .unwrap();
            assert_eq!(res["imported"], 1);

            let svc = shared.lock().await;
            let folder = svc
                .folders
                .iter()
                .find(|f| f.name == "Finance")
                .expect("CXF collection folder should be created");
            let item = svc
                .items
                .iter()
                .find(|i| i.name == "Brokerage")
                .expect("CXF item should be imported");
            assert_eq!(item.folder_id.as_deref(), Some(folder.id.as_str()));
        });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reprompt_auth_store_ttl_expires_after_five_minutes() {
        let store = RepromptAuthStore::default();
        let item = VaultItem {
            id: "ttl-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: asterwarden_core::CipherType::Login,
            name: "TTL Test".into(),
            notes: String::new(),
            favorite: false,
            reprompt: true,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: Some("2026-06-01T00:00:00Z".into()),
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };
        let t0 = std::time::Instant::now();
        store.authorize_at("acc-1", &item, t0);
        assert!(store.is_authorized_at("acc-1", &item, t0 + std::time::Duration::from_secs(299)));
        assert!(!store.is_authorized_at("acc-1", &item, t0 + std::time::Duration::from_secs(301)));
    }

    #[test]
    fn unlock_with_key_requires_matching_account_id_and_valid_v1_key() {
        use base64::Engine;
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "aw-ffi-c05-{}-{nanos}",
            std::process::id(),
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();
            let account_id = svc.active_account_id().unwrap().to_string();
            let valid_key_b64 = svc.export_session_user_key_b64().unwrap();
            svc.lock();
            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            // Missing accountId rejected
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "unlock_with_key",
                    json!({ "userKeyB64": valid_key_b64 }),
                )
                .await
                .unwrap_err()
                .contains("accountId")
            );

            // Mismatched accountId rejected
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "unlock_with_key",
                    json!({ "accountId": "wrong-account", "userKeyB64": valid_key_b64 }),
                )
                .await
                .unwrap_err()
                .contains("mismatch")
            );

            // Wrong 64-byte key rejected and stays locked
            let wrong_key_b64 = base64::engine::general_purpose::STANDARD.encode([0x55u8; 64]);
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "unlock_with_key",
                    json!({ "accountId": account_id, "userKeyB64": wrong_key_b64 }),
                )
                .await
                .is_err()
            );
            assert_eq!(shared.lock().await.status(), VaultStatus::Locked);

            // Matching accountId + valid V1 key succeeds
            let snap = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "unlock_with_key",
                json!({ "accountId": account_id, "userKeyB64": valid_key_b64 }),
            )
            .await
            .unwrap();
            assert_eq!(snap["status"], "unlocked");
        });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mobile_ffi_enforces_reprompt_on_trash_export_and_watchtower() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "aw-ffi-h06-{}-{nanos}",
            std::process::id(),
        ));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();
            let rep_active = VaultItem {
                id: String::new(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                cipher_type: asterwarden_core::CipherType::Login,
                name: "Weak Reprompt".into(),
                notes: String::new(),
                favorite: false,
                reprompt: true,
                login: Some(asterwarden_core::DecryptedLogin {
                    username: "u@example.com".into(),
                    password: "123".into(),
                    totp: String::new(),
                    uris: vec!["http://weak.example.com".into()],
                    uri_items: vec![],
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
                deleted_date: None,
                archived_date: None,
                local_version: None,
            };
            let saved_rep = svc.save_item_optimistic(rep_active).unwrap();
            let mut trashed_rep = saved_rep.clone();
            trashed_rep.id = "trashed-rep-1".into();
            trashed_rep.deleted_date = Some("2026-06-02T00:00:00Z".into());
            svc.trashed_items.push(trashed_rep);

            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            // Watchtower excludes reprompt items
            let wt = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "watchtower",
                json!({}),
            )
            .await
            .unwrap();
            let issues = wt["report"]["issues"].as_array().unwrap();
            assert!(!issues.iter().any(|i| i["item_id"] == saved_rep.id));

            // restore_item, permanent_delete_item, empty_trash enforce REPROMPT_REQUIRED
            for (method, params) in [
                ("restore_item", json!({ "id": "trashed-rep-1" })),
                ("permanent_delete_item", json!({ "id": "trashed-rep-1" })),
                ("empty_trash", json!({})),
            ] {
                let err = dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    method,
                    params,
                )
                .await
                .unwrap_err();
                assert!(
                    err.contains("REPROMPT_REQUIRED"),
                    "{method} should require reprompt, got: {err}"
                );
            }

            // export_vault & export_cxf require valid masterPassword
            for method in ["export_vault", "export_cxf"] {
                assert!(
                    dispatch_async(
                        Arc::clone(&shared),
                        Arc::clone(&reprompt_auth),
                        method,
                        json!({ "format": "json" }),
                    )
                    .await
                    .unwrap_err()
                    .contains("REPROMPT_REQUIRED")
                );
                assert!(
                    dispatch_async(
                        Arc::clone(&shared),
                        Arc::clone(&reprompt_auth),
                        method,
                        json!({ "format": "json", "masterPassword": "wrong" }),
                    )
                    .await
                    .is_err()
                );
                let ok = dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    method,
                    json!({
                        "format": "json",
                        "masterPassword": asterwarden_core::store::DEMO_PASSWORD,
                    }),
                )
                .await
                .unwrap();
                assert!(ok["content"].as_str().is_some_and(|s| !s.is_empty()));
            }

            // Post-sync local-* ID mapped through id_changes must still enforce REPROMPT_REQUIRED
            let account_id = shared.lock().await.active_account_id().unwrap().to_string();
            shared
                .lock()
                .await
                .register_id_change_for_test("local-rep-1", &saved_rep.id);
            let mut stale_item = saved_rep.clone();
            stale_item.id = "local-rep-1".into();
            stale_item.notes = "TAMPERED".into();
            let save_err = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "save_item",
                json!({ "item": stale_item, "deferSync": true }),
            )
            .await
            .unwrap_err();
            assert!(
                save_err.contains("REPROMPT_REQUIRED"),
                "post-sync local-* save_item must require reprompt, got: {save_err}"
            );

            let arch_err = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "set_archived",
                json!({ "accountId": account_id, "id": "local-rep-1", "archived": true }),
            )
            .await
            .unwrap_err();
            assert!(
                arch_err.contains("REPROMPT_REQUIRED"),
                "post-sync local-* set_archived must require reprompt, got: {arch_err}"
            );
        });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mobile_ffi_enforces_account_id_size_cap_biometric_mp_init_mismatch_and_private_writes() {
        let _guard = DATA_DIR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("aw-ffi-m2-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        set_data_dir_override(dir.clone());
        let active_dir = asterwarden_core::store::data_dir();
        let _ = std::fs::create_dir_all(&active_dir);

        // ENG-L02: aw_mobile_init rejects mismatched data_dir if runtime already initialized
        let active_c = CString::new(active_dir.to_string_lossy().as_ref()).unwrap();
        assert_eq!(aw_mobile_init(active_c.as_ptr()), 0);
        let mismatch_c = CString::new(
            dir.join("different-dir")
                .to_string_lossy()
                .as_ref(),
        )
        .unwrap();
        assert_eq!(aw_mobile_init(mismatch_c.as_ptr()), -1);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut svc = VaultService::load();
            svc.start_demo().unwrap();
            let item_id = svc.items[0].id.clone();
            let account_id = svc.active_account_id().unwrap().to_string();
            let shared = Arc::new(Mutex::new(svc));
            let reprompt_auth = Arc::new(RepromptAuthStore::default());

            // ENG-M07: export_user_key_for_biometric requires valid masterPassword
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "export_user_key_for_biometric",
                    json!({}),
                )
                .await
                .unwrap_err()
                .contains("REPROMPT_REQUIRED")
            );
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "export_user_key_for_biometric",
                    json!({ "masterPassword": "wrong-password" }),
                )
                .await
                .is_err()
            );
            let bio_ok = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "export_user_key_for_biometric",
                json!({ "masterPassword": asterwarden_core::store::DEMO_PASSWORD }),
            )
            .await
            .unwrap();
            assert!(bio_ok["userKeyB64"].as_str().is_some_and(|s| !s.is_empty()));

            // ENG-M06: >100 MiB rejected via metadata pre-check in upload_attachment and create_file_send
            let big_file = dir.join("huge.bin");
            {
                let f = std::fs::File::create(&big_file).unwrap();
                f.set_len(MAX_ATTACHMENT_BYTES + 1).unwrap();
            }
            let up_err = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "upload_attachment",
                json!({ "cipherId": item_id, "filePath": big_file }),
            )
            .await
            .unwrap_err();
            assert!(up_err.contains("100 MB"), "got: {up_err}");

            let send_err = dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "create_file_send",
                json!({ "filePath": big_file }),
            )
            .await
            .unwrap_err();
            assert!(send_err.contains("100 MB"), "got: {send_err}");
            let _ = std::fs::remove_file(&big_file);

            // ENG-M05: accountId mismatch rejected on clear_unconfirmed_writes & export_vault & v2_project_change
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "clear_unconfirmed_writes",
                    json!({ "accountId": "wrong-account" }),
                )
                .await
                .is_err()
            );
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "export_vault",
                    json!({
                        "accountId": "wrong-account",
                        "masterPassword": asterwarden_core::store::DEMO_PASSWORD,
                    }),
                )
                .await
                .is_err()
            );
            #[cfg(feature = "v2-create")]
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "v2_project_change",
                    json!({
                        "accountId": "wrong-account",
                        "change": { "op": "CreateFolder", "name": "x" },
                    }),
                )
                .await
                .is_err()
            );

            // ENG-M08: write_private_file refuses symlinks & sets 0o600 on Unix
            let priv_path = dir.join("priv.bin");
            write_private_file(&priv_path, b"secret-attachment").unwrap();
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
            let sym_path = dir.join("sym.bin");
            #[cfg(unix)]
            let sym_ok = std::os::unix::fs::symlink(&priv_path, &sym_path).is_ok();
            #[cfg(windows)]
            let sym_ok = std::os::windows::fs::symlink_file(&priv_path, &sym_path).is_ok();
            if sym_ok {
                let err = write_private_file(&sym_path, b"overwrite").unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            }

            // Locked state rejects clear_unconfirmed_writes & sensitive set_setting
            dispatch_async(
                Arc::clone(&shared),
                Arc::clone(&reprompt_auth),
                "lock",
                json!({}),
            )
            .await
            .unwrap();
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "clear_unconfirmed_writes",
                    json!({ "accountId": account_id }),
                )
                .await
                .is_err()
            );
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "set_setting",
                    json!({ "key": "ssh_agent_enabled", "value": true }),
                )
                .await
                .is_err()
            );
            assert!(
                dispatch_async(
                    Arc::clone(&shared),
                    Arc::clone(&reprompt_auth),
                    "set_setting",
                    json!({ "key": "mobile_prefs", "value": { "autoLockMinutes": 5 } }),
                )
                .await
                .is_ok()
            );
        });

        let _ = std::fs::remove_dir_all(dir);
    }
}
