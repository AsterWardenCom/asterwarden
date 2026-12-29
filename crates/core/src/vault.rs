//! Unified Local-First, Multi-Account, Zero-Knowledge VaultService
//! Shared by `asterwarden-engine` (Electron Desktop App), Chrome Native Messaging, and `aw` CLI.
//!
//! Architecture Highlights:
//! - Encrypted SQLite 3 (WAL mode) with seamless migration from legacy `vault.encrypted.json`.
//! - Local-First 0ms Optimistic Writes: Save / Favorite / Delete / Folder / Batch mutations
//!   immediately update RAM + encrypted SQLite and enqueue a durable `pending_ops` record,
//!   while background sync reconciles with Bitwarden / Vaultwarden asynchronously.
//! - Multi-account support, Windows Hello / PIN unlock, Master Password Reprompt verification,
//!   Encrypted Attachments, Text & File Send + Edit Send, Share to Org, Login with Device, API Key.

mod sync;
#[cfg(feature = "v2-preview")]
mod preview;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha1_11::Sha1;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::api::{resolve_endpoints, ApiError, BitwardenClient, LoginOutcome};
use crate::biometric;
use crate::crypto::{
    decrypt_bytes_authenticated, decrypt_user_key, encrypt_bytes, encrypt_string,
    hash_master_password, make_master_key, stretch_master_key, CryptoError, SymmetricKey,
};
use crate::db::{
    account_id_for, count_pending_ops, delete_account, delete_app_setting,
    get_app_setting, load_account_by_id, load_active_account,
    mark_pending_op_error, set_active_account,
    set_app_setting, unwrap_bytes_for_biometric, unwrap_bytes_with_pin, update_account_runtime,
    update_account_sends, update_account_sync_preserve_deltas, upsert_account,
    wrap_bytes_for_biometric, wrap_bytes_with_pin, StoredAccountRecord,
};
use crate::mapper::{
    decrypt_cipher, decrypt_sync_vault, encrypt_cipher_request, DecryptedVaultBundle, KeyRing,
};
use crate::send::{
    decrypt_binary_buffer, decrypt_send, encrypt_binary_buffer, encrypt_new_file_send,
    encrypt_new_text_send, encrypt_update_send, NewFileSendParams, NewTextSendParams,
    UpdateSendParams,
};
use crate::store::{build_encrypted_demo_state, StoredTokens};
use crate::types::{
    AccountMetadata, AccountSummary, AuthChallenge, AuthRequestState, IncomingAuthRequest,
    KdfConfig, PersistedPasskeyCheck, RawCipher, RawFolder, ServerConfig, ServerPreset,
    SyncStatus, VaultCollection, VaultFolder, VaultItem, VaultOrganization, VaultSend,
};
use crate::watchtower::{analyze_vault, WatchtowerReport};

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    #[error("{0}")]
    Api(#[from] ApiError),
    #[error("本地存储读写失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("密码库已锁定，请先解锁")]
    Locked,
    #[error("尚未登录任何账号")]
    LoggedOut,
    #[error("主密码不正确，无法解密本地密钥")]
    WrongMasterPassword,
    #[error("CONFLICT: {0}")]
    Conflict(String),
    #[error("{0}")]
    Custom(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    LoggedOut,
    Locked,
    Unlocked,
}

fn stable_device_id() -> String {
    if let Some(existing) = get_app_setting("install_device_id") {
        let trimmed = existing.trim().trim_matches('"');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let _ = set_app_setting("install_device_id", &id);
    id
}

fn two_factor_remember_key(server: &ServerConfig, email: &str) -> String {
    format!("tf_remember::{}", account_id_for(&email.trim().to_lowercase(), server))
}

fn load_remembered_2fa(server: &ServerConfig, email: &str) -> Option<String> {
    if email.trim().is_empty() {
        return None;
    }
    get_app_setting(&two_factor_remember_key(server, email))
        .and_then(|s| {
            let unquoted = s.trim().trim_matches('"');
            crate::store::unprotect_local_secret(unquoted).ok()
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn save_remembered_2fa(server: &ServerConfig, email: &str, token: &str) {
    let trimmed = token.trim();
    if !email.trim().is_empty() && !trimmed.is_empty() {
        if let Ok(protected) = crate::store::protect_local_secret(trimmed) {
            let _ = set_app_setting(&two_factor_remember_key(server, email), &protected);
        }
    }
}

fn clear_remembered_2fa_internal(server: &ServerConfig, email: &str) {
    if !email.trim().is_empty() {
        delete_app_setting(&two_factor_remember_key(server, email));
    }
}

fn compute_auth_fingerprint_phrase(email: &str, pub_der: &[u8]) -> String {
    crate::crypto::compute_fingerprint_phrase(&email.trim().to_lowercase(), pub_der)
}

pub enum VaultLoginOutcome {
    Unlocked,
    Challenge(AuthChallenge),
}

pub enum DevicePollOutcome {
    Pending,
    Denied,
    Approved,
    Challenge(AuthChallenge),
}

pub struct VaultService {
    api: BitwardenClient,
    active_record: Option<StoredAccountRecord>,
    key_ring: Option<KeyRing>,
    #[cfg(feature = "v2-preview")]
    v2_session: Option<std::sync::Arc<crate::v2::Session>>,
    refresh_mutex: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub items: Vec<VaultItem>,
    pub trashed_items: Vec<VaultItem>,
    pub folders: Vec<VaultFolder>,
    pub organizations: Vec<VaultOrganization>,
    pub collections: Vec<VaultCollection>,
    pub sends: Vec<VaultSend>,
    id_changes: std::collections::HashMap<String, String>,
    cipher_local_versions: std::collections::HashMap<String, u64>,
    session_epoch: u64,
    lock_epoch: u64,
    pending_extension_handoff: Option<(String, u64)>,
    pub sync_in_flight: bool,
    pub realtime_connected: bool,
    pub last_sync_error: Option<String>,
    pub last_revision_date: Option<i64>,
    pub partial_decrypt_count: usize,
    pub decrypt_warnings: Vec<String>,
}

impl VaultService {
    pub fn load() -> Self {
        let active_record = load_active_account();
        Self {
            api: BitwardenClient::new(),
            active_record,
            key_ring: None,
            #[cfg(feature = "v2-preview")]
            v2_session: None,
            refresh_mutex: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            items: Vec::new(),
            trashed_items: Vec::new(),
            folders: Vec::new(),
            organizations: Vec::new(),
            collections: Vec::new(),
            sends: Vec::new(),
            id_changes: Default::default(),
            cipher_local_versions: Default::default(),
            session_epoch: 0,
            lock_epoch: 0,
            pending_extension_handoff: None,
            sync_in_flight: false,
            realtime_connected: false,
            last_sync_error: None,
            last_revision_date: None,
            partial_decrypt_count: 0,
            decrypt_warnings: Vec::new(),
        }
    }

    pub fn status(&self) -> VaultStatus {
        if self
            .active_record
            .as_ref()
            .is_none_or(|r| !r.account.is_demo && r.protected_user_key.is_empty())
        {
            VaultStatus::LoggedOut
        } else if !self.has_unlocked_keys() {
            VaultStatus::Locked
        } else {
            VaultStatus::Unlocked
        }
    }

    fn has_unlocked_keys(&self) -> bool {
        #[cfg(feature = "v2-preview")]
        if self.v2_session.is_some() { return true; }
        self.key_ring.is_some()
    }

    pub fn encryption_version(&self) -> u8 {
        if self.is_v2_session() { 2 } else { 1 }
    }

    pub async fn refresh_server_version(&mut self) -> Option<String> {
        let server = self.active_record.as_ref()?.account.server.clone();
        if self.active_record.as_ref().is_some_and(|r| r.account.is_demo) {
            return None;
        }
        let ver = self.api.fetch_server_version(&server).await?;
        if let Some(rec) = self.active_record.as_mut() {
            if rec.account.server_version.as_deref() != Some(ver.as_str()) {
                rec.account.server_version = Some(ver.clone());
                let _ = update_account_runtime(rec);
            }
        }
        Some(ver)
    }

    pub fn is_v2_session(&self) -> bool {
        self.active_record
            .as_ref()
            .is_some_and(|r| r.encrypted_sync.v2.is_some())
    }

    pub fn is_read_only(&self) -> bool {
        self.is_v2_session() && !cfg!(feature = "v2-create")
    }

    fn require_writable(&self) -> Result<(), VaultError> {
        if self.is_read_only() {
            return Err(VaultError::Custom(
                "This build is read-only for V2 accounts.".into(),
            ));
        }
        Ok(())
    }

    fn require_v1(&self) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.is_v2_session() {
            return Err(VaultError::Custom(
                "V2 只读预览，请在网页保险库中修改。".into(),
            ));
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.session_epoch
    }

    /// Monotonic counter incremented only when the vault actually locks or switches
    /// unlocked session (not on in-place background sync refreshes of the same unlocked account).
    pub fn lock_generation(&self) -> u64 {
        self.lock_epoch
    }

    pub fn account(&self) -> Option<&AccountMetadata> {
        self.active_record.as_ref().map(|r| &r.account)
    }

    pub fn active_account_id(&self) -> Option<&str> {
        self.active_record.as_ref().map(|r| r.id.as_str())
    }

    /// Export the unlocked 64-byte UserKey as base64 strictly for authenticated local
    /// Desktop <-> Chrome Extension Native Messaging biometric unlock handoff.
    pub fn export_session_user_key_b64(&self) -> Option<String> {
        let uk = &self.key_ring.as_ref()?.user_key;
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&uk.enc_key);
        raw[32..].copy_from_slice(&uk.mac_key);
        let b64 = B64.encode(raw);
        raw.zeroize();
        Some(b64)
    }

    /// Desktop <-> Chrome Extension Native Messaging V2 COSE session key handoff (RAM-only).
    pub fn export_session_v2_key_b64(&self) -> Option<String> {
        #[cfg(feature = "v2-preview")]
        {
            let mut raw = self.v2_session.as_ref()?.export_user_key_cose().ok()?;
            let b64 = B64.encode(&raw);
            raw.zeroize();
            return Some(b64);
        }
        #[cfg(not(feature = "v2-preview"))]
        {
            None
        }
    }

    pub fn has_biometric_enabled(&self) -> bool {
        self.active_record
            .as_ref()
            .and_then(|r| r.biometric_wrapped_key.as_ref())
            .is_some()
    }

    pub fn has_pin_enabled(&self) -> bool {
        self.active_record
            .as_ref()
            .and_then(|r| r.pin_wrapped_key.as_ref())
            .is_some()
    }

    pub fn has_premium(&self) -> bool {
        self.active_record.as_ref().is_some_and(|r| {
            r.account.is_demo
                || r.encrypted_sync.profile.premium
                || r.encrypted_sync.profile.premium_from_organization
        })
    }

    pub fn unconfirmed_pending_ops(&self) -> Vec<crate::outbox::UnconfirmedPendingOp> {
        let Some(account_id) = self.active_account_id() else {
            return Vec::new();
        };
        let mut ops = crate::outbox::list_unconfirmed_creates(account_id).unwrap_or_default();
        for op in &mut ops {
            if let Some(tid) = op.target_id.as_deref().filter(|s| !s.is_empty()) {
                op.item_name = if op.op_type == "create_folder" {
                    self.folders
                        .iter()
                        .find(|f| f.id == tid)
                        .map(|f| f.name.clone())
                } else {
                    self.items
                        .iter()
                        .chain(&self.trashed_items)
                        .find(|i| i.id == tid)
                        .map(|i| i.name.clone())
                };
            }
        }
        ops
    }

    pub fn sync_status(&self) -> SyncStatus {
        let pending_count = self
            .active_record
            .as_ref()
            .map(|r| count_pending_ops(&r.id))
            .unwrap_or(0);
        let has_unconfirmed = self
            .active_record
            .as_ref()
            .is_some_and(|r| crate::outbox::has_unconfirmed_creates(&r.id));
        let state = if self.sync_in_flight {
            "syncing"
        } else if has_unconfirmed {
            "needs_attention"
        } else if pending_count > 0 {
            if self.last_sync_error.is_some() {
                "offline"
            } else {
                "pending"
            }
        } else if self.last_sync_error.is_some() {
            "error"
        } else {
            "synced"
        };
        SyncStatus {
            state: state.into(),
            pending_count,
            realtime_connected: self.realtime_connected,
            last_sync: self.active_record.as_ref().and_then(|r| r.account.last_sync),
            last_error: self.last_sync_error.clone(),
        }
    }

    pub fn list_accounts(&self) -> Vec<AccountSummary> {
        let active_id = self.active_account_id().unwrap_or("");
        let count = self.active_record.as_ref().map_or(0, |r| {
            r.encrypted_sync
                .ciphers
                .iter()
                .filter(|c| c.deleted_date.is_none())
                .count()
        });
        crate::db::account_headers(active_id, count)
            .unwrap_or_default()
            .into_iter()
            .map(
                |(id, account, biometric_enabled, pin_enabled, item_count)| {
                    let server_label = if account.is_demo {
                        "本地加密演示库".into()
                    } else {
                        match account.server.preset {
                            ServerPreset::Us => "Bitwarden Cloud (US)".into(),
                            ServerPreset::Eu => "Bitwarden Cloud (EU)".into(),
                            ServerPreset::Custom => account
                                .server
                                .base_url
                                .clone()
                                .unwrap_or_else(|| "自托管".into()),
                        }
                    };
                    AccountSummary {
                        is_active: id == active_id,
                        id: id,
                        email: account.email,
                        name: account.name,
                        server_label,
                        is_demo: account.is_demo,
                        biometric_enabled,
                        pin_enabled,
                        item_count,
                    }
                },
            )
            .collect()
    }

    pub fn switch_account(&mut self, account_id: &str) -> Result<(), VaultError> {
        let target = load_account_by_id(account_id)
            .ok_or_else(|| VaultError::Custom("未找到指定账号".into()))?;
        self.lock();
        set_active_account(account_id)?;
        let mut target = target;
        target.is_active = true;
        self.active_record = Some(target);
        self.last_sync_error = None;
        Ok(())
    }

    fn clear_unlocked_memory(&mut self) {
        self.pending_extension_handoff = None;
        self.id_changes.clear();
        self.cipher_local_versions.clear();
        self.key_ring = None;
        #[cfg(feature = "v2-preview")]
        { self.v2_session = None; }
        for item in &mut self.items {
            item.zeroize_secrets();
        }
        for item in &mut self.trashed_items {
            item.zeroize_secrets();
        }
        for send in &mut self.sends {
            send.zeroize_secrets();
        }
        if let Some(rec) = self.active_record.as_mut() {
            rec.tokens.take();
        }
        self.items.clear();
        self.trashed_items.clear();
        self.folders.clear();
        self.organizations.clear();
        self.collections.clear();
        self.sends.clear();
        self.last_revision_date = None;
        self.partial_decrypt_count = 0;
        self.decrypt_warnings.clear();
    }

    fn reload_tokens_if_missing(&mut self) {
        if let Some(rec) = self.active_record.as_mut() {
            if rec.tokens.is_none() && !rec.account.is_demo && !rec.protected_user_key.is_empty() {
                if let Some(disk_rec) = load_account_by_id(&rec.id) {
                    rec.tokens = disk_rec.tokens;
                }
            }
        }
    }

    fn apply_bundle(&mut self, b: DecryptedVaultBundle) {
        let was_unlocked = self.has_unlocked_keys();
        let preserved_tokens = self.active_record.as_mut().and_then(|r| r.tokens.take());
        self.clear_unlocked_memory();
        if let Some(rec) = self.active_record.as_mut() {
            rec.tokens = preserved_tokens;
        }
        self.session_epoch += 1;
        if !was_unlocked {
            self.lock_epoch += 1;
        }
        let local_versions = self
            .active_account_id()
            .map(crate::db::load_cipher_local_versions)
            .unwrap_or_default();
        self.cipher_local_versions = local_versions;
        self.key_ring = Some(b.ring);
        self.items = b.items;
        self.trashed_items = b.trashed_items;
        for item in self.items.iter_mut().chain(&mut self.trashed_items) {
            let ver = self.cipher_local_versions.get(&item.id).copied().unwrap_or(0);
            item.local_version = Some(ver);
        }
        self.folders = b.folders;
        self.organizations = b.organizations;
        self.collections = b.collections;
        self.sends = b.sends;
    }

    fn web_vault_base(&self) -> String {
        if let Some(r) = &self.active_record {
            if !r.account.is_demo {
                if let Ok(ep) = resolve_endpoints(&r.account.server) {
                    return ep.web_vault;
                }
            }
        }
        "https://vault.bitwarden.com".into()
    }

    pub fn start_demo(&mut self) -> Result<(), VaultError> {
        let (state, user_key) = build_encrypted_demo_state()?;
        let id = account_id_for(&state.account.email, &state.account.server);
        let rec = StoredAccountRecord {
            id,
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: state.tokens,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        upsert_account(&rec)?;
        let bundle =
            decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        self.active_record = Some(rec);
        self.apply_bundle(bundle);
        Ok(())
    }

    pub fn has_remembered_2fa(&self, server: &ServerConfig, email: &str) -> bool {
        load_remembered_2fa(server, email).is_some()
    }

    pub fn clear_remembered_2fa(&self, server: &ServerConfig, email: &str) {
        clear_remembered_2fa_internal(server, email);
    }

    pub fn clear_active_remembered_2fa(&self) -> bool {
        if let Some(rec) = &self.active_record {
            clear_remembered_2fa_internal(&rec.account.server, &rec.account.email);
            true
        } else {
            false
        }
    }

    pub async fn login(
        &mut self,
        server: ServerConfig,
        email: &str,
        master_password: &str,
        two_factor: Option<(u8, &str, bool)>,
        new_device_otp: Option<&str>,
    ) -> Result<VaultLoginOutcome, VaultError> {
        let normalized_email = email.trim().to_lowercase();
        let kdf = self.api.prelogin(&server, &normalized_email).await?;
        let master_key = make_master_key(master_password, &normalized_email, &kdf)?;
        let password_hash = hash_master_password(master_password, &master_key, 1);
        let acc_id = account_id_for(&normalized_email, &server);
        let existing = load_account_by_id(&acc_id);
        let device_id = existing
            .as_ref()
            .map(|e| e.account.device_id.clone())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(stable_device_id);

        let remembered_token = if two_factor.is_none() {
            load_remembered_2fa(&server, &normalized_email)
        } else {
            None
        };
        let used_remembered = remembered_token.is_some();
        let effective_tf: Option<(u8, &str, bool)> = two_factor
            .or_else(|| remembered_token.as_deref().map(|t| (5u8, t, false)));

        match self
            .api
            .login_password(
                &server,
                &normalized_email,
                &password_hash,
                &device_id,
                effective_tf,
                new_device_otp,
            )
            .await?
        {
            LoginOutcome::Challenge(ch) => {
                if used_remembered {
                    // Server rejected/expired our remembered 2FA token — wipe it immediately!
                    clear_remembered_2fa_internal(&server, &normalized_email);
                }
                Ok(VaultLoginOutcome::Challenge(ch))
            }
            LoginOutcome::Success(tok) => {
                let mut sync = self.api.read_snapshot(&server, &tok.access_token, true).await?;
                #[cfg(feature = "v2-preview")]
                if sync.v2.is_some() {
                    return self.login_v2(sync, tok, server, &normalized_email, kdf, device_id, &master_key);
                }
                if existing.as_ref().is_some_and(|r| r.encrypted_sync.v2.is_some()) {
                    return Err(ApiError::Server("invalid_client_version".into()).into());
                }
                if let Some(tf_tok) = tok.two_factor_token.as_deref() {
                    save_remembered_2fa(&server, &normalized_email, tf_tok);
                }
                let stretched = stretch_master_key(&master_key);
                let protected_key = tok.key.unwrap_or_else(|| sync.profile.key.clone());
                let user_key = decrypt_user_key(&protected_key, &stretched)?;

                // Never overwrite the queued local snapshot on re-authentication.
                if let Some(old) = existing.as_ref().filter(|_| count_pending_ops(&acc_id) > 0) {
                    let matches = old.account.user_id == sync.profile.id
                        && old
                            .encrypted_sync
                            .profile
                            .private_key
                            .as_deref()
                            .is_some_and(|wrapped| {
                                wrapped.starts_with("2.")
                                    && decrypt_bytes_authenticated(wrapped, &user_key)
                                        .map(Zeroizing::new)
                                        .is_ok()
                            });
                    if !matches {
                        return Err(VaultError::Custom(
                            "存在未同步修改，无法验证原密钥，已保留本地数据并暂停同步".into(),
                        ));
                    }
                    let profile = sync.profile;
                    sync = old.encrypted_sync.clone();
                    sync.profile = profile;
                }
                let web_base = resolve_endpoints(&server)
                    .map(|e| e.web_vault)
                    .unwrap_or_else(|_| "https://vault.bitwarden.com".into());

                let (biometric_wrapped_key, pin_wrapped_key, pin_salt) = match existing.as_ref() {
                    Some(old) if Self::existing_matches_v1_user_key(old, &user_key, &protected_key) => (
                        old.biometric_wrapped_key.clone(),
                        old.pin_wrapped_key.clone(),
                        old.pin_salt.clone(),
                    ),
                    _ => (None, None, None),
                };

                let bundle = decrypt_sync_vault(&sync, user_key, &web_base);

                let account = AccountMetadata {
                    user_id: sync.profile.id.clone(),
                    email: sync.profile.email.clone(),
                    name: sync.profile.name.clone().unwrap_or_else(|| {
                        normalized_email
                            .split('@')
                            .next()
                            .unwrap_or("User")
                            .into()
                    }),
                    server,
                    is_demo: false,
                    last_sync: Some(Utc::now().timestamp()),
                    kdf,
                    device_id,
                    server_version: existing.as_ref().and_then(|e| e.account.server_version.clone()),
                };

                let rec = StoredAccountRecord {
                    id: acc_id,
                    account,
                    protected_user_key: protected_key,
                    tokens: Some(StoredTokens {
                        access_token: tok.access_token,
                        refresh_token: tok.refresh_token,
                        expires_at: Utc::now().timestamp() + tok.expires_in,
                    }),
                    encrypted_sync: sync,
                    biometric_wrapped_key,
                    pin_wrapped_key,
                    pin_salt,
                    pin_failed_attempts: 0,
                    is_active: true,
                };
                upsert_account(&rec)?;

                self.active_record = Some(rec);
                self.apply_bundle(bundle);
                self.last_sync_error = None;
                Ok(VaultLoginOutcome::Unlocked)
            }
        }
    }

    /// Official Bitwarden API Key login (`client_id`, `client_secret` + Master Password to decrypt local UserKey).
    pub async fn login_with_api_key(
        &mut self,
        server: ServerConfig,
        client_id: &str,
        client_secret: &str,
        master_password: &str,
    ) -> Result<(), VaultError> {
        let device_id = uuid::Uuid::new_v4().to_string();
        let tok = self
            .api
            .login_api_key(&server, client_id, client_secret, &device_id)
            .await?;
        let sync = self.api.sync(&server, &tok.access_token).await?;
        let email = sync.profile.email.trim().to_lowercase();
        let kdf = self.api.prelogin(&server, &email).await?;
        let mk = make_master_key(master_password, &email, &kdf)?;
        let stretched = stretch_master_key(&mk);
        let protected_key = tok.key.unwrap_or_else(|| sync.profile.key.clone());
        let user_key = decrypt_user_key(&protected_key, &stretched)
            .map_err(|_| VaultError::WrongMasterPassword)?;

        let web_base = resolve_endpoints(&server)
            .map(|e| e.web_vault)
            .unwrap_or_else(|_| "https://vault.bitwarden.com".into());
        let bundle = decrypt_sync_vault(&sync, user_key, &web_base);

        let acc_id = account_id_for(&email, &server);
        let rec = StoredAccountRecord {
            id: acc_id,
            account: AccountMetadata {
                user_id: sync.profile.id.clone(),
                email: sync.profile.email.clone(),
                name: sync
                    .profile
                    .name
                    .clone()
                    .unwrap_or_else(|| email.split('@').next().unwrap_or("User").into()),
                server,
                is_demo: false,
                last_sync: Some(Utc::now().timestamp()),
                kdf,
                device_id,
                server_version: None,
            },
            protected_user_key: protected_key,
            tokens: Some(StoredTokens {
                access_token: tok.access_token,
                refresh_token: tok.refresh_token,
                expires_at: Utc::now().timestamp() + tok.expires_in,
            }),
            encrypted_sync: sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        if count_pending_ops(&rec.id) > 0 {
            return Err(VaultError::Custom(
                "有未同步修改，请使用主密码重新登录".into(),
            ));
        }
        upsert_account(&rec)?;
        self.active_record = Some(rec);
        self.apply_bundle(bundle);
        Ok(())
    }

    /// Start Bitwarden Login with Device (passwordless approval from phone/another client).
    pub async fn start_device_login(
        &self,
        server: &ServerConfig,
        email: &str,
    ) -> Result<AuthRequestState, VaultError> {
        let mut rng = rand::rngs::OsRng;
        let mut rsa_rng = rand_10::rngs::SysRng;
        let priv_key = RsaPrivateKey::new(&mut rsa_rng, 2048)
            .map_err(|e| VaultError::Custom(format!("生成临时 RSA 密钥失败: {e}")))?;
        let pub_der = priv_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| VaultError::Custom(format!("导出公钥失败: {e}")))?;
        let pub_b64 = B64.encode(pub_der.as_bytes());
        let priv_pem = priv_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| VaultError::Custom(format!("导出私钥失败: {e}")))?
            .to_string();

        let mut code_bytes = [0u8; 25];
        rng.fill_bytes(&mut code_bytes);
        let access_code = B64.encode(code_bytes);
        let device_id = stable_device_id();

        let resp = self
            .api
            .create_auth_request(server, email, &pub_b64, &device_id, &access_code)
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("AuthRequest doesn't exist") {
                    VaultError::Custom(
                        "当前设备尚未在该服务器注册：Vaultwarden / Bitwarden 安全策略要求新设备首次必须先通过「主密码 + Passkey/2FA」登录一次，之后即可免密使用设备推送批准登录。".into(),
                    )
                } else {
                    VaultError::Api(e)
                }
            })?;
        let id = resp
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::Custom("服务器未返回 auth-request ID".into()))?
            .to_string();

        // Compute readable fingerprint verification phrase (SHA-256 of email + public key)
        let phrase = compute_auth_fingerprint_phrase(email, pub_der.as_bytes());

        Ok(AuthRequestState {
            id,
            access_code,
            fingerprint_phrase: phrase,
            private_key_pem: priv_pem,
            device_id,
            approved: None,
        })
    }

    /// Poll a pending Login with Device request; if approved, exchanges the authRequest for tokens
    /// (automatically attaching any saved Remember-2FA token, or accepting an explicit 2FA token
    /// for seamless continuation), decrypts the approved key, and logs in!
    pub async fn poll_device_login(
        &mut self,
        server: ServerConfig,
        email: &str,
        req: &AuthRequestState,
        two_factor: Option<(u8, &str, bool)>,
    ) -> Result<DevicePollOutcome, VaultError> {
        let resp = match self
            .api
            .poll_auth_request(&server, &req.id, &req.access_code)
            .await
        {
            Ok(v) => v,
            Err(ApiError::NotFound) => return Ok(DevicePollOutcome::Denied),
            Err(ApiError::Server(msg)) | Err(ApiError::Http { body: msg, .. })
                if msg.contains("AuthRequest doesn't exist") =>
            {
                // Vaultwarden deletes denied or expired auth requests immediately
                return Ok(DevicePollOutcome::Denied);
            }
            Err(e) => return Err(e.into()),
        };
        // IMPORTANT: Vaultwarden serializes pending requests as `"requestApproved": false, "responseDate": null`!
        let approved = resp
            .get("requestApproved")
            .or_else(|| resp.get("RequestApproved"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let has_response_date = resp
            .get("responseDate")
            .or_else(|| resp.get("ResponseDate"))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

        if !approved {
            if has_response_date {
                return Ok(DevicePollOutcome::Denied);
            }
            return Ok(DevicePollOutcome::Pending);
        }

        let enc_key_str = resp
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::Custom("设备授权响应缺少加密密钥".into()))?;
        let priv_key = RsaPrivateKey::from_pkcs8_pem(&req.private_key_pem)
            .map_err(|e| VaultError::Custom(format!("解析临时私钥失败: {e}")))?;

        // Parse Bitwarden RSA-OAEP EncString (`4.<b64>` = SHA-1, `3.<b64>` = SHA-256)
        let (ct_b64, use_sha256) = if let Some(rest) = enc_key_str.strip_prefix("4.") {
            (rest, false)
        } else if let Some(rest) = enc_key_str.strip_prefix("3.") {
            (rest, true)
        } else {
            (enc_key_str, false)
        };
        let ct = B64
            .decode(ct_b64)
            .map_err(|_| VaultError::Custom("无法解码授权密钥".into()))?;
        let raw_key = Zeroizing::new(
            if use_sha256 {
                priv_key.oaep_decrypt::<rsa::sha2::Sha256>(&ct)
            } else {
                priv_key.oaep_decrypt::<Sha1>(&ct)
            }
            .map_err(|e| VaultError::Custom(format!("RSA 解密授权密钥失败: {e}")))?,
        );

        let device_id = if req.device_id.trim().is_empty() {
            stable_device_id()
        } else {
            req.device_id.clone()
        };
        let master_hash = resp
            .get("masterPasswordHash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let normalized = email.trim().to_lowercase();
        let kdf = self.api.prelogin(&server, &normalized).await?;
        let ep = resolve_endpoints(&server)?;

        let remembered_token = if two_factor.is_none() {
            load_remembered_2fa(&server, &normalized)
        } else {
            None
        };
        let used_remembered = remembered_token.is_some();
        let effective_tf: Option<(u8, &str, bool)> = two_factor
            .or_else(|| remembered_token.as_deref().map(|t| (5u8, t, false)));

        // Reuse `self.api` (same HTTP/2 Keep-Alive connection pool that created the auth request)
        let outcome = self
            .api
            .exchange_auth_request_token(
                &server,
                &normalized,
                &device_id,
                &req.access_code,
                &req.id,
                master_hash,
                effective_tf,
            )
            .await?;

        let tok = match outcome {
            LoginOutcome::Challenge(ch) => {
                if used_remembered {
                    // Server rejected/expired our remembered 2FA token — wipe it immediately!
                    clear_remembered_2fa_internal(&server, &normalized);
                }
                return Ok(DevicePollOutcome::Challenge(ch));
            }
            LoginOutcome::Success(t) => t,
        };

        if let Some(tf_tok) = tok.two_factor_token.as_deref() {
            save_remembered_2fa(&server, &normalized, tf_tok);
        }

        let access_token = tok.access_token;
        let refresh_token = tok.refresh_token;
        let expires_in = tok.expires_in;

        let sync = self.api.sync(&server, &access_token).await?;
        if sync.v2.is_some() {
            return Err(VaultError::Custom(
                "暂不支持通过设备登录解锁 V2 账户，请使用主密码登录".into(),
            ));
        }
        if sync.profile.email.trim().to_lowercase() != normalized {
            return Err(VaultError::Custom(
                "设备登录返回的账号邮箱与请求不匹配".into(),
            ));
        }
        let protected_key = tok.key.unwrap_or_else(|| sync.profile.key.clone());

        // Bitwarden / Vaultwarden approval may return either 64-byte UserKey directly
        // or 32-byte MasterKey (which we stretch to decrypt protected_key).
        let user_key = if raw_key.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw_key);
            let mk = crate::crypto::MasterKey(arr);
            arr.zeroize();
            let stretched = stretch_master_key(&mk);
            decrypt_user_key(&protected_key, &stretched)?
        } else {
            SymmetricKey::from_bytes(&raw_key)?
        };

        let bundle = decrypt_sync_vault(&sync, user_key, &ep.web_vault);
        let acc_id = account_id_for(&normalized, &server);
        let rec = StoredAccountRecord {
            id: acc_id,
            account: AccountMetadata {
                user_id: sync.profile.id.clone(),
                email: sync.profile.email.clone(),
                name: sync
                    .profile
                    .name
                    .clone()
                    .unwrap_or_else(|| normalized.split('@').next().unwrap_or("User").into()),
                server,
                is_demo: false,
                last_sync: Some(Utc::now().timestamp()),
                kdf,
                device_id,
                server_version: None,
            },
            protected_user_key: protected_key,
            tokens: Some(StoredTokens {
                access_token,
                refresh_token,
                expires_at: Utc::now().timestamp() + expires_in,
            }),
            encrypted_sync: sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        if count_pending_ops(&rec.id) > 0 {
            return Err(VaultError::Custom(
                "有未同步修改，请使用主密码重新登录".into(),
            ));
        }
        upsert_account(&rec)?;
        self.active_record = Some(rec);
        self.apply_bundle(bundle);
        Ok(DevicePollOutcome::Approved)
    }

    /// List pending Login-with-Device requests awaiting approval on this trusted unlocked device.
    pub async fn list_pending_auth_requests(&mut self) -> Result<Vec<IncomingAuthRequest>, VaultError> {
        if self.status() != VaultStatus::Unlocked {
            return Ok(vec![]);
        }
        let email = self
            .active_record
            .as_ref()
            .map(|r| r.account.email.clone())
            .unwrap_or_default();
        let (server, token) = self.valid_access_token().await?;
        let raw = match self.api.list_pending_auth_requests(&server, &token).await {
            Ok(v) => v,
            Err(ApiError::Unauthorized) => {
                let (srv2, tok2) = self.force_refresh_access_token().await?;
                self.api.list_pending_auth_requests(&srv2, &tok2).await?
            }
            Err(e) => return Err(e.into()),
        };
        let arr = raw
            .get("data")
            .or_else(|| raw.get("Data"))
            .and_then(|v| v.as_array())
            .or_else(|| raw.as_array())
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::new();
        for entry in arr {
            // IMPORTANT: Vaultwarden serializes pending requests as `"requestApproved": false, "responseDate": null`!
            // Skip ONLY requests that are already approved (`requestApproved == true`) or already responded (`responseDate` non-empty).
            let already_approved = entry
                .get("requestApproved")
                .or_else(|| entry.get("RequestApproved"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let already_responded = entry
                .get("responseDate")
                .or_else(|| entry.get("ResponseDate"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if already_approved || already_responded {
                continue;
            }
            let id = entry
                .get("id")
                .or_else(|| entry.get("Id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let public_key = entry
                .get("publicKey")
                .or_else(|| entry.get("PublicKey"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if id.is_empty() || public_key.is_empty() {
                continue;
            }
            let Ok(pub_der) = B64.decode(public_key.trim()) else {
                continue;
            };
            if pub_der.is_empty() {
                continue;
            }
            let phrase = compute_auth_fingerprint_phrase(&email, &pub_der);
            let dev_val = entry
                .get("requestDeviceType")
                .or_else(|| entry.get("RequestDeviceType"));
            let dev_type = dev_val
                .and_then(|v| v.as_str())
                .or_else(|| {
                    dev_val.and_then(|v| v.as_u64()).map(|n| match n {
                        0 => "Android",
                        1 => "iOS",
                        2 => "Chrome",
                        6 => "Windows",
                        7 => "macOS",
                        8 => "Linux",
                        _ => "Bitwarden Client",
                    })
                })
                .unwrap_or("New Device")
                .to_string();
            let ip = entry
                .get("requestIpAddress")
                .or_else(|| entry.get("RequestIpAddress"))
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown IP")
                .to_string();
            let created = entry
                .get("creationDate")
                .or_else(|| entry.get("CreationDate"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            out.push(IncomingAuthRequest {
                id,
                public_key,
                request_device_type: dev_type,
                request_ip_address: ip,
                creation_date: created,
                fingerprint_phrase: phrase,
            });
        }
        // Newest requests first so user always sees the latest attempt at the top
        out.sort_by(|a, b| b.creation_date.cmp(&a.creation_date));
        Ok(out)
    }

    /// Approve or deny an incoming Login-with-Device request by RSA-OAEP encrypting the UserKey.
    pub async fn respond_auth_request(
        &mut self,
        request_id: &str,
        public_key_b64: &str,
        approved: bool,
    ) -> Result<(), VaultError> {
        let v2_encrypted: Option<String> = {
            #[cfg(feature = "v2-preview")]
            {
                if self.is_v2_session() {
                    let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                    Some(if approved {
                        session.approve_auth_request(public_key_b64)?
                    } else {
                        String::new()
                    })
                } else {
                    None
                }
            }
            #[cfg(not(feature = "v2-preview"))]
            {
                None
            }
        };
        let encrypted_key = match v2_encrypted {
            Some(k) => k,
            None => {
                self.require_v1()?;
                let user_key_bytes = Zeroizing::new(
                    self.key_ring
                        .as_ref()
                        .ok_or(VaultError::Locked)?
                        .user_key
                        .to_bytes(),
                );
                if approved {
                    let pub_der = B64
                        .decode(public_key_b64.trim())
                        .map_err(|_| VaultError::Custom("无效的请求端公钥".into()))?;
                    let pub_key = RsaPublicKey::from_public_key_der(&pub_der)
                        .map_err(|e| VaultError::Custom(format!("解析请求端 RSA 公钥失败: {e}")))?;
                    if pub_key.size() * 8 < 2048 {
                        return Err(VaultError::Custom(
                            "请求端 RSA 公钥长度不足 2048 位，已拒绝授权".into(),
                        ));
                    }
                    let mut rsa_rng = rand_10::rngs::SysRng;
                    let ct = pub_key
                        .oaep_encrypt_with_rng::<Sha1, _>(&mut rsa_rng, &user_key_bytes)
                        .map_err(|e| VaultError::Custom(format!("RSA-OAEP 加密授权密钥失败: {e}")))?;
                    format!("4.{}", B64.encode(&ct))
                } else {
                    String::new()
                }
            }
        };

        let (server, token) = self.valid_access_token().await?;
        // Vaultwarden verifies `headers.device.uuid == data.deviceIdentifier` against the JWT `device` claim.
        // Extract the exact `device` UUID from the active JWT if available so approval never fails device verification.
        let jwt_device_id = token.split('.').nth(1).and_then(|seg| {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let bytes = URL_SAFE_NO_PAD.decode(seg).ok()?;
            let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            claims
                .get("device")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });
        let device_id = jwt_device_id
            .filter(|d| !d.is_empty())
            .or_else(|| {
                self.active_record
                    .as_ref()
                    .map(|r| r.account.device_id.clone())
                    .filter(|d| !d.is_empty())
            })
            .unwrap_or_else(stable_device_id);

        match self
            .api
            .respond_auth_request(
                &server,
                &token,
                &device_id,
                request_id,
                &encrypted_key,
                approved,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(ApiError::Unauthorized) => {
                let (srv2, tok2) = self.force_refresh_access_token().await?;
                self.api
                    .respond_auth_request(
                        &srv2,
                        &tok2,
                        &device_id,
                        request_id,
                        &encrypted_key,
                        approved,
                    )
                    .await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Register a new zero-knowledge Bitwarden / Vaultwarden account directly from desktop.
    pub async fn register_account(
        &self,
        server: &ServerConfig,
        email: &str,
        name: &str,
        master_password: &str,
        hint: Option<&str>,
    ) -> Result<(), VaultError> {
        let normalized = email.trim().to_lowercase();
        let kdf = KdfConfig::default();
        let mk = make_master_key(master_password, &normalized, &kdf)?;
        let stretched = stretch_master_key(&mk);
        let password_hash = hash_master_password(master_password, &mk, 1);

        let user_key = SymmetricKey::generate();
        let mut raw_uk = [0u8; 64];
        raw_uk[..32].copy_from_slice(&user_key.enc_key);
        raw_uk[32..].copy_from_slice(&user_key.mac_key);
        let protected_user_key = encrypt_bytes(&raw_uk, &stretched)?;
        raw_uk.zeroize();

        let mut rsa_rng = rand_10::rngs::SysRng;
        let rsa_priv = RsaPrivateKey::new(&mut rsa_rng, 2048)
            .map_err(|e| VaultError::Custom(format!("生成账号 RSA 密钥对失败: {e}")))?;
        let pub_der = rsa_priv
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| VaultError::Custom(e.to_string()))?;
        let priv_der = rsa_priv
            .to_pkcs8_der()
            .map_err(|e| VaultError::Custom(e.to_string()))?;
        let enc_priv = encrypt_bytes(priv_der.as_bytes(), &user_key)?;

        let payload = serde_json::json!({
            "name": name.trim(),
            "email": normalized,
            "masterPasswordHash": password_hash,
            "masterPasswordHint": hint.filter(|h| !h.trim().is_empty()),
            "key": protected_user_key,
            "kdf": kdf.kdf,
            "kdfIterations": kdf.kdf_iterations,
            "keys": {
                "publicKey": B64.encode(pub_der.as_bytes()),
                "encryptedPrivateKey": enc_priv,
            }
        });
        self.api.register_account(server, &payload).await?;
        Ok(())
    }

    pub fn unlock(&mut self, master_password: &str) -> Result<(), VaultError> {
        if self.status() == VaultStatus::LoggedOut {
            return Err(VaultError::LoggedOut);
        }
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        let mk = make_master_key(master_password, &rec.account.email, &rec.account.kdf)?;
        #[cfg(feature = "v2-preview")]
        if rec.encrypted_sync.v2.is_some() {
            let web_base = self.web_vault_base();
            let session = crate::v2::Session::from_cache(rec, &mk)?;
            let view = session.read(&rec.encrypted_sync, &web_base)?;
            self.reload_tokens_if_missing();
            self.publish_v2(std::sync::Arc::new(session), view, false);
            return Ok(());
        }
        self.require_v1()?;
        let stretched = stretch_master_key(&mk);
        let user_key = decrypt_user_key(&rec.protected_user_key, &stretched)
            .map_err(|_| VaultError::WrongMasterPassword)?;

        let web_base = self.web_vault_base();
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, &web_base);
        self.reload_tokens_if_missing();
        self.apply_bundle(bundle);
        Ok(())
    }

    /// Verify Master Password without modifying lock state (used for Master Password Reprompt!).
    pub fn verify_master_password(&self, master_password: &str) -> Result<(), VaultError> {
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        let mk = make_master_key(master_password, &rec.account.email, &rec.account.kdf)?;
        #[cfg(feature = "v2-preview")]
        if rec.encrypted_sync.v2.is_some() {
            return crate::v2::Session::from_cache(rec, &mk).map(|_| ());
        }
        self.require_v1()?;
        let stretched = stretch_master_key(&mk);
        decrypt_user_key(&rec.protected_user_key, &stretched)
            .map_err(|_| VaultError::WrongMasterPassword)?;
        Ok(())
    }

    fn existing_matches_v1_user_key(
        existing: &StoredAccountRecord,
        user_key: &SymmetricKey,
        new_protected_user_key: &str,
    ) -> bool {
        if let Some(bio_wrapped) = existing.biometric_wrapped_key.as_deref() {
            let Some(mut unwrapped) = unwrap_bytes_for_biometric(bio_wrapped) else {
                return false;
            };
            let matches = unwrapped.as_slice() == user_key.to_bytes().as_slice();
            unwrapped.zeroize();
            if !matches {
                return false;
            }
        }
        if let Some(priv_ct) = existing
            .encrypted_sync
            .profile
            .private_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return decrypt_bytes_authenticated(priv_ct, user_key)
                .map(Zeroizing::new)
                .is_ok();
        }
        if let Some(folder) = existing
            .encrypted_sync
            .folders
            .iter()
            .find(|f| !f.name.trim().is_empty())
        {
            return decrypt_bytes_authenticated(folder.name.trim(), user_key)
                .map(Zeroizing::new)
                .is_ok();
        }
        if let Some(cipher) = existing
            .encrypted_sync
            .ciphers
            .iter()
            .find(|c| c.organization_id.is_none() && !c.name.trim().is_empty())
        {
            return crate::crypto::decrypt_bytes(cipher.name.trim(), user_key)
                .map(Zeroizing::new)
                .is_ok();
        }
        existing.protected_user_key == new_protected_user_key
    }

    fn verify_v1_user_key(
        sync: &crate::types::SyncResponse,
        user_key: &SymmetricKey,
    ) -> Result<(), VaultError> {
        if let Some(priv_ct) = sync
            .profile
            .private_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !priv_ct.starts_with("2.") {
                return Err(VaultError::Custom(
                    "无法验证本地 V1 会话密钥（私钥密文格式无效）".into(),
                ));
            }
            let mut plain = decrypt_bytes_authenticated(priv_ct, user_key).map_err(|_| {
                VaultError::Custom("无法解密本地解封密钥，请使用主密码解锁".into())
            })?;
            plain.zeroize();
            return Ok(());
        }

        if let Some(folder) = sync.folders.iter().find(|f| !f.name.trim().is_empty()) {
            let trimmed = folder.name.trim();
            if !trimmed.starts_with("2.") {
                return Err(VaultError::Custom(
                    "无法验证本地 V1 会话密钥（文件夹密文格式无效）".into(),
                ));
            }
            let mut plain = decrypt_bytes_authenticated(trimmed, user_key).map_err(|_| {
                VaultError::Custom("无法解密本地解封密钥，请使用主密码解锁".into())
            })?;
            plain.zeroize();
            return Ok(());
        }

        if let Some(cipher) = sync
            .ciphers
            .iter()
            .find(|c| c.organization_id.is_none() && !c.name.trim().is_empty())
        {
            let trimmed = cipher.name.trim();
            if !trimmed.starts_with("2.") {
                return Err(VaultError::Custom(
                    "无法验证本地 V1 会话密钥（条目密文格式无效）".into(),
                ));
            }
            let mut plain = decrypt_bytes_authenticated(trimmed, user_key).map_err(|_| {
                VaultError::Custom("无法解密本地解封密钥，请使用主密码解锁".into())
            })?;
            plain.zeroize();
            return Ok(());
        }

        Err(VaultError::Custom(
            "无法验证本地 V1 会话密钥（缺少可验证密文），请使用主密码解锁".into(),
        ))
    }

    /// Unlock directly using an OS hardware-protected UserKey (Android Keystore BiometricPrompt / iOS Secure Enclave).
    /// Supports both V1 raw 64-byte base64 keys and V2 COSE keys prefixed with `"v2:"`.
    pub fn unlock_with_key_b64(&mut self, user_key_b64: &str) -> Result<(), VaultError> {
        let trimmed = user_key_b64.trim();
        if let Some(v2_b64) = trimmed.strip_prefix("v2:") {
            return self.unlock_with_v2_key_b64(v2_b64);
        }
        self.require_v1()?;
        if self.status() == VaultStatus::LoggedOut {
            return Err(VaultError::LoggedOut);
        }
        let mut bytes = B64
            .decode(trimmed)
            .map_err(|_| VaultError::Custom("无效的硬件解封密钥".into()))?;
        let user_key_res = crate::crypto::SymmetricKey::from_bytes(&bytes)
            .map_err(|_| VaultError::Custom("硬件解封密钥长度无效".into()));
        bytes.zeroize();
        let user_key = user_key_res?;
        let web_base = self.web_vault_base();
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        Self::verify_v1_user_key(&rec.encrypted_sync, &user_key)?;
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, &web_base);
        self.reload_tokens_if_missing();
        self.apply_bundle(bundle);
        Ok(())
    }

    fn unlock_with_v2_cose_bytes(&mut self, cose_bytes: &[u8]) -> Result<(), VaultError> {
        #[cfg(feature = "v2-preview")]
        {
            if self.status() == VaultStatus::LoggedOut {
                return Err(VaultError::LoggedOut);
            }
            let web_base = self.web_vault_base();
            let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let session = crate::v2::Session::from_cache_cose_key(rec, cose_bytes)?;
            let view = session.read(&rec.encrypted_sync, &web_base)?;
            self.reload_tokens_if_missing();
            self.publish_v2(std::sync::Arc::new(session), view, false);
            self.last_sync_error = None;
            return Ok(());
        }
        #[cfg(not(feature = "v2-preview"))]
        {
            let _ = cose_bytes;
            Err(VaultError::Custom("当前版本未启用 V2 支持".into()))
        }
    }

    /// Unlock a cached V2 account directly using a verified COSE UserKey handed over authenticated local IPC.
    pub fn unlock_with_v2_key_b64(&mut self, v2_key_b64: &str) -> Result<(), VaultError> {
        let mut bytes = B64
            .decode(v2_key_b64.trim())
            .map_err(|_| VaultError::Custom("无效的 V2 会话密钥".into()))?;
        let res = self.unlock_with_v2_cose_bytes(&bytes);
        bytes.zeroize();
        res
    }

    // --- Hardware Biometric (Windows Hello / Touch ID) & PIN Unlock (V1 & V2) ---

    fn export_active_key_bytes_for_wrapping(&self) -> Result<Vec<u8>, VaultError> {
        #[cfg(feature = "v2-preview")]
        if let Some(session) = self.v2_session.as_ref() {
            const V2_PREFIX: &[u8] = b"AWV2:";
            let mut cose = session.export_user_key_cose()?;
            let mut out = Vec::with_capacity(V2_PREFIX.len() + cose.len());
            out.extend_from_slice(V2_PREFIX);
            out.extend_from_slice(&cose);
            cose.zeroize();
            return Ok(out);
        }
        let user_key = &self.key_ring.as_ref().ok_or(VaultError::Locked)?.user_key;
        let mut raw = vec![0u8; 64];
        raw[..32].copy_from_slice(&user_key.enc_key);
        raw[32..].copy_from_slice(&user_key.mac_key);
        Ok(raw)
    }

    fn unlock_from_unwrapped_key_bytes(&mut self, raw: &[u8]) -> Result<(), VaultError> {
        const V2_PREFIX: &[u8] = b"AWV2:";
        if let Some(cose_bytes) = raw.strip_prefix(V2_PREFIX) {
            return self.unlock_with_v2_cose_bytes(cose_bytes);
        }
        let user_key = SymmetricKey::from_bytes(raw)
            .map_err(|_| VaultError::Custom("无法解密本地解封密钥，请使用主密码解锁".into()))?;
        let web_base = self.web_vault_base();
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        Self::verify_v1_user_key(&rec.encrypted_sync, &user_key)?;
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, &web_base);
        self.reload_tokens_if_missing();
        self.apply_bundle(bundle);
        Ok(())
    }

    pub async fn enable_biometric(&mut self) -> Result<(), VaultError> {
        let mut key_bytes = self.export_active_key_bytes_for_wrapping()?;
        let verify_res =
            biometric::verify_user("验证您的身份以启用 Aster Warden 生物识别快速解锁")
                .await
                .map_err(VaultError::Custom);
        if let Err(e) = verify_res {
            key_bytes.zeroize();
            return Err(e);
        }
        let wrapped_res = wrap_bytes_for_biometric(&key_bytes).map_err(VaultError::Custom);
        key_bytes.zeroize();
        let wrapped = wrapped_res?;
        if let Some(rec) = self.active_record.as_mut() {
            rec.biometric_wrapped_key = Some(wrapped);
            update_account_runtime(rec)?;
        }
        Ok(())
    }

    pub fn disable_biometric(&mut self) -> Result<(), VaultError> {
        match self.status() {
            VaultStatus::LoggedOut => return Err(VaultError::LoggedOut),
            VaultStatus::Locked => return Err(VaultError::Locked),
            VaultStatus::Unlocked => {}
        }
        if let Some(rec) = self.active_record.as_mut() {
            rec.biometric_wrapped_key = None;
            update_account_runtime(rec)?;
        }
        Ok(())
    }

    /// Complete biometric unlock after an external caller has already verified OS biometric consent.
    pub fn unlock_with_verified_biometric(&mut self) -> Result<(), VaultError> {
        if self.status() == VaultStatus::LoggedOut {
            return Err(VaultError::LoggedOut);
        }
        let wrapped = self
            .active_record
            .as_ref()
            .ok_or(VaultError::LoggedOut)?
            .biometric_wrapped_key
            .clone()
            .ok_or_else(|| VaultError::Custom("当前账号尚未启用生物识别解锁".into()))?;

        let mut raw = unwrap_bytes_for_biometric(&wrapped)
            .ok_or_else(|| VaultError::Custom("无法解密本地生物识别密钥，请使用主密码解锁".into()))?;
        let res = self.unlock_from_unwrapped_key_bytes(&raw);
        raw.zeroize();
        res
    }

    pub async fn unlock_with_biometric(&mut self) -> Result<(), VaultError> {
        if self.status() == VaultStatus::LoggedOut {
            return Err(VaultError::LoggedOut);
        }
        if self
            .active_record
            .as_ref()
            .ok_or(VaultError::LoggedOut)?
            .biometric_wrapped_key
            .is_none()
        {
            return Err(VaultError::Custom("当前账号尚未启用生物识别解锁".into()));
        }

        biometric::verify_user("使用 Windows Hello 解锁 Aster Warden 密码库")
            .await
            .map_err(VaultError::Custom)?;

        self.unlock_with_verified_biometric()
    }

    pub fn enable_pin(&mut self, pin: &str) -> Result<(), VaultError> {
        if pin.trim().len() < 4 {
            return Err(VaultError::Custom("PIN 码至少需要 4 位".into()));
        }
        let mut key_bytes = self.export_active_key_bytes_for_wrapping()?;
        let wrap_res = wrap_bytes_with_pin(&key_bytes, pin.trim()).map_err(VaultError::Custom);
        key_bytes.zeroize();
        let (enc, salt) = wrap_res?;
        let protected = crate::store::protect_local_secret(&enc).map_err(VaultError::Custom)?;
        if let Some(rec) = self.active_record.as_mut() {
            rec.pin_wrapped_key = Some(protected);
            rec.pin_salt = Some(salt);
            rec.pin_failed_attempts = 0;
            update_account_runtime(rec)?;
        }
        Ok(())
    }

    pub fn disable_pin(&mut self) -> Result<(), VaultError> {
        match self.status() {
            VaultStatus::LoggedOut => return Err(VaultError::LoggedOut),
            VaultStatus::Locked => return Err(VaultError::Locked),
            VaultStatus::Unlocked => {}
        }
        if let Some(rec) = self.active_record.as_mut() {
            rec.pin_wrapped_key = None;
            rec.pin_salt = None;
            rec.pin_failed_attempts = 0;
            update_account_runtime(rec)?;
        }
        Ok(())
    }

    fn handle_failed_pin_attempt(
        &mut self,
        account_id: &str,
        attempts: u32,
    ) -> Result<(), VaultError> {
        if attempts >= crate::db::MAX_PIN_ATTEMPTS {
            let _ = crate::db::wipe_pin_for_account(account_id);
            if let Some(rec) = self.active_record.as_mut() {
                rec.pin_wrapped_key = None;
                rec.pin_salt = None;
                rec.pin_failed_attempts = 0;
            }
            Err(VaultError::Custom(
                "PIN_WIPED: 连续 5 次 PIN 验证失败，本地 PIN 已自动清除，请使用主密码解锁"
                    .into(),
            ))
        } else {
            Err(VaultError::Custom(format!(
                "PIN 码错误（剩余 {} 次尝试机会）",
                crate::db::MAX_PIN_ATTEMPTS - attempts
            )))
        }
    }

    pub fn unlock_with_pin(&mut self, pin: &str) -> Result<(), VaultError> {
        if self.status() == VaultStatus::LoggedOut {
            return Err(VaultError::LoggedOut);
        }
        let (account_id, wrapped, salt) = {
            let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let wrapped = rec
                .pin_wrapped_key
                .clone()
                .ok_or_else(|| VaultError::Custom("尚未设置本地 PIN 码".into()))?;
            let salt = rec
                .pin_salt
                .clone()
                .ok_or_else(|| VaultError::Custom("PIN 盐值缺失".into()))?;
            (rec.id.clone(), wrapped, salt)
        };

        // Increment persisted failed attempt counter BEFORE running Argon2id / decryption.
        let attempts = match crate::db::record_pin_attempt_and_check_limit(&account_id) {
            Ok(n) => {
                if let Some(rec) = self.active_record.as_mut() {
                    rec.pin_failed_attempts = n;
                }
                n
            }
            Err(msg) => {
                if msg.starts_with("PIN_WIPED:") {
                    if let Some(rec) = self.active_record.as_mut() {
                        rec.pin_wrapped_key = None;
                        rec.pin_salt = None;
                        rec.pin_failed_attempts = 0;
                    }
                }
                return Err(VaultError::Custom(msg));
            }
        };

        let (enc_type2, needs_os_rewrap) = match crate::store::unprotect_local_secret(&wrapped) {
            Ok(s) if s.starts_with("2.") => (s, false),
            _ if wrapped.starts_with("2.") => (wrapped.clone(), true),
            _ => return self.handle_failed_pin_attempt(&account_id, attempts),
        };

        let mut raw = match unwrap_bytes_with_pin(&enc_type2, &salt, pin.trim()) {
            Ok(r) => r,
            Err(_) => return self.handle_failed_pin_attempt(&account_id, attempts),
        };
        let res = self.unlock_from_unwrapped_key_bytes(&raw);
        raw.zeroize();
        if res.is_err() {
            return self.handle_failed_pin_attempt(&account_id, attempts);
        }

        let _ = crate::db::reset_pin_attempts(&account_id);
        if let Some(rec) = self.active_record.as_mut() {
            rec.pin_failed_attempts = 0;
            if needs_os_rewrap {
                if let Ok(protected) = crate::store::protect_local_secret(&enc_type2) {
                    rec.pin_wrapped_key = Some(protected);
                    let _ = update_account_runtime(rec);
                }
            }
        }
        Ok(())
    }

    pub fn id_changes(&self) -> &std::collections::HashMap<String, String> {
        &self.id_changes
    }

    /// Resolve a potentially pre-sync temporary ID (`local-*`) through `id_changes`
    /// to its canonical server ID.
    pub fn resolve_item_id<'a>(&'a self, id: &'a str) -> &'a str {
        let mut cur = id;
        for _ in 0..8 {
            match self.id_changes.get(cur) {
                Some(next) if next != cur => cur = next.as_str(),
                _ => break,
            }
        }
        cur
    }

    #[doc(hidden)]
    pub fn register_id_change_for_test(&mut self, local_id: &str, remote_id: &str) {
        self.id_changes
            .insert(local_id.to_string(), remote_id.to_string());
    }

    pub fn lock(&mut self) {
        self.session_epoch += 1;
        self.lock_epoch += 1;
        self.clear_unlocked_memory();
    }

    /// Arm a single-use, RAM-only unlock handoff slot bound to the active account
    /// and current `lock_epoch` after an explicit user-authenticated desktop unlock.
    /// Consumed atomically by the paired browser extension on first claim and
    /// immediately wiped on lock, account switch, or logout.
    pub fn arm_extension_unlock_handoff(&mut self) {
        if self.status() != VaultStatus::Unlocked {
            self.pending_extension_handoff = None;
            return;
        }
        if let Some(id) = self.active_account_id() {
            self.pending_extension_handoff = Some((id.to_string(), self.lock_epoch));
        }
    }

    pub fn has_extension_unlock_handoff(&self) -> bool {
        if self.status() != VaultStatus::Unlocked {
            return false;
        }
        match (&self.pending_extension_handoff, self.active_account_id()) {
            (Some((armed_id, armed_epoch)), Some(active_id)) => {
                armed_id == active_id && *armed_epoch == self.lock_epoch
            }
            _ => false,
        }
    }

    pub fn take_extension_unlock_handoff(
        &mut self,
        expected_account_id: Option<&str>,
    ) -> Option<(Option<Zeroizing<String>>, Option<Zeroizing<String>>)> {
        if self.status() != VaultStatus::Unlocked {
            self.pending_extension_handoff = None;
            return None;
        }
        let active_id = self.active_account_id()?.to_string();
        if let Some(expected) = expected_account_id {
            if expected != active_id {
                return None;
            }
        }
        let (armed_id, armed_epoch) = self.pending_extension_handoff.as_ref()?;
        if armed_id != &active_id || *armed_epoch != self.lock_epoch {
            self.pending_extension_handoff = None;
            return None;
        }
        // Single-use atomic consume
        self.pending_extension_handoff = None;
        let user_key = self
            .export_session_user_key_b64()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        let v2_key = self
            .export_session_v2_key_b64()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        if user_key.is_none() && v2_key.is_none() {
            return None;
        }
        Some((user_key, v2_key))
    }

    // Invalidate offline unlock without deleting encrypted edits awaiting upload.
    pub fn expire_session(&mut self) {
        self.lock();
        self.realtime_connected = false;
        if let Some(rec) = self.active_record.as_mut() {
            rec.tokens = None;
            rec.pin_salt = None;
            rec.pin_wrapped_key = None;
            rec.pin_failed_attempts = 0;
            rec.biometric_wrapped_key = None;
            rec.protected_user_key.clear();
            rec.encrypted_sync.profile.key.clear();
            clear_remembered_2fa_internal(&rec.account.server, &rec.account.email);
            if update_account_runtime(rec).is_err() {
                self.last_sync_error = Some("无法持久化会话失效状态，请检查磁盘".into());
            }
        }
    }

    pub fn logout(&mut self) -> Result<(), VaultError> {
        let remove_id = self.active_record.as_ref().map(|r| r.id.clone());
        self.lock();
        if let Some(id) = remove_id {
            delete_account(&id)?;
        }
        self.active_record = load_active_account();
        self.last_sync_error = None;
        Ok(())
    }

    pub async fn valid_access_token(&mut self) -> Result<(ServerConfig, String), VaultError> {
        let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
        let server = rec.account.server.clone();
        let (needs_refresh, refresh_tok, current_access) = {
            let tokens = rec.tokens.as_ref().ok_or(VaultError::LoggedOut)?;
            (
                Utc::now().timestamp() > tokens.expires_at - 60,
                tokens.refresh_token.clone(),
                tokens.access_token.clone(),
            )
        };

        if needs_refresh {
            if let Some(rt) = refresh_tok {
                let refreshed = self.api.refresh_token(&server, &rt).await?;
                let new_access = refreshed.access_token.clone();
                if let Some(tokens) = rec.tokens.as_mut() {
                    tokens.access_token = refreshed.access_token;
                    if let Some(new_rt) = refreshed.refresh_token {
                        tokens.refresh_token = Some(new_rt);
                    }
                    tokens.expires_at = Utc::now().timestamp() + refreshed.expires_in;
                }
                update_account_runtime(rec)?;
                return Ok((server, new_access));
            }
        }
        Ok((server, current_access))
    }

    /// Single-flight OAuth token refresh for shared `Mutex<VaultService>` callers.
    /// Releases `vault` lock across network I/O and re-checks `active_account_id()` +
    /// `refresh_token` equality under `vault.lock()` before persisting refreshed tokens.
    pub async fn valid_access_token_shared(
        vault: &tokio::sync::Mutex<Self>,
    ) -> Result<(ServerConfig, String), VaultError> {
        let (account_id, server, refresh_tok, current_access, needs_refresh, refresh_mutex) = {
            let svc = vault.lock().await;
            let rec = svc.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let tokens = rec.tokens.as_ref().ok_or(VaultError::LoggedOut)?;
            (
                rec.id.clone(),
                rec.account.server.clone(),
                tokens.refresh_token.clone(),
                tokens.access_token.clone(),
                Utc::now().timestamp() > tokens.expires_at - 60,
                std::sync::Arc::clone(&svc.refresh_mutex),
            )
        };

        if !needs_refresh {
            return Ok((server, current_access));
        }
        let Some(_) = refresh_tok else {
            return Ok((server, current_access));
        };

        let _refresh_guard = refresh_mutex.lock().await;

        let (api, server, expected_rt) = {
            let svc = vault.lock().await;
            let rec = svc.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            if rec.id != account_id {
                return Err(VaultError::Locked);
            }
            let tokens = rec.tokens.as_ref().ok_or(VaultError::LoggedOut)?;
            if Utc::now().timestamp() <= tokens.expires_at - 60 {
                return Ok((rec.account.server.clone(), tokens.access_token.clone()));
            }
            let Some(rt) = tokens.refresh_token.clone() else {
                return Ok((rec.account.server.clone(), tokens.access_token.clone()));
            };
            (svc.api.clone(), rec.account.server.clone(), rt)
        };

        let refreshed = api.refresh_token(&server, &expected_rt).await?;
        let new_access = refreshed.access_token.clone();

        let mut svc = vault.lock().await;
        let rec = svc.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
        if rec.id != account_id {
            return Err(VaultError::Locked);
        }
        let current_rt = rec
            .tokens
            .as_ref()
            .and_then(|t| t.refresh_token.as_deref());
        if current_rt != Some(expected_rt.as_str()) {
            // Another concurrent writer already rotated or cleared tokens.
            if let Some(tokens) = rec.tokens.as_ref() {
                if Utc::now().timestamp() <= tokens.expires_at - 60 {
                    return Ok((rec.account.server.clone(), tokens.access_token.clone()));
                }
            }
            return Err(VaultError::Locked);
        }
        if let Some(tokens) = rec.tokens.as_mut() {
            tokens.access_token = refreshed.access_token;
            if let Some(new_rt) = refreshed.refresh_token {
                tokens.refresh_token = Some(new_rt);
            }
            tokens.expires_at = Utc::now().timestamp() + refreshed.expires_in;
        }
        update_account_runtime(rec)?;
        Ok((server, new_access))
    }

    async fn force_refresh_access_token(&mut self) -> Result<(ServerConfig, String), VaultError> {
        let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
        let server = rec.account.server.clone();
        let rt = rec
            .tokens
            .as_ref()
            .and_then(|t| t.refresh_token.clone())
            .ok_or(VaultError::Api(ApiError::Unauthorized))?;
        let refreshed = self.api.refresh_token(&server, &rt).await?;
        let new_access = refreshed.access_token.clone();
        if let Some(tokens) = rec.tokens.as_mut() {
            tokens.access_token = refreshed.access_token;
            if let Some(new_rt) = refreshed.refresh_token {
                tokens.refresh_token = Some(new_rt);
            }
            tokens.expires_at = Utc::now().timestamp() + refreshed.expires_in;
        }
        update_account_runtime(rec)?;
        Ok((server, new_access))
    }

    pub async fn realtime_credentials(&mut self) -> Option<(ServerConfig, String)> {
        if self.status() != VaultStatus::Unlocked {
            return None;
        }
        if self
            .active_record
            .as_ref()
            .map(|r| r.account.is_demo)
            .unwrap_or(true)
        {
            return None;
        }
        self.valid_access_token().await.ok()
    }

    /// Perform an ultra-light ~13-byte `GET /api/accounts/revision-date` check and trigger a full
    /// `/api/sync` ONLY when the server's account revision timestamp has changed (or is unknown).
    /// Returns `Ok(true)` if a full sync actually ran and updated vault state.
    pub async fn check_revision_and_sync_shared(
        vault: &tokio::sync::Mutex<Self>,
    ) -> Result<bool, VaultError> {
        let (api, account_id, epoch, prev_rev, last_sync_sec) = {
            let svc = vault.lock().await;
            if svc.status() != VaultStatus::Unlocked
                || svc.sync_in_flight
                || svc.account().is_none_or(|a| a.is_demo)
            {
                return Ok(false);
            }
            if svc.active_account_id().is_some_and(|id| {
                crate::outbox::next(id)
                    .ok()
                    .flatten()
                    .is_some_and(|op| crate::outbox::is_unconfirmed_create(&op))
            }) {
                return Ok(false);
            }
            (
                svc.api.clone(),
                svc.active_account_id().map(str::to_owned),
                svc.session_epoch,
                svc.last_revision_date,
                svc.sync_status().last_sync,
            )
        };

        let (server, token) = match Self::valid_access_token_shared(vault).await {
            Ok(v) => v,
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                let mut svc = vault.lock().await;
                if svc.session_epoch == epoch
                    && svc.active_account_id() == account_id.as_deref()
                {
                    svc.expire_session();
                }
                return Err(ApiError::Unauthorized.into());
            }
            Err(e) => return Err(e),
        };

        let remote_rev = match api.get_account_revision_date(&server, &token).await {
            Ok(v) => v,
            Err(ApiError::Unauthorized) => {
                let mut svc = vault.lock().await;
                if svc.session_epoch == epoch {
                    svc.expire_session();
                }
                return Err(ApiError::Unauthorized.into());
            }
            Err(e) => return Err(e.into()),
        };

        // If revision is unchanged, skip heavy /api/sync completely!
        if let (Some(prev), Some(rem)) = (prev_rev, remote_rev) {
            if prev == rem {
                return Ok(false);
            }
        }

        // First revision check right after a fresh sync: baseline it without redundant pull if server
        // revision is already older than our last_sync timestamp by >2s.
        if prev_rev.is_none() {
            if let (Some(rem_ms), Some(ls_sec)) = (remote_rev, last_sync_sec) {
                if rem_ms / 1000 + 2 < ls_sec {
                    let mut svc = vault.lock().await;
                    if svc.session_epoch == epoch {
                        svc.last_revision_date = Some(rem_ms);
                    }
                    return Ok(false);
                }
            }
        }

        Self::sync_shared(vault, true).await?;
        if let Some(rem_ms) = remote_rev {
            let mut svc = vault.lock().await;
            if svc.status() == VaultStatus::Unlocked {
                svc.last_revision_date = Some(rem_ms);
            }
        }
        Ok(true)
    }

    fn reconcile_cipher_id(&mut self, old_id: &str, saved_raw: RawCipher) {
        let new_id = saved_raw.id.clone();
        if let Some(rec) = self.active_record.as_mut() {
            if let Some(pos) = rec
                .encrypted_sync
                .ciphers
                .iter()
                .position(|c| c.id == old_id || c.id == new_id)
            {
                rec.encrypted_sync.ciphers[pos] = saved_raw.clone();
            } else {
                rec.encrypted_sync.ciphers.push(saved_raw.clone());
            }
            let _ = update_account_sync_preserve_deltas(rec);
        }
        if let Some(ring) = &self.key_ring {
            if let Ok(Some(mut decrypted)) = decrypt_cipher(&saved_raw, ring) {
                let ver = self
                    .cipher_local_versions
                    .get(&decrypted.id)
                    .copied()
                    .unwrap_or(0);
                decrypted.local_version = Some(ver);
                if let Some(pos) = self
                    .items
                    .iter()
                    .position(|i| i.id == old_id || i.id == new_id)
                {
                    self.items[pos] = decrypted;
                } else if decrypted.deleted_date.is_none() {
                    self.items.push(decrypted);
                }
                self.sort_items();
            }
        }
    }

    // --- Bitwarden Send (Text, File, Edit, Delete, Refresh) ---

    pub async fn refresh_sends(&mut self) -> Result<(), VaultError> {
        if self
            .active_record
            .as_ref()
            .map(|r| r.account.is_demo)
            .unwrap_or(false)
        {
            return Ok(());
        }
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            if self.v2_session.is_none() {
                return Err(VaultError::Locked);
            }
            let (server, token) = self.valid_access_token().await?;
            let raw_sends = self.api.list_sends(&server, &token).await?;
            let web_base = self.web_vault_base();
            let decrypted: Vec<VaultSend> = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                raw_sends
                    .iter()
                    .filter_map(|rs| session.decrypt_send(rs, &web_base).ok())
                    .collect()
            };
            if let Some(rec) = self.active_record.as_mut() {
                rec.encrypted_sync.sends = raw_sends;
                update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
            }
            self.sends = decrypted;
            return Ok(());
        }
        self.require_v1()?;
        let user_key = self
            .key_ring
            .as_ref()
            .ok_or(VaultError::Locked)?
            .user_key
            .clone();
        let (server, token) = self.valid_access_token().await?;
        let raw_sends = self.api.list_sends(&server, &token).await?;
        let web_base = self.web_vault_base();

        if let Some(rec) = self.active_record.as_mut() {
            rec.encrypted_sync.sends = raw_sends;
            update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
            let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, &web_base);
            self.sends = bundle.sends;
        }
        Ok(())
    }

    pub async fn create_text_send(
        &mut self,
        params: &NewTextSendParams,
    ) -> Result<VaultSend, VaultError> {
        self.require_writable()?;
        let web_base = self.web_vault_base();
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            let payload = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                crate::send::encrypt_new_text_send_with(params, |seed| {
                    session
                        .wrap_send_seed(seed)
                        .map_err(|e| crate::crypto::CryptoError::InvalidFormat(e.to_string()))
                })?
            };
            let (server, token) = self.valid_access_token().await?;
            let raw = self.api.create_send(&server, &token, &payload).await?;
            let decrypted = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                session.decrypt_send(&raw, &web_base)?
            };
            if let Some(rec) = self.active_record.as_mut() {
                rec.encrypted_sync.sends.insert(0, raw);
                update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
            }
            self.sends.insert(0, decrypted.clone());
            return Ok(decrypted);
        }
        self.require_v1()?;
        let user_key = self
            .key_ring
            .as_ref()
            .ok_or(VaultError::Locked)?
            .user_key
            .clone();
        let payload = encrypt_new_text_send(params, &user_key)?;

        let is_demo = self
            .active_record
            .as_ref()
            .map(|r| r.account.is_demo)
            .unwrap_or(false);
        let raw = if is_demo {
            let id = uuid::Uuid::new_v4().to_string();
            serde_json::from_value(serde_json::json!({
                "id": id,
                "accessId": id.replace('-', "")[..16].to_string(),
                "type": 0,
                "name": payload["name"],
                "notes": payload["notes"],
                "key": payload["key"],
                "text": payload["text"],
                "accessCount": 0,
                "maxAccessCount": payload["maxAccessCount"],
                "deletionDate": payload["deletionDate"],
                "password": payload["password"],
                "disabled": false,
                "hideEmail": payload["hideEmail"]
            }))
            .map_err(ApiError::from)?
        } else {
            let (server, token) = self.valid_access_token().await?;
            self.api.create_send(&server, &token, &payload).await?
        };

        let decrypted = decrypt_send(&raw, &user_key, &web_base)?;
        if let Some(rec) = self.active_record.as_mut() {
            rec.encrypted_sync.sends.insert(0, raw);
            update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
        }
        self.sends.insert(0, decrypted.clone());
        Ok(decrypted)
    }

    pub async fn create_file_send(
        &mut self,
        params: &NewFileSendParams,
        file_bytes: &[u8],
    ) -> Result<VaultSend, VaultError> {
        self.require_writable()?;
        let web_base = self.web_vault_base();
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            let (metadata, enc_blob) = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                crate::send::encrypt_new_file_send_with(params, file_bytes, |seed| {
                    session
                        .wrap_send_seed(seed)
                        .map_err(|e| crate::crypto::CryptoError::InvalidFormat(e.to_string()))
                })?
            };
            let enc_file_name = metadata
                .pointer("/file/fileName")
                .and_then(|v| v.as_str())
                .unwrap_or("file.bin")
                .to_string();
            let (server, token) = self.valid_access_token().await?;
            let raw = self
                .api
                .create_file_send(&server, &token, &metadata, enc_blob, &enc_file_name)
                .await?;
            let decrypted = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                session.decrypt_send(&raw, &web_base)?
            };
            if let Some(rec) = self.active_record.as_mut() {
                rec.encrypted_sync.sends.insert(0, raw);
                update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
            }
            self.sends.insert(0, decrypted.clone());
            return Ok(decrypted);
        }
        self.require_v1()?;
        let user_key = self
            .key_ring
            .as_ref()
            .ok_or(VaultError::Locked)?
            .user_key
            .clone();
        let (metadata, enc_blob) = encrypt_new_file_send(params, file_bytes, &user_key)?;
        let enc_file_name = metadata
            .pointer("/file/fileName")
            .and_then(|v| v.as_str())
            .unwrap_or("file.bin")
            .to_string();

        let is_demo = self
            .active_record
            .as_ref()
            .map(|r| r.account.is_demo)
            .unwrap_or(false);
        let raw = if is_demo {
            let id = uuid::Uuid::new_v4().to_string();
            serde_json::from_value(serde_json::json!({
                "id": id,
                "accessId": id.replace('-', "")[..16].to_string(),
                "type": 1,
                "name": metadata["name"],
                "notes": metadata["notes"],
                "key": metadata["key"],
                "file": { "fileName": enc_file_name, "sizeName": format!("{} KB", (file_bytes.len() / 1024).max(1)) },
                "accessCount": 0,
                "maxAccessCount": metadata["maxAccessCount"],
                "deletionDate": metadata["deletionDate"],
                "password": metadata["password"],
                "disabled": false,
                "hideEmail": metadata["hideEmail"]
            }))
            .map_err(ApiError::from)?
        } else {
            let (server, token) = self.valid_access_token().await?;
            self.api
                .create_file_send(&server, &token, &metadata, enc_blob, &enc_file_name)
                .await?
        };

        let decrypted = decrypt_send(&raw, &user_key, &web_base)?;
        if let Some(rec) = self.active_record.as_mut() {
            rec.encrypted_sync.sends.insert(0, raw);
            update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
        }
        self.sends.insert(0, decrypted.clone());
        Ok(decrypted)
    }

    pub async fn update_send(
        &mut self,
        params: &UpdateSendParams,
    ) -> Result<VaultSend, VaultError> {
        self.require_writable()?;
        let existing = self
            .active_record
            .as_ref()
            .and_then(|r| r.encrypted_sync.sends.iter().find(|s| s.id == params.id))
            .cloned()
            .ok_or(VaultError::Api(ApiError::NotFound))?;
        let web_base = self.web_vault_base();
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            let payload = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                let mut seed = session.unwrap_send_seed(&existing.key)?;
                let p = crate::send::encrypt_update_send_with_seed(&existing, params, &seed);
                seed.zeroize();
                p?
            };
            let (server, token) = self.valid_access_token().await?;
            let raw = self
                .api
                .update_send(&server, &token, &params.id, &payload)
                .await?;
            let decrypted = {
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                session.decrypt_send(&raw, &web_base)?
            };
            if let Some(rec) = self.active_record.as_mut() {
                if let Some(pos) = rec
                    .encrypted_sync
                    .sends
                    .iter()
                    .position(|s| s.id == raw.id)
                {
                    rec.encrypted_sync.sends[pos] = raw;
                }
                update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
            }
            if let Some(pos) = self.sends.iter().position(|s| s.id == decrypted.id) {
                self.sends[pos] = decrypted.clone();
            }
            return Ok(decrypted);
        }
        self.require_v1()?;
        let user_key = self
            .key_ring
            .as_ref()
            .ok_or(VaultError::Locked)?
            .user_key
            .clone();
        let payload = encrypt_update_send(&existing, params, &user_key)?;
        let is_demo = self
            .active_record
            .as_ref()
            .map(|r| r.account.is_demo)
            .unwrap_or(false);

        let raw = if is_demo {
            let mut merged = serde_json::to_value(&existing).map_err(ApiError::from)?;
            if let (Some(m), Some(p)) = (merged.as_object_mut(), payload.as_object()) {
                for (k, v) in p {
                    m.insert(k.clone(), v.clone());
                }
            }
            serde_json::from_value(merged).map_err(ApiError::from)?
        } else {
            let (server, token) = self.valid_access_token().await?;
            self.api
                .update_send(&server, &token, &params.id, &payload)
                .await?
        };

        let decrypted = decrypt_send(&raw, &user_key, &web_base)?;
        if let Some(rec) = self.active_record.as_mut() {
            if let Some(pos) = rec
                .encrypted_sync
                .sends
                .iter()
                .position(|s| s.id == raw.id)
            {
                rec.encrypted_sync.sends[pos] = raw;
            }
            update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
        }
        if let Some(pos) = self.sends.iter().position(|s| s.id == decrypted.id) {
            self.sends[pos] = decrypted.clone();
        }
        Ok(decrypted)
    }

    pub async fn delete_send(&mut self, id: &str) -> Result<(), VaultError> {
        self.require_writable()?;
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            if self.v2_session.is_none() {
                return Err(VaultError::Locked);
            }
            let (server, token) = self.valid_access_token().await?;
            match self.api.delete_send(&server, &token, id).await {
                Ok(()) | Err(ApiError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            if let Some(rec) = self.active_record.as_mut() {
                rec.encrypted_sync.sends.retain(|s| s.id != id);
                update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
            }
            self.sends.retain(|s| s.id != id);
            return Ok(());
        }
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let is_demo = self
            .active_record
            .as_ref()
            .map(|r| r.account.is_demo)
            .unwrap_or(false);
        if !is_demo {
            let (server, token) = self.valid_access_token().await?;
            match self.api.delete_send(&server, &token, id).await {
                Ok(()) | Err(ApiError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(rec) = self.active_record.as_mut() {
            rec.encrypted_sync.sends.retain(|s| s.id != id);
            update_account_sends(&rec.id, &rec.encrypted_sync.sends)?;
        }
        self.sends.retain(|s| s.id != id);
        Ok(())
    }

    // --- Encrypted Cipher Attachments (Upload, Download, Delete) ---

    pub async fn upload_attachment(
        &mut self,
        cipher_id: &str,
        file_name: &str,
        file_bytes: &[u8],
    ) -> Result<VaultItem, VaultError> {
        let cipher_id_owned = self.resolve_item_id(cipher_id).to_owned();
        let cipher_id = cipher_id_owned.as_str();
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            self.require_writable()?;
            let (v2_personal, org_raw) = {
                let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
                let v2_personal = rec
                    .encrypted_sync
                    .v2
                    .as_ref()
                    .and_then(|v2| v2.ciphers.iter().find(|c| c.id == cipher_id))
                    .cloned();
                let org_raw = if v2_personal.is_none() {
                    rec.encrypted_sync
                        .ciphers
                        .iter()
                        .find(|c| c.id == cipher_id)
                        .cloned()
                } else {
                    None
                };
                (v2_personal, org_raw)
            };

            if let Some(raw_v2) = v2_personal {
                let (enc_file_name, enc_att_key, enc_blob) = {
                    let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                    session.encrypt_attachment(&raw_v2, file_name, file_bytes)?
                };
                let (server, token) = self.valid_access_token().await?;
                self.api
                    .upload_attachment_raw(
                        &server,
                        &token,
                        cipher_id,
                        &enc_file_name,
                        &enc_att_key,
                        enc_blob,
                    )
                    .await?;
                self.sync().await?;
                return self
                    .items
                    .iter()
                    .chain(self.trashed_items.iter())
                    .find(|i| i.id == cipher_id)
                    .cloned()
                    .ok_or_else(|| VaultError::Custom("同步后未找到更新后的项目".into()));
            } else if let Some(existing_raw) = org_raw {
                let cipher_key = {
                    let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
                    let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                    let org_keys = session.unwrap_org_keys(&rec.encrypted_sync);
                    let org_key = existing_raw
                        .organization_id
                        .as_deref()
                        .and_then(|oid| org_keys.get(oid).cloned())
                        .ok_or_else(|| VaultError::Custom("未找到目标组织的加密密钥".into()))?;
                    if let Some(ek) = existing_raw.key.as_deref() {
                        let b = Zeroizing::new(decrypt_bytes_authenticated(ek, &org_key).map_err(|_| {
                            VaultError::Custom("无法解包组织条目独立密钥".into())
                        })?);
                        SymmetricKey::from_bytes(&b).map_err(|_| {
                            VaultError::Custom("组织条目独立密钥长度无效".into())
                        })?
                    } else {
                        org_key
                    }
                };
                let att_key = SymmetricKey::generate();
                let mut att_key_raw = [0u8; 64];
                att_key_raw[..32].copy_from_slice(&att_key.enc_key);
                att_key_raw[32..].copy_from_slice(&att_key.mac_key);
                let enc_att_key = encrypt_bytes(&att_key_raw, &cipher_key)?;
                att_key_raw.zeroize();

                let enc_file_name = encrypt_string(file_name, &cipher_key)?;
                let enc_blob = encrypt_binary_buffer(file_bytes, &att_key)?;

                let (server, token) = self.valid_access_token().await?;
                self.api
                    .upload_attachment(
                        &server,
                        &token,
                        cipher_id,
                        &enc_file_name,
                        &enc_att_key,
                        enc_blob,
                    )
                    .await?;
                self.sync().await?;
                return self
                    .items
                    .iter()
                    .chain(self.trashed_items.iter())
                    .find(|i| i.id == cipher_id)
                    .cloned()
                    .ok_or_else(|| VaultError::Custom("同步后未找到更新后的组织项目".into()));
            } else {
                return Err(VaultError::Api(ApiError::NotFound));
            }
        }

        self.require_v1()?;
        let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?.clone();
        let existing_raw = self
            .active_record
            .as_ref()
            .and_then(|r| r.encrypted_sync.ciphers.iter().find(|c| c.id == cipher_id))
            .cloned()
            .ok_or(VaultError::Api(ApiError::NotFound))?;

        let cipher_key = crate::mapper::resolve_cipher_key(&existing_raw, &ring)
            .ok_or_else(|| VaultError::Custom("无法解析条目或组织加密密钥".into()))?;

        let att_key = SymmetricKey::generate();
        let mut att_key_raw = [0u8; 64];
        att_key_raw[..32].copy_from_slice(&att_key.enc_key);
        att_key_raw[32..].copy_from_slice(&att_key.mac_key);
        let enc_att_key = encrypt_bytes(&att_key_raw, &cipher_key)?;
        att_key_raw.zeroize();

        let enc_file_name = encrypt_string(file_name, &cipher_key)?;
        let enc_blob = encrypt_binary_buffer(file_bytes, &att_key)?;

        let (server, token) = self.valid_access_token().await?;
        let updated_raw = self
            .api
            .upload_attachment(
                &server,
                &token,
                cipher_id,
                &enc_file_name,
                &enc_att_key,
                enc_blob,
            )
            .await?;
        self.reconcile_cipher_id(cipher_id, updated_raw.clone());
        decrypt_cipher(&updated_raw, &ring)?
            .ok_or_else(|| VaultError::Custom("解密更新后的条目失败".into()))
    }

    pub async fn download_attachment(
        &mut self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<(String, Vec<u8>), VaultError> {
        let cipher_id_owned = self.resolve_item_id(cipher_id).to_owned();
        let cipher_id = cipher_id_owned.as_str();
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            let (v2_personal, org_raw) = {
                let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
                let v2_personal = rec
                    .encrypted_sync
                    .v2
                    .as_ref()
                    .and_then(|v2| v2.ciphers.iter().find(|c| c.id == cipher_id))
                    .cloned();
                let org_raw = if v2_personal.is_none() {
                    rec.encrypted_sync
                        .ciphers
                        .iter()
                        .find(|c| c.id == cipher_id)
                        .cloned()
                } else {
                    None
                };
                (v2_personal, org_raw)
            };

            if let Some(raw_v2) = v2_personal {
                if self.v2_session.is_none() {
                    return Err(VaultError::Locked);
                }
                let (server, token) = self.valid_access_token().await?;
                let info = self
                    .api
                    .get_attachment_download_info(&server, &token, cipher_id, attachment_id)
                    .await?;
                let url = info
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| VaultError::Custom("服务器未返回附件下载地址".into()))?;
                let cached_att = raw_v2
                    .attachments
                    .as_ref()
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter().find(|a| {
                            a.get("id").and_then(|id| id.as_str()) == Some(attachment_id)
                        })
                    });
                let enc_file_name = info
                    .get("fileName")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        cached_att.and_then(|a| a.get("fileName").and_then(|v| v.as_str()))
                    });
                let enc_att_key = info
                    .get("key")
                    .and_then(|v| v.as_str())
                    .or_else(|| cached_att.and_then(|a| a.get("key").and_then(|v| v.as_str())));

                let enc_blob = Zeroizing::new(self.api.download_binary_url(url).await?);
                let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                return session.decrypt_attachment(&raw_v2, enc_file_name, enc_att_key, &enc_blob);
            } else if let Some(existing_raw) = org_raw {
                let cipher_key = {
                    let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
                    let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
                    let org_keys = session.unwrap_org_keys(&rec.encrypted_sync);
                    let org_key = existing_raw
                        .organization_id
                        .as_deref()
                        .and_then(|oid| org_keys.get(oid).cloned())
                        .ok_or_else(|| VaultError::Custom("未找到目标组织的加密密钥".into()))?;
                    if let Some(ek) = existing_raw.key.as_deref() {
                        let b = Zeroizing::new(decrypt_bytes_authenticated(ek, &org_key).map_err(|_| {
                            VaultError::Custom("无法解包组织条目独立密钥".into())
                        })?);
                        SymmetricKey::from_bytes(&b).map_err(|_| {
                            VaultError::Custom("组织条目独立密钥长度无效".into())
                        })?
                    } else {
                        org_key
                    }
                };
                let (server, token) = self.valid_access_token().await?;
                let info = self
                    .api
                    .get_attachment_download_info(&server, &token, cipher_id, attachment_id)
                    .await?;
                let url = info
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| VaultError::Custom("服务器未返回附件下载地址".into()))?;
                let enc_file_name = info.get("fileName").and_then(|v| v.as_str()).or_else(|| {
                    existing_raw
                        .attachments
                        .as_ref()
                        .and_then(|atts| atts.iter().find(|a| a.id == attachment_id))
                        .and_then(|a| a.file_name.as_deref())
                });
                let file_name = crate::crypto::decrypt_string(enc_file_name, &cipher_key)
                    .unwrap_or_else(|_| "attachment.bin".into());
                let att_key_enc = info.get("key").and_then(|v| v.as_str()).or_else(|| {
                    existing_raw
                        .attachments
                        .as_ref()
                        .and_then(|atts| atts.iter().find(|a| a.id == attachment_id))
                        .and_then(|a| a.key.as_deref())
                });
                let decrypt_key = if let Some(ke) = att_key_enc {
                    let kb = Zeroizing::new(decrypt_bytes_authenticated(ke, &cipher_key)?);
                    SymmetricKey::from_bytes(&kb)?
                } else {
                    cipher_key
                };
                let enc_blob = Zeroizing::new(self.api.download_binary_url(url).await?);
                let plain = decrypt_binary_buffer(&enc_blob, &decrypt_key)?;
                return Ok((file_name, plain));
            } else {
                return Err(VaultError::Api(ApiError::NotFound));
            }
        }

        self.require_v1()?;
        let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?.clone();
        let existing_raw = self
            .active_record
            .as_ref()
            .and_then(|r| r.encrypted_sync.ciphers.iter().find(|c| c.id == cipher_id))
            .cloned()
            .ok_or(VaultError::Api(ApiError::NotFound))?;

        let cipher_key = crate::mapper::resolve_cipher_key(&existing_raw, &ring)
            .ok_or_else(|| VaultError::Custom("无法解析条目或组织加密密钥".into()))?;

        let (server, token) = self.valid_access_token().await?;
        let info = self
            .api
            .get_attachment_download_info(&server, &token, cipher_id, attachment_id)
            .await?;

        let url = info
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::Custom("服务器未返回附件下载地址".into()))?;
        let enc_file_name = info.get("fileName").and_then(|v| v.as_str());
        let file_name = crate::crypto::decrypt_string(enc_file_name, &cipher_key)
            .unwrap_or_else(|_| "attachment.bin".into());

        let att_key_enc = info
            .get("key")
            .and_then(|v| v.as_str())
            .or_else(|| {
                existing_raw
                    .attachments
                    .as_ref()
                    .and_then(|atts| atts.iter().find(|a| a.id == attachment_id))
                    .and_then(|a| a.key.as_deref())
            });

        let decrypt_key = if let Some(ke) = att_key_enc {
            let kb = Zeroizing::new(decrypt_bytes_authenticated(ke, &cipher_key)?);
            SymmetricKey::from_bytes(&kb)?
        } else {
            cipher_key
        };

        let enc_blob = Zeroizing::new(self.api.download_binary_url(url).await?);
        let plain = decrypt_binary_buffer(&enc_blob, &decrypt_key)?;
        Ok((file_name, plain))
    }

    pub async fn delete_attachment(
        &mut self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<(), VaultError> {
        let cipher_id_owned = self.resolve_item_id(cipher_id).to_owned();
        let cipher_id = cipher_id_owned.as_str();
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            self.require_writable()?;
            if self.v2_session.is_none() {
                return Err(VaultError::Locked);
            }
            let (server, token) = self.valid_access_token().await?;
            self.api
                .delete_attachment(&server, &token, cipher_id, attachment_id)
                .await?;
            self.sync().await?;
            return Ok(());
        }

        self.require_v1()?;
        let (server, token) = self.valid_access_token().await?;
        self.api
            .delete_attachment(&server, &token, cipher_id, attachment_id)
            .await?;
        self.persist_attachment_deletion(cipher_id, attachment_id)
    }

    fn persist_attachment_deletion(
        &mut self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<(), VaultError> {
        if let Some(rec) = self.active_record.as_mut() {
            if let Some(c) = rec
                .encrypted_sync
                .ciphers
                .iter_mut()
                .find(|c| c.id == cipher_id)
            {
                if let Some(atts) = c.attachments.as_mut() {
                    atts.retain(|a| a.id != attachment_id);
                }
            }
            update_account_sync_preserve_deltas(rec)?;
        }
        if let Some(item) = self.items.iter_mut().find(|i| i.id == cipher_id) {
            item.attachments.retain(|a| a.id != attachment_id);
        }
        Ok(())
    }

    pub async fn send_email_2fa(
        &self,
        server: &ServerConfig,
        email: &str,
        master_password: &str,
    ) -> Result<(), VaultError> {
        let normalized_email = email.trim().to_lowercase();
        let kdf = self.api.prelogin(server, &normalized_email).await?;
        let mk = make_master_key(master_password, &normalized_email, &kdf)?;
        let hash = hash_master_password(master_password, &mk, 1);
        self.api
            .send_email_2fa_login(server, &normalized_email, &hash)
            .await?;
        Ok(())
    }

    /// C06: Disk-backed encrypted persistence verification for passkeys.
    /// Re-reads the committed SQLite encrypted snapshot + `account_cipher_deltas` from disk
    /// and decrypts fresh without consulting in-memory `self.items`.
    pub fn verify_persisted_passkey(
        &self,
        item_id: Option<&str>,
        credential_id: &str,
    ) -> Result<PersistedPasskeyCheck, VaultError> {
        if !self.has_unlocked_keys() {
            return Err(VaultError::Locked);
        }
        let account_id = self.active_account_id().ok_or(VaultError::LoggedOut)?;
        let pending_ops_count = count_pending_ops(account_id);
        let synced = pending_ops_count == 0;
        let cred = credential_id.trim();
        if cred.is_empty() {
            return Ok(PersistedPasskeyCheck {
                persisted: false,
                synced,
                pending_ops_count,
                item_id: None,
            });
        }
        let rec = load_account_by_id(account_id).ok_or(VaultError::LoggedOut)?;
        let target_item_id = item_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| self.id_changes.get(id).map(String::as_str).unwrap_or(id));

        #[cfg(feature = "v2-preview")]
        if rec.encrypted_sync.v2.is_some() {
            let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
            let mut view = session.read(&rec.encrypted_sync, &self.web_vault_base())?;
            let found_id = view
                .items
                .iter()
                .find(|item| {
                    target_item_id.is_none_or(|tid| item.id == tid)
                        && item.login.as_ref().is_some_and(|l| {
                            l.fido2_credentials
                                .iter()
                                .any(|fc| fc.credential_id.trim() == cred)
                        })
                })
                .map(|item| item.id.clone());
            for item in &mut view.items {
                item.zeroize_secrets();
            }
            for item in &mut view.trash {
                item.zeroize_secrets();
            }
            return Ok(PersistedPasskeyCheck {
                persisted: found_id.is_some(),
                synced,
                pending_ops_count,
                item_id: found_id,
            });
        }

        let user_key = self
            .key_ring
            .as_ref()
            .ok_or(VaultError::Locked)?
            .user_key
            .clone();
        let disk_ring = crate::mapper::build_key_ring(user_key, &rec.encrypted_sync);
        let mut found_id: Option<String> = None;
        for raw in &rec.encrypted_sync.ciphers {
            if raw.deleted_date.is_some() {
                continue;
            }
            if let Some(tid) = target_item_id {
                if raw.id != tid {
                    continue;
                }
            }
            if let Ok(Some(mut item)) = decrypt_cipher(raw, &disk_ring) {
                let has_cred = item.login.as_ref().is_some_and(|l| {
                    l.fido2_credentials
                        .iter()
                        .any(|fc| fc.credential_id.trim() == cred)
                });
                let id_clone = if has_cred {
                    Some(item.id.clone())
                } else {
                    None
                };
                item.zeroize_secrets();
                if let Some(matched) = id_clone {
                    found_id = Some(matched);
                    break;
                }
            }
        }
        Ok(PersistedPasskeyCheck {
            persisted: found_id.is_some(),
            synced,
            pending_ops_count,
            item_id: found_id,
        })
    }

    pub fn watchtower_report(&self) -> WatchtowerReport {
        analyze_vault(&self.items)
    }

    fn sort_items(&mut self) {
        self.items.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
    }

    // =========================================================================
    // LOCAL-FIRST 0ms OPTIMISTIC MUTATIONS (Instant UI, Background Sync Queue!)
    // =========================================================================

    pub async fn save_item(&mut self, item: VaultItem) -> Result<VaultItem, VaultError> {
        self.save_item_optimistic(item)
    }

    pub fn save_item_optimistic(&mut self, mut item: VaultItem) -> Result<VaultItem, VaultError> {
        self.require_v1()?;
        // An editor may still have the temporary IDs from before the upload.
        let resolved_id = self.resolve_item_id(&item.id).to_owned();
        item.id = resolved_id;
        if let Some(f) = item.folder_id.as_deref() {
            item.folder_id = Some(self.resolve_item_id(f).to_owned());
        }
        let is_new = item.id.trim().is_empty();
        let existing_raw = if is_new {
            None
        } else {
            self.active_record
                .as_ref()
                .and_then(|r| r.encrypted_sync.ciphers.iter().find(|c| c.id == item.id))
                .cloned()
        };

        if !is_new {
            if let (Some(expected), Some(current)) = (
                item.revision_date.as_deref(),
                existing_raw
                    .as_ref()
                    .and_then(|r| r.revision_date.as_deref()),
            ) {
                if expected != current {
                    return Err(VaultError::Conflict(
                        "Item changed elsewhere. Sync and reopen before saving.".into(),
                    ));
                }
            }
            // C02: Independent local edit generation guard catches stale local copies sharing
            // the same server revisionDate (e.g. two copies from R0 edited before upload).
            let current_local_version = self
                .cipher_local_versions
                .get(&item.id)
                .copied()
                .unwrap_or(0);
            if let Some(incoming_ver) = item.local_version {
                if incoming_ver != current_local_version {
                    return Err(VaultError::Conflict(
                        "Item was modified locally by another edit; reload before saving.".into(),
                    ));
                }
            }
        }

        let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?;
        if let Some(raw) = existing_raw.as_ref() {
            item.archived_date = raw.archived_date.clone();
        }
        let mut payload = encrypt_cipher_request(&item, ring, existing_raw.as_ref())?;
        let pending_rev = if !is_new {
            if let Some(account_id) = self.active_record.as_ref().map(|r| r.id.as_str()) {
                let rev = crate::outbox::pending_server_revision(account_id, &item.id)?;
                if let Some(server_rev) = rev.as_ref() {
                    payload["lastKnownRevisionDate"] = serde_json::Value::String(server_rev.clone());
                }
                rev
            } else {
                None
            }
        } else {
            None
        };

        let now_iso = Utc::now().to_rfc3339();
        let local_id = if is_new {
            format!("local-{}", uuid::Uuid::new_v4())
        } else {
            item.id.clone()
        };

        let mut local_obj = payload.clone();
        local_obj["id"] = serde_json::Value::String(local_id.clone());
        if is_new {
            // Uncreated local item has no server-confirmed revisionDate yet.
            local_obj["revisionDate"] = serde_json::Value::Null;
            local_obj["creationDate"] = serde_json::Value::String(now_iso);
        } else {
            // B03: NEVER overwrite revisionDate with a local clock timestamp. Preserve the
            // server-confirmed revisionDate so subsequent edits after queue drain send the
            // true server revision instead of a local timestamp.
            let preserved_rev = pending_rev
                .or_else(|| existing_raw.as_ref().and_then(|r| r.revision_date.clone()));
            local_obj["revisionDate"] = match preserved_rev {
                Some(rev) => serde_json::Value::String(rev),
                None => serde_json::Value::Null,
            };
            if let Some(cd) = existing_raw.as_ref().and_then(|r| r.creation_date.clone()) {
                local_obj["creationDate"] = serde_json::Value::String(cd);
            }
        }
        if let Some(atts) = existing_raw.as_ref().and_then(|r| r.attachments.clone()) {
            local_obj["attachments"] = serde_json::to_value(atts).unwrap_or(serde_json::Value::Null);
        }
        if let Some(ad) = existing_raw.as_ref().and_then(|r| r.archived_date.clone()) {
            local_obj["archivedDate"] = serde_json::Value::String(ad);
        }

        if let Some(raw) = &existing_raw {
            local_obj["collectionIds"] = serde_json::json!(raw.collection_ids);
            local_obj["edit"] = serde_json::json!(raw.edit);
            local_obj["viewPassword"] = serde_json::json!(raw.view_password);
        } else if item.organization_id.is_some() {
            local_obj["collectionIds"] = serde_json::json!(item.collection_ids);
            local_obj["edit"] = serde_json::json!(true);
            local_obj["viewPassword"] = serde_json::json!(true);
        }
        let local_raw: RawCipher = serde_json::from_value(local_obj).map_err(ApiError::from)?;
        let is_new_org = is_new && item.organization_id.is_some();
        let org_collection_ids = item.collection_ids.clone();
        let mut decrypted = decrypt_cipher(&local_raw, ring)?.unwrap_or_else(|| {
            let mut fallback = item;
            fallback.id = local_id.clone();
            fallback
        });

        let new_local_version = {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let (kind, outbox_payload) = if is_new_org {
                (
                    "create_org_cipher",
                    serde_json::json!({
                        "cipher": payload,
                        "collectionIds": org_collection_ids,
                    })
                    .to_string(),
                )
            } else if is_new {
                ("create_cipher", payload.to_string())
            } else {
                ("update_cipher", payload.to_string())
            };
            crate::outbox::save_cipher(rec, local_raw, kind, &outbox_payload)?
        };
        self.cipher_local_versions
            .insert(decrypted.id.clone(), new_local_version);
        decrypted.local_version = Some(new_local_version);

        if let Some(pos) = self.items.iter().position(|i| i.id == decrypted.id) {
            self.items[pos] = decrypted.clone();
        } else {
            self.items.push(decrypted.clone());
        }
        self.sort_items();

        Ok(decrypted)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_unconfirmed_pending_op(
        &mut self,
        account_id: &str,
        seq: i64,
        discard: bool,
        matched_remote_id: Option<&str>,
        matched_remote_revision: Option<&str>,
        expected_attempts: Option<i64>,
        expected_decision_token: Option<&str>,
    ) -> Result<crate::outbox::ResolvedUnconfirmedOp, VaultError> {
        // C01: In-memory duplicate formal-ID guard before mutating SQLite or RAM.
        if discard && self.active_account_id() == Some(account_id) {
            if let Some(real_id) = matched_remote_id.map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(Some(op)) = crate::outbox::get_pending_op(account_id, seq) {
                    let temp_id = op.target_id.as_deref().unwrap_or("");
                    let owned_in_memory = if op.op_type == "create_folder" {
                        self.folders
                            .iter()
                            .any(|f| f.id == real_id && f.id != temp_id)
                            || self.active_record.as_ref().is_some_and(|r| {
                                r.encrypted_sync
                                    .folders
                                    .iter()
                                    .any(|f| f.id == real_id && f.id != temp_id)
                            })
                    } else {
                        self.items
                            .iter()
                            .chain(&self.trashed_items)
                            .any(|i| i.id == real_id && i.id != temp_id)
                            || self.active_record.as_ref().is_some_and(|r| {
                                r.encrypted_sync
                                    .ciphers
                                    .iter()
                                    .any(|c| c.id == real_id && c.id != temp_id)
                            })
                    };
                    if real_id == temp_id || owned_in_memory {
                        return Err(VaultError::Custom(
                            "Target remote item already exists in your local vault; refusing to overwrite existing item"
                                .into(),
                        ));
                    }
                }
            }
        }
        let resolved = crate::outbox::resolve_unconfirmed_op_with_remap(
            account_id,
            seq,
            discard,
            matched_remote_id,
            matched_remote_revision,
            expected_attempts,
            expected_decision_token,
        )?;
        let matched_rev = matched_remote_revision
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if self.active_account_id() == Some(account_id) {
            self.last_sync_error = None;
            if resolved.discarded {
                if let Some(temp_id) = resolved.target_id.as_deref() {
                    let is_folder = resolved.op_type == "create_folder";
                    if let Some(real_id) = resolved.remapped_to.as_deref() {
                        if self.key_ring.is_some() {
                            self.id_changes
                                .insert(temp_id.to_owned(), real_id.to_owned());
                        }
                        if !is_folder {
                            if let Some(ver) = self.cipher_local_versions.remove(temp_id) {
                                self.cipher_local_versions.insert(real_id.to_owned(), ver);
                            }
                        }
                        for item in self.items.iter_mut().chain(&mut self.trashed_items) {
                            if !is_folder && item.id == temp_id {
                                item.id = real_id.to_owned();
                                if let Some(rev) = matched_rev {
                                    item.revision_date = Some(rev.to_owned());
                                }
                            }
                            if is_folder && item.folder_id.as_deref() == Some(temp_id) {
                                item.folder_id = Some(real_id.to_owned());
                            }
                        }
                        if is_folder {
                            for f in &mut self.folders {
                                if f.id == temp_id {
                                    f.id = real_id.to_owned();
                                }
                            }
                        }
                        if let Some(rec) = self.active_record.as_mut() {
                            if is_folder {
                                for f in &mut rec.encrypted_sync.folders {
                                    if f.id == temp_id {
                                        f.id = real_id.to_owned();
                                    }
                                }
                                for c in &mut rec.encrypted_sync.ciphers {
                                    if c.folder_id.as_deref() == Some(temp_id) {
                                        c.folder_id = Some(real_id.to_owned());
                                    }
                                }
                            } else {
                                for c in &mut rec.encrypted_sync.ciphers {
                                    if c.id == temp_id {
                                        c.id = real_id.to_owned();
                                        if let Some(rev) = matched_rev {
                                            c.revision_date = Some(rev.to_owned());
                                        }
                                    }
                                }
                            }
                        }
                    } else if is_folder {
                        self.folders.retain(|f| f.id != temp_id);
                        for item in self.items.iter_mut().chain(&mut self.trashed_items) {
                            if item.folder_id.as_deref() == Some(temp_id) {
                                item.folder_id = None;
                            }
                        }
                        if let Some(rec) = self.active_record.as_mut() {
                            rec.encrypted_sync.folders.retain(|f| f.id != temp_id);
                            for c in &mut rec.encrypted_sync.ciphers {
                                if c.folder_id.as_deref() == Some(temp_id) {
                                    c.folder_id = None;
                                }
                            }
                        }
                    } else {
                        self.cipher_local_versions.remove(temp_id);
                        self.items.retain(|i| i.id != temp_id);
                        self.trashed_items.retain(|i| i.id != temp_id);
                        if let Some(rec) = self.active_record.as_mut() {
                            rec.encrypted_sync.ciphers.retain(|c| c.id != temp_id);
                        }
                    }
                }
            }
        }
        Ok(resolved)
    }

    pub fn prepare_duplicate_item(orig: &VaultItem) -> VaultItem {
        let mut copy = orig.clone();
        copy.id.clear();
        copy.name = format!("{} (副本)", copy.name);
        copy.favorite = false;
        copy.creation_date = None;
        copy.revision_date = None;
        copy.deleted_date = None;
        copy.archived_date = None;
        copy.attachments.clear();
        copy.password_history.clear();
        copy.local_version = None;
        if let Some(login) = copy.login.as_mut() {
            login.fido2_credentials.clear();
            login.has_passkey = false;
            login.fido2_credentials_modified = false;
            login.password_revision_date = None;
        }
        copy
    }

    pub async fn duplicate_item(&mut self, id: &str) -> Result<VaultItem, VaultError> {
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            self.require_writable()?;
            let orig = self
                .items
                .iter()
                .find(|i| i.id == id)
                .ok_or(VaultError::Api(ApiError::NotFound))?;
            let copy = Self::prepare_duplicate_item(orig);
            if copy.organization_id.is_some() {
                return self.save_org_item_v2(copy).await;
            }
            #[cfg(feature = "v2-create")]
            {
                let new_id = self
                    .change_project_self(crate::ProjectChange::Save {
                        item: Box::new(copy),
                    })
                    .await?;
                return self
                    .items
                    .iter()
                    .find(|i| i.id == new_id)
                    .cloned()
                    .ok_or_else(|| VaultError::Custom("复制后未找到项目".into()));
            }
            #[cfg(not(feature = "v2-create"))]
            {
                return Err(VaultError::Custom(
                    "This build is read-only for V2 accounts.".into(),
                ));
            }
        }
        self.require_v1()?;
        let id = self.resolve_item_id(id).to_owned();
        let orig = self
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or(VaultError::Api(ApiError::NotFound))?;
        let copy = Self::prepare_duplicate_item(orig);
        self.save_item_optimistic(copy)
    }

    pub async fn toggle_favorite(&mut self, id: &str) -> Result<VaultItem, VaultError> {
        self.require_v1()?;
        let id = self.resolve_item_id(id).to_owned();
        let mut item = self
            .items
            .iter()
            .find(|i| i.id == id)
            .cloned()
            .ok_or(VaultError::Api(ApiError::NotFound))?;
        item.favorite = !item.favorite;
        self.save_item_optimistic(item)
    }

    pub fn set_archived(&mut self, id: &str, archived: bool) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.status() != VaultStatus::Unlocked {
            return Err(VaultError::Locked);
        }
        let id = self.resolve_item_id(id).to_owned();
        let item_pos = self
            .items
            .iter()
            .position(|i| i.id == id)
            .ok_or(ApiError::NotFound)?;
        if self.items[item_pos].archived_date.is_some() == archived {
            return Ok(());
        }
        let date = archived.then(|| Utc::now().to_rfc3339());
        let new_ver = {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let pos = rec
                .encrypted_sync
                .ciphers
                .iter()
                .position(|c| c.id == id)
                .ok_or(ApiError::NotFound)?;
            let mut updated = rec.encrypted_sync.ciphers[pos].clone();
            updated.archived_date = date.clone();
            let ver = crate::outbox::commit_cipher_delta(
                &rec.id,
                &id,
                Some(&updated),
                if archived {
                    "archive_cipher"
                } else {
                    "unarchive_cipher"
                },
                Some(&id),
                "{}",
            )?;
            rec.encrypted_sync.ciphers[pos] = updated;
            ver
        };
        self.cipher_local_versions.insert(id, new_ver);
        self.items[item_pos].archived_date = date;
        self.items[item_pos].local_version = Some(new_ver);
        Ok(())
    }

    pub async fn delete_item(&mut self, id: &str) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let id_owned = self.resolve_item_id(id).to_owned();
        let id = id_owned.as_str();
        let now_str = Utc::now().to_rfc3339();
        let new_ver = {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            if let Some(pos) = rec.encrypted_sync.ciphers.iter().position(|c| c.id == id) {
                let mut updated = rec.encrypted_sync.ciphers[pos].clone();
                updated.deleted_date = Some(now_str.clone());
                let ver = crate::outbox::commit_cipher_delta(
                    &rec.id,
                    id,
                    Some(&updated),
                    "soft_delete_cipher",
                    Some(id),
                    "{}",
                )?;
                rec.encrypted_sync.ciphers[pos] = updated;
                Some(ver)
            } else {
                let sync = rec.encrypted_sync.clone();
                crate::outbox::commit(rec, sync, "soft_delete_cipher", Some(id), "{}")?;
                None
            }
        };
        if let Some(ver) = new_ver {
            self.cipher_local_versions.insert(id.to_owned(), ver);
        }
        if let Some(pos) = self.items.iter().position(|i| i.id == id) {
            let mut moved = self.items.remove(pos);
            moved.deleted_date = Some(now_str);
            if let Some(ver) = new_ver {
                moved.local_version = Some(ver);
            }
            self.trashed_items.insert(0, moved);
        }
        Ok(())
    }

    pub async fn restore_item(&mut self, id: &str) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let id_owned = self.resolve_item_id(id).to_owned();
        let id = id_owned.as_str();
        let new_ver = {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            if let Some(pos) = rec.encrypted_sync.ciphers.iter().position(|c| c.id == id) {
                let mut updated = rec.encrypted_sync.ciphers[pos].clone();
                updated.deleted_date = None;
                let ver = crate::outbox::commit_cipher_delta(
                    &rec.id,
                    id,
                    Some(&updated),
                    "restore_cipher",
                    Some(id),
                    "{}",
                )?;
                rec.encrypted_sync.ciphers[pos] = updated;
                Some(ver)
            } else {
                let sync = rec.encrypted_sync.clone();
                crate::outbox::commit(rec, sync, "restore_cipher", Some(id), "{}")?;
                None
            }
        };
        if let Some(ver) = new_ver {
            self.cipher_local_versions.insert(id.to_owned(), ver);
        }
        if let Some(pos) = self.trashed_items.iter().position(|i| i.id == id) {
            let mut restored = self.trashed_items.remove(pos);
            restored.deleted_date = None;
            if let Some(ver) = new_ver {
                restored.local_version = Some(ver);
            }
            self.items.push(restored);
            self.sort_items();
        }
        Ok(())
    }

    pub async fn permanent_delete_item(&mut self, id: &str) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let id_owned = self.resolve_item_id(id).to_owned();
        let id = id_owned.as_str();
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            crate::outbox::commit_cipher_delta(
                &rec.id,
                id,
                None,
                "permanent_delete_cipher",
                Some(id),
                "{}",
            )?;
            rec.encrypted_sync.ciphers.retain(|c| c.id != id);
        }
        self.cipher_local_versions.remove(id);
        self.trashed_items.retain(|i| i.id != id);
        self.items.retain(|i| i.id != id);
        Ok(())
    }

    pub fn batch_move_folder(
        &mut self,
        ids: &[String],
        folder_id: Option<String>,
    ) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        if ids.is_empty() {
            return Ok(());
        }
        let resolved_ids: Vec<String> = ids
            .iter()
            .map(|id| self.resolve_item_id(id).to_owned())
            .collect();
        let resolved_folder_id = folder_id.map(|fid| self.resolve_item_id(&fid).to_owned());
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let mut sync = rec.encrypted_sync.clone();
            for c in &mut sync.ciphers {
                if resolved_ids.iter().any(|id| id == &c.id) {
                    c.folder_id = resolved_folder_id.clone();
                }
            }
            let payload = serde_json::json!({ "ids": resolved_ids, "folderId": resolved_folder_id });
            crate::outbox::commit(rec, sync, "move_ciphers_folder", None, &payload.to_string())?;
        }
        for item in &mut self.items {
            if resolved_ids.iter().any(|id| id == &item.id) {
                item.folder_id = resolved_folder_id.clone();
            }
        }
        Ok(())
    }

    pub fn batch_soft_delete(&mut self, ids: &[String]) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        if ids.is_empty() {
            return Ok(());
        }
        let resolved_ids: Vec<String> = ids
            .iter()
            .map(|id| self.resolve_item_id(id).to_owned())
            .collect();
        let now_str = Utc::now().to_rfc3339();
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let mut sync = rec.encrypted_sync.clone();
            for c in &mut sync.ciphers {
                if resolved_ids.iter().any(|id| id == &c.id) {
                    c.deleted_date = Some(now_str.clone());
                }
            }
            let payload = serde_json::json!({ "ids": resolved_ids });
            crate::outbox::commit(
                rec,
                sync,
                "soft_delete_ciphers_batch",
                None,
                &payload.to_string(),
            )?;
        }
        let mut remaining = Vec::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            if resolved_ids.iter().any(|id| id == &item.id) {
                item.deleted_date = Some(now_str.clone());
                self.trashed_items.insert(0, item);
            } else {
                remaining.push(item);
            }
        }
        self.items = remaining;
        Ok(())
    }

    pub fn empty_trash(&mut self) -> Result<usize, VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let ids: Vec<String> = self.trashed_items.iter().map(|i| i.id.clone()).collect();
        let count = ids.len();
        if ids.is_empty() {
            return Ok(0);
        }
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let mut sync = rec.encrypted_sync.clone();
            sync.ciphers.retain(|c| !ids.iter().any(|id| id == &c.id));
            let payload = serde_json::json!({ "ids": ids });
            crate::outbox::commit(
                rec,
                sync,
                "permanent_delete_ciphers_batch",
                None,
                &payload.to_string(),
            )?;
        }
        for item in &mut self.trashed_items {
            item.zeroize_secrets();
        }
        self.trashed_items.clear();
        Ok(count)
    }

    /// Share a personal item to an Organization and assign Collections (re-encrypts under Org Key!).
    pub fn is_org_item(&self, id: &str) -> bool {
        let id = self.resolve_item_id(id);
        self.items
            .iter()
            .chain(self.trashed_items.iter())
            .any(|i| i.id == id && i.organization_id.is_some())
    }

    #[cfg(feature = "v2-preview")]
    pub async fn save_org_item_v2(&mut self, item: VaultItem) -> Result<VaultItem, VaultError> {
        self.require_writable()?;
        let org_id = item
            .organization_id
            .as_deref()
            .ok_or_else(|| VaultError::Custom("缺少目标组织 ID".into()))?;
        let ring = {
            let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
            let org_keys = session.unwrap_org_keys(&rec.encrypted_sync);
            if !org_keys.contains_key(org_id) {
                return Err(VaultError::Custom("未找到目标组织的加密密钥".into()));
            }
            crate::mapper::KeyRing {
                user_key: SymmetricKey::generate(),
                org_keys,
            }
        };
        let existing_raw = if item.id.is_empty() {
            None
        } else {
            self.active_record
                .as_ref()
                .and_then(|r| r.encrypted_sync.ciphers.iter().find(|c| c.id == item.id))
                .cloned()
        };
        if !item.id.is_empty() {
            if let (Some(expected), Some(current)) = (
                item.revision_date.as_deref(),
                existing_raw
                    .as_ref()
                    .and_then(|r| r.revision_date.as_deref()),
            ) {
                if expected != current {
                    return Err(VaultError::Custom(
                        "CONFLICT: Item changed elsewhere. Sync and reopen before saving.".into(),
                    ));
                }
            }
        }
        let payload = encrypt_cipher_request(&item, &ring, existing_raw.as_ref())?;
        let (server, token) = self.valid_access_token().await?;
        let saved_raw = if item.id.is_empty() {
            self.api
                .create_org_cipher(&server, &token, &payload, &item.collection_ids)
                .await?
        } else {
            self.api
                .update_cipher(&server, &token, &item.id, &payload)
                .await
                .map_err(|e| match e {
                    ApiError::Http { status, ref body }
                        if status == 409
                            || (status == 400
                                && (body.to_lowercase().contains("revision")
                                    || body.to_lowercase().contains("out of date")
                                    || body.to_lowercase().contains("modified"))) =>
                    {
                        VaultError::Custom(
                            "CONFLICT: Item changed elsewhere. Sync and reopen before saving."
                                .into(),
                        )
                    }
                    other => VaultError::Api(other),
                })?
        };
        let saved_id = saved_raw.id.clone();
        self.sync().await?;
        self.items
            .iter()
            .find(|i| i.id == saved_id)
            .cloned()
            .ok_or_else(|| VaultError::Custom("同步后未找到组织项目".into()))
    }

    #[cfg(feature = "v2-preview")]
    fn build_org_share_payload_v2(
        &self,
        item_id: &str,
        organization_id: &str,
        collection_ids: &[String],
    ) -> Result<serde_json::Value, VaultError> {
        self.require_writable()?;
        let mut item = self
            .items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or(VaultError::Api(ApiError::NotFound))?;
        let has_raw_attachments = self
            .active_record
            .as_ref()
            .and_then(|r| r.encrypted_sync.v2.as_ref())
            .and_then(|v2| v2.ciphers.iter().find(|c| c.id == item_id))
            .and_then(|c| c.attachments.as_ref())
            .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty));
        if has_raw_attachments || !item.attachments.is_empty() {
            return Err(VaultError::Custom(
                "UNSUPPORTED_ORG_TRANSFER: Items with attachments must be moved to an organization using the Web Vault to avoid losing attached files.".into(),
            ));
        }
        let ring = {
            let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
            let org_keys = session.unwrap_org_keys(&rec.encrypted_sync);
            if !org_keys.contains_key(organization_id) {
                return Err(VaultError::Custom("未找到目标组织的加密密钥".into()));
            }
            crate::mapper::KeyRing {
                user_key: SymmetricKey::generate(),
                org_keys,
            }
        };
        item.organization_id = Some(organization_id.to_string());
        item.collection_ids = collection_ids.to_vec();
        if let Some(login) = item.login.as_mut() {
            if !login.fido2_credentials.is_empty() {
                login.fido2_credentials_modified = true;
            }
        }
        Ok(encrypt_cipher_request(&item, &ring, None)?)
    }

    #[cfg(feature = "v2-preview")]
    pub async fn share_item_to_org_v2(
        &mut self,
        item_id: &str,
        organization_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<VaultItem, VaultError> {
        let cipher_payload =
            self.build_org_share_payload_v2(item_id, organization_id, &collection_ids)?;
        let (server, token) = self.valid_access_token().await?;
        self.api
            .share_cipher(&server, &token, item_id, &cipher_payload, &collection_ids)
            .await?;
        self.sync().await?;
        self.items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or_else(|| VaultError::Custom("共享后未找到项目".into()))
    }

    #[cfg(feature = "v2-preview")]
    pub async fn batch_move_folder_org_v2(
        &mut self,
        org_ids: &[String],
        folder_id: Option<String>,
    ) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.v2_session.is_none() {
            return Err(VaultError::Locked);
        }
        if org_ids.is_empty() {
            return Ok(());
        }
        let folder_id = folder_id.filter(|f| !f.trim().is_empty());
        let (server, token) = self.valid_access_token().await?;
        self.api
            .move_ciphers_folder(&server, &token, org_ids, folder_id.as_deref())
            .await?;
        self.sync().await?;
        Ok(())
    }

    #[cfg(feature = "v2-preview")]
    pub async fn batch_soft_delete_org_v2(&mut self, org_ids: &[String]) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.v2_session.is_none() {
            return Err(VaultError::Locked);
        }
        if org_ids.is_empty() {
            return Ok(());
        }
        let (server, token) = self.valid_access_token().await?;
        self.api
            .soft_delete_ciphers_batch(&server, &token, org_ids)
            .await?;
        self.sync().await?;
        Ok(())
    }

    #[cfg(feature = "v2-preview")]
    pub async fn batch_move_folder_v2(
        &mut self,
        ids: &[String],
        folder_id: Option<String>,
    ) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.v2_session.is_none() {
            return Err(VaultError::Locked);
        }
        let (personal_ids, org_ids) = self.split_v2_batch_ids(ids)?;
        if !personal_ids.is_empty() {
            #[cfg(feature = "v2-create")]
            {
                self.change_project_self(crate::ProjectChange::BatchMoveFolder {
                    ids: personal_ids,
                    folder_id: folder_id.clone(),
                })
                .await?;
            }
            #[cfg(not(feature = "v2-create"))]
            {
                return Err(VaultError::Custom(
                    "This build is read-only for V2 accounts.".into(),
                ));
            }
        }
        if !org_ids.is_empty() {
            self.batch_move_folder_org_v2(&org_ids, folder_id).await?;
        }
        Ok(())
    }

    #[cfg(feature = "v2-preview")]
    pub async fn batch_soft_delete_v2(&mut self, ids: &[String]) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.v2_session.is_none() {
            return Err(VaultError::Locked);
        }
        let (personal_ids, org_ids) = self.split_v2_batch_ids(ids)?;
        if !personal_ids.is_empty() {
            #[cfg(feature = "v2-create")]
            {
                self.change_project_self(crate::ProjectChange::BatchSoftDelete {
                    ids: personal_ids,
                })
                .await?;
            }
            #[cfg(not(feature = "v2-create"))]
            {
                return Err(VaultError::Custom(
                    "This build is read-only for V2 accounts.".into(),
                ));
            }
        }
        if !org_ids.is_empty() {
            self.batch_soft_delete_org_v2(&org_ids).await?;
        }
        Ok(())
    }

    #[cfg(feature = "v2-preview")]
    pub async fn update_item_collections_v2(
        &mut self,
        item_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.v2_session.is_none() {
            return Err(VaultError::Locked);
        }
        let (server, token) = self.valid_access_token().await?;
        self.api
            .update_cipher_collections(&server, &token, item_id, &collection_ids)
            .await?;
        self.sync().await?;
        Ok(())
    }

    #[cfg(feature = "v2-preview")]
    pub async fn org_item_action_v2(
        &mut self,
        id: &str,
        action: &str,
        flag: bool,
    ) -> Result<(), VaultError> {
        self.require_writable()?;
        if self.v2_session.is_none() {
            return Err(VaultError::Locked);
        }
        let (server, token) = self.valid_access_token().await?;
        match action {
            "favorite" => {
                let folder_id = self
                    .items
                    .iter()
                    .find(|i| i.id == id)
                    .and_then(|i| i.folder_id.clone());
                self.api
                    .update_cipher_partial(&server, &token, id, flag, folder_id.as_deref())
                    .await?;
            }
            "archive" => {
                self.api.set_cipher_archive(&server, &token, id, flag).await?;
            }
            "trash" => {
                if flag {
                    self.api.soft_delete_cipher(&server, &token, id).await?;
                } else {
                    self.api.restore_cipher(&server, &token, id).await?;
                }
            }
            "permanent_delete" => {
                let is_trashed = self
                    .trashed_items
                    .iter()
                    .any(|i| i.id == id && i.deleted_date.is_some());
                if !is_trashed {
                    return Err(VaultError::Custom(
                        "只能彻底删除回收站中的项目，请先移入回收站".into(),
                    ));
                }
                self.api.permanent_delete_cipher(&server, &token, id).await?;
            }
            _ => return Err(VaultError::Custom("未知操作".into())),
        }
        self.sync().await?;
        Ok(())
    }

    pub fn share_item_to_org(
        &mut self,
        item_id: &str,
        organization_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<VaultItem, VaultError> {
        self.require_v1()?;
        let item_id_owned = self.resolve_item_id(item_id).to_owned();
        let item_id = item_id_owned.as_str();
        let mut item = self
            .items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or(VaultError::Api(ApiError::NotFound))?;
        let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?;
        if !ring.org_keys.contains_key(organization_id) {
            return Err(VaultError::Custom("未找到目标组织的加密密钥".into()));
        }
        item.organization_id = Some(organization_id.to_string());
        item.collection_ids = collection_ids.clone();

        // Encrypt fresh under org_key (pass None for existing_raw so cipher is re-encrypted with org key)
        let cipher_payload = encrypt_cipher_request(&item, ring, None)?;
        let new_ver = {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let payload = serde_json::json!({
                "cipher": cipher_payload,
                "collectionIds": collection_ids,
            });
            if let Some(pos) = rec.encrypted_sync.ciphers.iter().position(|c| c.id == item_id) {
                let existing = &rec.encrypted_sync.ciphers[pos];
                let mut encrypted: RawCipher = serde_json::from_value({
                    let mut raw = cipher_payload.clone();
                    raw["id"] = serde_json::json!(item_id);
                    raw
                })
                .map_err(ApiError::from)?;
                encrypted.attachments = existing.attachments.clone();
                encrypted.creation_date = existing.creation_date.clone();
                encrypted.revision_date = existing.revision_date.clone();
                encrypted.archived_date = existing.archived_date.clone();
                encrypted.collection_ids = Some(collection_ids.clone());
                let new_ver = crate::outbox::commit_cipher_delta(
                    &rec.id,
                    item_id,
                    Some(&encrypted),
                    "share_cipher",
                    Some(item_id),
                    &payload.to_string(),
                )?;
                rec.encrypted_sync.ciphers[pos] = encrypted;
                Some(new_ver)
            } else {
                let sync = rec.encrypted_sync.clone();
                crate::outbox::commit(
                    rec,
                    sync,
                    "share_cipher",
                    Some(item_id),
                    &payload.to_string(),
                )?;
                None
            }
        };
        if let Some(ver) = new_ver {
            self.cipher_local_versions.insert(item_id.to_owned(), ver);
            item.local_version = Some(ver);
        }
        if let Some(pos) = self.items.iter().position(|i| i.id == item_id) {
            self.items[pos] = item.clone();
        }
        Ok(item)
    }

    pub fn update_item_collections(
        &mut self,
        item_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let item_id_owned = self.resolve_item_id(item_id).to_owned();
        let item_id = item_id_owned.as_str();
        let new_ver = {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let payload = serde_json::json!({ "collectionIds": collection_ids });
            if let Some(pos) = rec.encrypted_sync.ciphers.iter().position(|c| c.id == item_id) {
                let mut updated = rec.encrypted_sync.ciphers[pos].clone();
                updated.collection_ids = Some(collection_ids.clone());
                let ver = crate::outbox::commit_cipher_delta(
                    &rec.id,
                    item_id,
                    Some(&updated),
                    "update_collections",
                    Some(item_id),
                    &payload.to_string(),
                )?;
                rec.encrypted_sync.ciphers[pos] = updated;
                Some(ver)
            } else {
                let sync = rec.encrypted_sync.clone();
                crate::outbox::commit(
                    rec,
                    sync,
                    "update_collections",
                    Some(item_id),
                    &payload.to_string(),
                )?;
                None
            }
        };
        if let Some(ver) = new_ver {
            self.cipher_local_versions.insert(item_id.to_owned(), ver);
        }
        if let Some(item) = self.items.iter_mut().find(|i| i.id == item_id) {
            item.collection_ids = collection_ids.clone();
            if let Some(ver) = new_ver {
                item.local_version = Some(ver);
            }
        }
        Ok(())
    }

    pub async fn create_folder(&mut self, name: &str) -> Result<VaultFolder, VaultError> {
        self.require_v1()?;
        let trimmed = name.trim();
        let enc_name = {
            let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?;
            encrypt_string(trimmed, &ring.user_key)?
        };
        let local_id = format!("local-folder-{}", uuid::Uuid::new_v4());
        let raw_folder = RawFolder {
            id: local_id.clone(),
            name: enc_name.clone(),
            revision_date: Some(Utc::now().to_rfc3339()),
        };
        let folder = VaultFolder {
            id: local_id.clone(),
            name: trimmed.to_string(),
        };
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let mut sync = rec.encrypted_sync.clone();
            sync.folders.push(raw_folder);
            let payload = serde_json::json!({ "name": enc_name });
            crate::outbox::commit(
                rec,
                sync,
                "create_folder",
                Some(&local_id),
                &payload.to_string(),
            )?;
        }
        self.folders.push(folder.clone());
        self.folders
            .sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(folder)
    }

    pub async fn rename_folder(
        &mut self,
        id: &str,
        new_name: &str,
    ) -> Result<VaultFolder, VaultError> {
        self.require_v1()?;
        let id_owned = self.resolve_item_id(id).to_owned();
        let id = id_owned.as_str();
        let trimmed = new_name.trim();
        let enc_name = {
            let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?;
            encrypt_string(trimmed, &ring.user_key)?
        };
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let mut sync = rec.encrypted_sync.clone();
            if let Some(rf) = sync.folders.iter_mut().find(|f| f.id == id) {
                rf.name = enc_name.clone();
            }
            let payload = serde_json::json!({ "name": enc_name });
            crate::outbox::commit(rec, sync, "rename_folder", Some(id), &payload.to_string())?;
        }
        let mut updated = VaultFolder {
            id: id.to_string(),
            name: trimmed.to_string(),
        };
        if let Some(f) = self.folders.iter_mut().find(|f| f.id == id) {
            f.name = trimmed.to_string();
            updated = f.clone();
        }
        self.folders
            .sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(updated)
    }

    pub async fn delete_folder(&mut self, id: &str) -> Result<(), VaultError> {
        self.require_v1()?;
        if self.key_ring.is_none() {
            return Err(VaultError::Locked);
        }
        let id_owned = self.resolve_item_id(id).to_owned();
        let id = id_owned.as_str();
        {
            let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
            let mut sync = rec.encrypted_sync.clone();
            sync.folders.retain(|f| f.id != id);
            for c in &mut sync.ciphers {
                if c.folder_id.as_deref() == Some(id) {
                    c.folder_id = None;
                }
            }
            crate::outbox::commit(rec, sync, "delete_folder", Some(id), "{}")?;
        }
        self.folders.retain(|f| f.id != id);
        for item in &mut self.items {
            if item.folder_id.as_deref() == Some(id) {
                item.folder_id = None;
            }
        }
        Ok(())
    }

    pub fn search_items(&self, query: &str) -> Vec<VaultItem> {
        self.search_items_filtered(query, false)
    }

    pub fn search_items_filtered(&self, query: &str, exclude_reprompt: bool) -> Vec<VaultItem> {
        let q = query.trim().to_lowercase();
        self.items
            .iter()
            .filter(|i| {
                if exclude_reprompt && i.reprompt {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                i.name.to_lowercase().contains(&q)
                    || i.subtitle().to_lowercase().contains(&q)
                    || i.notes.to_lowercase().contains(&q)
                    || i.login
                        .as_ref()
                        .map(|l| l.uris.iter().any(|u| u.to_lowercase().contains(&q)))
                        .unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    pub fn exportable_items(&self) -> Vec<VaultItem> {
        self.items.iter().filter(|i| !i.reprompt).cloned().collect()
    }

    /// Match Login items for a web domain/origin or Android package name (`androidapp://<pkg>`),
    /// strictly enforcing Bitwarden's 6 URI match modes and excluding archived/deleted items.
    pub fn match_items_for_origin(
        &self,
        web_domain: Option<&str>,
        android_package: Option<&str>,
    ) -> Vec<VaultItem> {
        self.match_items_for_origin_filtered(web_domain, android_package, false)
    }

    pub fn match_items_for_origin_non_reprompt(
        &self,
        web_domain: Option<&str>,
        android_package: Option<&str>,
    ) -> Vec<VaultItem> {
        self.match_items_for_origin_filtered(web_domain, android_package, true)
    }

    pub fn match_items_for_origin_filtered(
        &self,
        web_domain: Option<&str>,
        android_package: Option<&str>,
        exclude_reprompt: bool,
    ) -> Vec<VaultItem> {
        let target_raw = web_domain
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let target_url = target_raw.and_then(parse_web_url_loose);
        let target_host = target_url
            .as_ref()
            .and_then(|u| u.host_str())
            .map(normalize_host);
        let target_base = target_host.as_deref().map(extract_base_domain);
        let target_pkg_uri = android_package
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("androidapp://{}", p.to_lowercase()));

        self.items
            .iter()
            .filter(|item| {
                if exclude_reprompt && item.reprompt {
                    return false;
                }
                if item.archived_date.is_some() || item.deleted_date.is_some() {
                    return false;
                }
                let Some(login) = &item.login else {
                    return false;
                };

                let fallback_uris: Vec<crate::types::DecryptedUri>;
                let candidates: &[crate::types::DecryptedUri] = if !login.uri_items.is_empty() {
                    &login.uri_items
                } else {
                    fallback_uris = login
                        .uris
                        .iter()
                        .map(|u| crate::types::DecryptedUri {
                            uri: u.clone(),
                            match_type: None,
                        })
                        .collect();
                    &fallback_uris
                };

                for entry in candidates {
                    // Mode 5 (Never): never auto-match
                    if entry.match_type == Some(5) {
                        continue;
                    }
                    let stored_raw = entry.uri.trim();
                    if stored_raw.is_empty() {
                        continue;
                    }
                    let stored_lower = stored_raw.to_lowercase();

                    // Strict Android package match (`androidapp://<pkg>` exact, case-insensitive)
                    if let Some(pkg_uri) = &target_pkg_uri {
                        if stored_lower == *pkg_uri {
                            return true;
                        }
                    }

                    // Web domain / origin matching
                    let Some(target_str) = target_raw else {
                        continue;
                    };
                    if stored_lower.starts_with("androidapp://") {
                        continue;
                    }

                    let matched = match entry.match_type {
                        // Default (None) / BaseDomain (0)
                        None | Some(0) => {
                            if let (Some(tb), Some(stored_url)) =
                                (&target_base, parse_web_url_loose(stored_raw))
                            {
                                stored_url
                                    .host_str()
                                    .map(normalize_host)
                                    .is_some_and(|sh| extract_base_domain(&sh) == *tb)
                            } else {
                                false
                            }
                        }
                        // Host (1): exact case-insensitive host (+ explicit port if specified on stored URI)
                        Some(1) => {
                            if let (Some(th), Some(turl), Some(surl)) =
                                (&target_host, &target_url, parse_web_url_loose(stored_raw))
                            {
                                let sh = surl.host_str().map(normalize_host);
                                if sh.as_deref() != Some(th.as_str()) {
                                    false
                                } else if let Some(stored_port) = surl.port() {
                                    turl.port_or_known_default() == Some(stored_port)
                                } else {
                                    true
                                }
                            } else {
                                false
                            }
                        }
                        // StartsWith (2): case-insensitive prefix match against target origin/URL
                        Some(2) => {
                            let target_lower = target_str.to_lowercase();
                            target_lower.starts_with(&stored_lower)
                                || (!target_lower.contains("://")
                                    && format!("https://{target_lower}").starts_with(&stored_lower))
                        }
                        // Exact (3): exact match against target origin/URL (normalizing trailing slash for bare host)
                        Some(3) => norm_exact_uri(stored_raw) == norm_exact_uri(target_str),
                        // RegEx (4): safe bounded case-insensitive regex match
                        Some(4) => safe_regex_match_ci(stored_raw, target_str),
                        // Unknown match mode -> fail closed
                        _ => false,
                    };
                    if matched {
                        return true;
                    }
                }
                false
            })
            .cloned()
            .collect()
    }
}

fn parse_web_url_loose(raw: &str) -> Option<url::Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme == "http" || scheme == "https" {
            return Some(parsed);
        }
        return None;
    }
    url::Url::parse(&format!("https://{trimmed}")).ok()
}

fn normalize_host(host: &str) -> String {
    crate::psl::normalize_host(host)
}

fn norm_exact_uri(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(u) = url::Url::parse(trimmed) {
        let s = u.as_str();
        if u.path() == "/" && u.query().is_none() && u.fragment().is_none() {
            return s.trim_end_matches('/').to_string();
        }
        return s.to_string();
    }
    trimmed.trim_end_matches('/').to_string()
}

fn extract_base_domain(host: &str) -> String {
    crate::psl::extract_base_domain(host)
}

#[derive(Debug, Clone)]
enum RxClassItem {
    Single(char),
    Range(char, char),
    Digit,
    Word,
    Space,
}

#[derive(Debug, Clone)]
enum RxNode {
    Seq(Vec<RxNode>),
    Alt(Vec<RxNode>),
    Repeat {
        node: Box<RxNode>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
    AnchorStart,
    AnchorEnd,
    Any,
    Char(char),
    Class {
        negated: bool,
        items: Vec<RxClassItem>,
    },
}

fn parse_rx(chars: &[char], pos: &mut usize, depth: usize) -> Option<RxNode> {
    if depth > 16 {
        return None;
    }
    let mut branches = Vec::new();
    loop {
        branches.push(parse_rx_seq(chars, pos, depth)?);
        if *pos < chars.len() && chars[*pos] == '|' {
            *pos += 1;
        } else {
            break;
        }
    }
    if branches.len() == 1 {
        Some(branches.pop().unwrap())
    } else {
        Some(RxNode::Alt(branches))
    }
}

fn parse_rx_seq(chars: &[char], pos: &mut usize, depth: usize) -> Option<RxNode> {
    let mut items = Vec::new();
    while *pos < chars.len() {
        let ch = chars[*pos];
        if ch == '|' || ch == ')' {
            break;
        }
        let atom = match ch {
            '^' => {
                *pos += 1;
                RxNode::AnchorStart
            }
            '$' => {
                *pos += 1;
                RxNode::AnchorEnd
            }
            '.' => {
                *pos += 1;
                RxNode::Any
            }
            '(' => {
                *pos += 1;
                if *pos + 1 < chars.len() && chars[*pos] == '?' && chars[*pos + 1] == ':' {
                    *pos += 2;
                }
                let inner = parse_rx(chars, pos, depth + 1)?;
                if *pos >= chars.len() || chars[*pos] != ')' {
                    return None;
                }
                *pos += 1;
                inner
            }
            '[' => {
                *pos += 1;
                let negated = if *pos < chars.len() && chars[*pos] == '^' {
                    *pos += 1;
                    true
                } else {
                    false
                };
                let mut cls = Vec::new();
                while *pos < chars.len() && chars[*pos] != ']' {
                    let c = if chars[*pos] == '\\' {
                        *pos += 1;
                        if *pos >= chars.len() {
                            return None;
                        }
                        let esc = chars[*pos];
                        *pos += 1;
                        match esc {
                            'd' => {
                                cls.push(RxClassItem::Digit);
                                continue;
                            }
                            'w' => {
                                cls.push(RxClassItem::Word);
                                continue;
                            }
                            's' => {
                                cls.push(RxClassItem::Space);
                                continue;
                            }
                            other => other,
                        }
                    } else {
                        let c = chars[*pos];
                        *pos += 1;
                        c
                    };
                    if *pos + 1 < chars.len() && chars[*pos] == '-' && chars[*pos + 1] != ']' {
                        *pos += 1;
                        let end = if chars[*pos] == '\\' && *pos + 1 < chars.len() {
                            *pos += 1;
                            let e = chars[*pos];
                            *pos += 1;
                            e
                        } else {
                            let e = chars[*pos];
                            *pos += 1;
                            e
                        };
                        cls.push(RxClassItem::Range(c, end));
                    } else {
                        cls.push(RxClassItem::Single(c));
                    }
                }
                if *pos >= chars.len() || chars[*pos] != ']' {
                    return None;
                }
                *pos += 1;
                RxNode::Class {
                    negated,
                    items: cls,
                }
            }
            '\\' => {
                *pos += 1;
                if *pos >= chars.len() {
                    return None;
                }
                let esc = chars[*pos];
                *pos += 1;
                match esc {
                    'd' => RxNode::Class {
                        negated: false,
                        items: vec![RxClassItem::Digit],
                    },
                    'D' => RxNode::Class {
                        negated: true,
                        items: vec![RxClassItem::Digit],
                    },
                    'w' => RxNode::Class {
                        negated: false,
                        items: vec![RxClassItem::Word],
                    },
                    'W' => RxNode::Class {
                        negated: true,
                        items: vec![RxClassItem::Word],
                    },
                    's' => RxNode::Class {
                        negated: false,
                        items: vec![RxClassItem::Space],
                    },
                    'S' => RxNode::Class {
                        negated: true,
                        items: vec![RxClassItem::Space],
                    },
                    other => RxNode::Char(other),
                }
            }
            '*' | '+' | '?' => return None,
            other => {
                *pos += 1;
                RxNode::Char(other)
            }
        };

        let quantified = if *pos < chars.len() && matches!(chars[*pos], '*' | '+' | '?') {
            let (min, max) = match chars[*pos] {
                '*' => (0, None),
                '+' => (1, None),
                '?' => (0, Some(1)),
                _ => unreachable!(),
            };
            *pos += 1;
            let lazy = if *pos < chars.len() && chars[*pos] == '?' {
                *pos += 1;
                true
            } else {
                false
            };
            RxNode::Repeat {
                node: Box::new(atom),
                min,
                max,
                lazy,
            }
        } else {
            atom
        };
        items.push(quantified);
    }
    Some(RxNode::Seq(items))
}

fn rx_class_matches(ch: char, negated: bool, items: &[RxClassItem]) -> bool {
    let hit = items.iter().any(|it| match it {
        RxClassItem::Single(c) => *c == ch,
        RxClassItem::Range(a, b) => ch >= *a && ch <= *b,
        RxClassItem::Digit => ch.is_ascii_digit(),
        RxClassItem::Word => ch.is_ascii_alphanumeric() || ch == '_',
        RxClassItem::Space => ch.is_whitespace(),
    });
    if negated { !hit } else { hit }
}

fn rx_eval(node: &RxNode, text: &[char], idx: usize, budget: &mut usize) -> Vec<usize> {
    if *budget == 0 {
        return Vec::new();
    }
    *budget -= 1;
    match node {
        RxNode::AnchorStart => {
            if idx == 0 {
                vec![idx]
            } else {
                vec![]
            }
        }
        RxNode::AnchorEnd => {
            if idx == text.len() {
                vec![idx]
            } else {
                vec![]
            }
        }
        RxNode::Any => {
            if idx < text.len() {
                vec![idx + 1]
            } else {
                vec![]
            }
        }
        RxNode::Char(c) => {
            if idx < text.len() && text[idx] == *c {
                vec![idx + 1]
            } else {
                vec![]
            }
        }
        RxNode::Class { negated, items } => {
            if idx < text.len() && rx_class_matches(text[idx], *negated, items) {
                vec![idx + 1]
            } else {
                vec![]
            }
        }
        RxNode::Seq(nodes) => {
            let mut states = vec![idx];
            for n in nodes {
                let mut next = Vec::new();
                for s in states {
                    for out in rx_eval(n, text, s, budget) {
                        if !next.contains(&out) {
                            next.push(out);
                        }
                    }
                    if *budget == 0 {
                        return Vec::new();
                    }
                }
                if next.is_empty() {
                    return Vec::new();
                }
                states = next;
            }
            states
        }
        RxNode::Alt(branches) => {
            let mut out = Vec::new();
            for b in branches {
                for end in rx_eval(b, text, idx, budget) {
                    if !out.contains(&end) {
                        out.push(end);
                    }
                }
                if *budget == 0 {
                    return Vec::new();
                }
            }
            out
        }
        RxNode::Repeat {
            node,
            min,
            max,
            lazy,
        } => {
            let mut results = Vec::new();
            let mut frontier = vec![idx];
            let mut count = 0usize;
            if *min == 0 {
                results.push(idx);
            }
            while max.is_none_or(|m| count < m) {
                let mut next = Vec::new();
                for s in &frontier {
                    for end in rx_eval(node, text, *s, budget) {
                        // Prevent zero-width infinite loops
                        if end > *s && !next.contains(&end) {
                            next.push(end);
                        }
                    }
                    if *budget == 0 {
                        return Vec::new();
                    }
                }
                if next.is_empty() {
                    break;
                }
                count += 1;
                if count >= *min {
                    for &end in &next {
                        if !results.contains(&end) {
                            results.push(end);
                        }
                    }
                }
                frontier = next;
            }
            if !*lazy {
                results.reverse();
            }
            results
        }
    }
}

fn safe_regex_match_ci(pattern: &str, target: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 256 || target.len() > 4096 {
        return false;
    }
    let pat_chars: Vec<char> = pattern.to_lowercase().chars().collect();
    let mut pos = 0;
    let Some(ast) = parse_rx(&pat_chars, &mut pos, 0) else {
        return false;
    };
    if pos != pat_chars.len() {
        return false;
    }
    let text_chars: Vec<char> = target.to_lowercase().chars().collect();
    let mut budget = 10_000usize;
    for start in 0..=text_chars.len() {
        if !rx_eval(&ast, &text_chars, start, &mut budget).is_empty() {
            return true;
        }
        if budget == 0 {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod origin_match_tests {
    use super::*;
    use crate::types::{CipherType, DecryptedLogin, DecryptedUri};

    fn make_service_with_items(items: Vec<VaultItem>) -> VaultService {
        VaultService {
            api: BitwardenClient::new(),
            active_record: None,
            key_ring: None,
            #[cfg(feature = "v2-preview")]
            v2_session: None,
            refresh_mutex: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            items,
            trashed_items: Vec::new(),
            folders: Vec::new(),
            organizations: Vec::new(),
            collections: Vec::new(),
            sends: Vec::new(),
            id_changes: Default::default(),
            cipher_local_versions: Default::default(),
            session_epoch: 0,
            lock_epoch: 0,
            pending_extension_handoff: None,
            sync_in_flight: false,
            realtime_connected: false,
            last_sync_error: None,
            last_revision_date: None,
            partial_decrypt_count: 0,
            decrypt_warnings: Vec::new(),
        }
    }

    fn make_login(
        id: &str,
        name: &str,
        uri_items: Vec<(&str, Option<u8>)>,
        archived: bool,
        deleted: bool,
    ) -> VaultItem {
        let uris: Vec<String> = uri_items.iter().map(|(u, _)| (*u).to_string()).collect();
        let items = uri_items
            .into_iter()
            .map(|(u, m)| DecryptedUri {
                uri: u.to_string(),
                match_type: m,
            })
            .collect();
        VaultItem {
            id: id.into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: name.into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "u".into(),
                password: "p".into(),
                totp: String::new(),
                uris,
                uri_items: items,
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
            deleted_date: deleted.then(|| "2026-01-01T00:00:00Z".into()),
            archived_date: archived.then(|| "2026-01-01T00:00:00Z".into()),
            local_version: None,
        }
    }

    #[test]
    fn excludes_archived_trashed_and_never_mode_items() {
        let svc = make_service_with_items(vec![
            make_login("never", "NeverMatch", vec![("https://github.com", Some(5))], false, false),
            make_login("archived", "ArchivedItem", vec![("https://github.com", Some(0))], true, false),
            make_login("trashed", "TrashedItem", vec![("https://github.com", Some(0))], false, true),
            make_login("active", "ActiveItem", vec![("https://github.com", Some(0))], false, false),
        ]);
        let matched = svc.match_items_for_origin(Some("https://github.com/login"), None);
        let ids: Vec<&str> = matched.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["active"]);
    }

    #[test]
    fn base_domain_respects_two_level_public_suffixes_and_ip_localhost() {
        let svc = make_service_with_items(vec![
            make_login("a-uk", "A UK", vec![("https://a.co.uk", Some(0))], false, false),
            make_login("b-uk", "B UK", vec![("https://b.co.uk", None)], false, false),
            make_login("ip1", "IP1", vec![("http://192.168.1.10:8080", Some(0))], false, false),
            make_login("ip2", "IP2", vec![("http://192.168.1.11:8080", Some(0))], false, false),
            make_login("local", "Local", vec![("http://localhost:3000", Some(0))], false, false),
        ]);
        let uk_matches: Vec<String> = svc
            .match_items_for_origin(Some("https://mail.a.co.uk/inbox"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(uk_matches, vec!["a-uk"]);

        let ip_matches: Vec<String> = svc
            .match_items_for_origin(Some("http://192.168.1.10/admin"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(ip_matches, vec!["ip1"]);

        let local_matches: Vec<String> = svc
            .match_items_for_origin(Some("http://localhost:8080"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(local_matches, vec!["local"]);
    }

    #[test]
    fn base_domain_isolates_private_multi_tenant_and_wildcard_psl_suffixes() {
        let svc = make_service_with_items(vec![
            make_login("gh-alice", "Alice GH", vec![("https://alice.github.io", Some(0))], false, false),
            make_login("gh-bob", "Bob GH", vec![("https://bob.github.io", Some(0))], false, false),
            make_login("hk-app", "Heroku App", vec![("https://my-app.herokuapp.com", Some(0))], false, false),
            make_login("za-shop", "ZA Shop", vec![("https://shop.co.za", Some(0))], false, false),
            make_login("bd-wild", "BD Site", vec![("https://portal.example.bd", Some(0))], false, false),
            make_login("jp-exc", "Yokohama City", vec![("https://city.yokohama.jp", Some(0))], false, false),
            make_login("sub-ex", "Example", vec![("https://example.com", Some(0))], false, false),
            make_login("ip-shorthand", "Short IP", vec![("http://0.1", Some(0))], false, false),
            make_login("ip-loopback", "Loopback IP", vec![("http://127.0.0.1", Some(0))], false, false),
        ]);

        // Private multi-tenant suffixes must not cross-match across tenants
        let gh_matches: Vec<String> = svc
            .match_items_for_origin(Some("https://docs.alice.github.io/guide"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(gh_matches, vec!["gh-alice"]);
        assert!(svc.match_items_for_origin(Some("https://github.io"), None).is_empty());

        let hk_matches: Vec<String> = svc
            .match_items_for_origin(Some("https://api.my-app.herokuapp.com"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(hk_matches, vec!["hk-app"]);
        assert!(svc.match_items_for_origin(Some("https://other-app.herokuapp.com"), None).is_empty());

        // co.za, wildcard *.bd, exception !city.yokohama.jp, and regular subdomain
        assert_eq!(
            svc.match_items_for_origin(Some("https://pay.shop.co.za"), None)
                .into_iter()
                .map(|i| i.id.clone())
                .collect::<Vec<_>>(),
            vec!["za-shop"]
        );
        assert_eq!(
            svc.match_items_for_origin(Some("https://login.portal.example.bd"), None)
                .into_iter()
                .map(|i| i.id.clone())
                .collect::<Vec<_>>(),
            vec!["bd-wild"]
        );
        assert!(svc.match_items_for_origin(Some("https://other.example.bd"), None).is_empty());
        assert_eq!(
            svc.match_items_for_origin(Some("https://sub.city.yokohama.jp"), None)
                .into_iter()
                .map(|i| i.id.clone())
                .collect::<Vec<_>>(),
            vec!["jp-exc"]
        );
        assert_eq!(
            svc.match_items_for_origin(Some("https://login.example.com"), None)
                .into_iter()
                .map(|i| i.id.clone())
                .collect::<Vec<_>>(),
            vec!["sub-ex"]
        );

        // 0.1 vs 127.0.0.1 must never collide or match subdomains
        assert!(svc.match_items_for_origin(Some("http://sub.0.1"), None).is_empty());
        assert_eq!(
            svc.match_items_for_origin(Some("http://127.0.0.1:8080"), None)
                .into_iter()
                .map(|i| i.id.clone())
                .collect::<Vec<_>>(),
            vec!["ip-loopback"]
        );
    }

    #[test]
    fn v1_key_unlock_verifies_key_and_fails_closed() {
        let (state, valid_key) = build_encrypted_demo_state().unwrap();
        let id = account_id_for(&state.account.email, &state.account.server);
        let rec = StoredAccountRecord {
            id,
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: state.tokens,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        assert_eq!(svc.status(), VaultStatus::Locked);

        // Wrong 64-byte V1 key must fail and keep vault Locked
        let wrong_key = SymmetricKey::generate();
        let wrong_b64 = B64.encode(wrong_key.to_bytes());
        assert!(svc.unlock_with_key_b64(&wrong_b64).is_err());
        assert_eq!(svc.status(), VaultStatus::Locked);
        assert!(svc.unlock_from_unwrapped_key_bytes(&wrong_key.to_bytes()).is_err());
        assert_eq!(svc.status(), VaultStatus::Locked);

        // Valid V1 key unlocks cleanly
        let valid_b64 = B64.encode(valid_key.to_bytes());
        svc.unlock_with_key_b64(&valid_b64).unwrap();
        assert_eq!(svc.status(), VaultStatus::Unlocked);
        assert!(!svc.items.is_empty());

        // Lock again, test unlock_from_unwrapped_key_bytes with valid key
        svc.lock();
        assert_eq!(svc.status(), VaultStatus::Locked);
        svc.unlock_from_unwrapped_key_bytes(&valid_key.to_bytes()).unwrap();
        assert_eq!(svc.status(), VaultStatus::Unlocked);

        // Unverifiable empty sync payload must fail closed even with a valid 64-byte key
        svc.lock();
        if let Some(rec_mut) = svc.active_record.as_mut() {
            rec_mut.encrypted_sync.profile.private_key = Some("   ".into());
            rec_mut.encrypted_sync.folders.clear();
            rec_mut.encrypted_sync.ciphers.clear();
        }
        assert!(svc.unlock_with_key_b64(&valid_b64).is_err());
        assert_eq!(svc.status(), VaultStatus::Locked);
    }

    #[test]
    fn host_startswith_exact_and_regex_modes() {
        let svc = make_service_with_items(vec![
            make_login("host-noport", "Host", vec![("https://app.example.com", Some(1))], false, false),
            make_login("host-port", "HostPort", vec![("https://app.example.com:8443", Some(1))], false, false),
            make_login("starts", "StartsWith", vec![("https://example.com/admin", Some(2))], false, false),
            make_login("exact", "Exact", vec![("https://example.com/", Some(3))], false, false),
            make_login("regex", "RegEx", vec![(r"^https://(dev|stage)\.acme\.io/login$", Some(4))], false, false),
        ]);

        // Host mode must not match sibling subdomain
        assert!(svc.match_items_for_origin(Some("https://other.example.com"), None).is_empty());
        // Host without port matches default port, host with port requires port match
        let h1: Vec<String> = svc
            .match_items_for_origin(Some("https://app.example.com"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(h1, vec!["host-noport"]);
        let h2: Vec<String> = svc
            .match_items_for_origin(Some("https://app.example.com:8443/path"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(h2, vec!["host-noport", "host-port"]);

        // StartsWith
        let sw: Vec<String> = svc
            .match_items_for_origin(Some("https://example.com/admin/users"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(sw, vec!["starts"]);

        // Exact normalizes trailing slash for bare host
        let ex: Vec<String> = svc
            .match_items_for_origin(Some("https://example.com"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(ex, vec!["exact"]);
        assert!(svc.match_items_for_origin(Some("http://example.com"), None).is_empty());

        // RegEx
        let rx: Vec<String> = svc
            .match_items_for_origin(Some("https://stage.acme.io/login"), None)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(rx, vec!["regex"]);
        assert!(svc.match_items_for_origin(Some("https://prod.acme.io/login"), None).is_empty());
    }

    #[test]
    fn android_package_requires_exact_androidapp_uri_without_keyword_leakage() {
        let svc = make_service_with_items(vec![
            make_login("exact-pkg", "Bank App", vec![("androidapp://com.bank.mobile", None)], false, false),
            make_login("never-pkg", "Never Bank", vec![("androidapp://com.bank.mobile", Some(5))], false, false),
            make_login("keyword-name", "My Bank Account", vec![("https://bank.example.com", None)], false, false),
            make_login("keyword-url", "Portal", vec![("https://com.bank.example.com", None)], false, false),
        ]);
        let matched: Vec<String> = svc
            .match_items_for_origin(None, Some("com.bank.mobile"))
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(matched, vec!["exact-pkg"]);

        // Unrelated app with keyword "bank" must NOT match
        assert!(svc.match_items_for_origin(None, Some("com.bank.evil")).is_empty());
    }

    #[test]
    fn v1_stale_revision_date_rejected_before_overwrite() {
        let (state, user_key) = build_encrypted_demo_state().unwrap();
        let id = account_id_for(&state.account.email, &state.account.server);
        let mut rec = StoredAccountRecord {
            id,
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: state.tokens,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        rec.encrypted_sync.ciphers[0].revision_date = Some("2026-06-01T12:00:00Z".into());
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);

        let original_name = svc.items[0].name.clone();
        let mut stale_edit = svc.items[0].clone();
        stale_edit.name = "Stale Overwrite Attempt".into();
        stale_edit.revision_date = Some("2026-05-01T00:00:00Z".into());

        let err = svc.save_item_optimistic(stale_edit).unwrap_err();
        assert!(
            err.to_string().starts_with("CONFLICT:"),
            "expected CONFLICT error, got: {err}"
        );
        assert_eq!(svc.items[0].name, original_name);
    }

    #[cfg(feature = "v2-preview")]
    #[tokio::test]
    async fn v2_org_transfer_blocks_passkey_attachment_and_password_history() {
        use crate::types::{
            DecryptedAttachment, DecryptedFido2Credential, DecryptedPasswordHistory,
            RawOrganization,
        };

        let (token, wire) = crate::v2::tests::fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(
            crate::v2::tests::PASSWORD,
            crate::v2::tests::EMAIL,
            &kdf,
        )
        .unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        crate::v2::bind_login(&mut sync, &token, crate::v2::tests::EMAIL, &kdf).unwrap();

        // Provision a real RSA-wrapped org symmetric key for "org-1" using the V2 fixture's public key
        let org_key = SymmetricKey::generate();
        let v2_pub_b64 = sync
            .v2
            .as_ref()
            .unwrap()
            .account_keys
            .public_key_encryption_key_pair
            .public_key
            .clone();
        let v2_pub_der = B64.decode(v2_pub_b64.trim()).unwrap();
        let v2_rsa_pub = RsaPublicKey::from_public_key_der(&v2_pub_der).unwrap();
        let mut rsa_rng = rand_10::rngs::SysRng;
        let wrapped_org_ct = v2_rsa_pub
            .oaep_encrypt_with_rng::<Sha1, _>(&mut rsa_rng, &org_key.to_bytes())
            .unwrap();
        let wrapped_org_key = format!("4.{}", B64.encode(wrapped_org_ct));
        sync.profile.organizations = Some(vec![RawOrganization {
            id: "org-1".into(),
            name: "Acme Org".into(),
            key: Some(wrapped_org_key),
            enabled: true,
        }]);

        let session = crate::v2::Session::open(&sync, &master).unwrap();
        let view = session.read(&sync, "https://vault.bitwarden.com").unwrap();

        let rec = StoredAccountRecord {
            id: "v2-test-acc".into(),
            account: AccountMetadata {
                user_id: sync.profile.id.clone(),
                email: crate::v2::tests::EMAIL.into(),
                name: "V2".into(),
                server: ServerConfig::default(),
                is_demo: false,
                last_sync: None,
                kdf,
                device_id: "dev-1".into(),
                server_version: None,
            },
            protected_user_key: sync.profile.key.clone(),
            tokens: None,
            encrypted_sync: sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.publish_v2(std::sync::Arc::new(session), view, false);

        assert!(svc.is_v2_session());
        assert_eq!(svc.encryption_version(), 2);
        assert_eq!(svc.is_read_only(), !cfg!(feature = "v2-create"));

        let base_item = svc.items[0].clone();

        let mut with_passkey_and_history = base_item.clone();
        with_passkey_and_history.id = "item-passkey-history".into();
        with_passkey_and_history.login.as_mut().unwrap().has_passkey = true;
        with_passkey_and_history
            .login
            .as_mut()
            .unwrap()
            .fido2_credentials = vec![DecryptedFido2Credential {
            credential_id: "cred-share-1".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTestKey".into(),
            rp_id: "example.org".into(),
            user_handle: "dXNlcg==".into(),
            user_name: "alice@example.org".into(),
            counter: "3".into(),
            rp_name: "Example Org".into(),
            user_display_name: "Alice".into(),
            discoverable: "true".into(),
            creation_date: "2026-04-01T00:00:00.000Z".into(),
        }];
        with_passkey_and_history.password_history = vec![DecryptedPasswordHistory {
            password: "old-password-123".into(),
            last_used_date: "2026-01-01T00:00:00Z".into(),
        }];

        let mut with_attachment = base_item;
        with_attachment.id = "item-attachment".into();
        with_attachment.attachments = vec![DecryptedAttachment {
            id: "att-1".into(),
            file_name: "secret.pdf".into(),
            size_name: "12 KB".into(),
            size_bytes: Some(12000),
            has_key: true,
        }];

        svc.items.push(with_passkey_and_history);
        svc.items.push(with_attachment);

        // 1. Passkey + Password History item encrypts cleanly under org key preserving BOTH!
        let payload_res =
            svc.build_org_share_payload_v2("item-passkey-history", "org-1", &["col-1".into()]);
        if cfg!(feature = "v2-create") {
            let mut payload = payload_res.unwrap();
            assert_eq!(payload["organizationId"], serde_json::json!("org-1"));
            assert!(
                payload["login"]["fido2Credentials"]
                    .as_array()
                    .is_some_and(|a| a.len() == 1),
                "org share payload must include encrypted fido2Credentials"
            );
            assert!(
                payload["passwordHistory"]
                    .as_array()
                    .is_some_and(|a| a.len() == 1),
                "org share payload must include encrypted passwordHistory"
            );

            // Decrypt back with the org key and verify lossless preservation of passkey + history
            payload["id"] = serde_json::json!("item-passkey-history");
            let raw_org: RawCipher = serde_json::from_value(payload).unwrap();
            let mut org_keys = std::collections::HashMap::new();
            org_keys.insert("org-1".into(), org_key);
            let org_ring = KeyRing {
                user_key: SymmetricKey::generate(),
                org_keys,
            };
            let decrypted = decrypt_cipher(&raw_org, &org_ring).unwrap().unwrap();
            let dec_login = decrypted.login.as_ref().unwrap();
            assert!(dec_login.has_passkey);
            assert_eq!(dec_login.fido2_credentials.len(), 1);
            assert_eq!(dec_login.fido2_credentials[0].credential_id, "cred-share-1");
            assert_eq!(dec_login.fido2_credentials[0].rp_id, "example.org");
            assert_eq!(
                dec_login.fido2_credentials[0].key_value,
                "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTestKey"
            );
            assert_eq!(decrypted.password_history.len(), 1);
            assert_eq!(decrypted.password_history[0].password, "old-password-123");
            assert_eq!(
                decrypted.password_history[0].last_used_date,
                "2026-01-01T00:00:00Z"
            );
        } else {
            let err = payload_res.unwrap_err();
            assert!(
                err.to_string().contains("read-only"),
                "expected read-only error on v2-preview build, got: {err}"
            );
        }

        // 2. Binary attachments are still safely blocked with UNSUPPORTED_ORG_TRANSFER!
        let att_err = svc
            .share_item_to_org_v2("item-attachment", "org-1", vec!["col-1".into()])
            .await
            .unwrap_err();
        if cfg!(feature = "v2-create") {
            assert!(
                att_err.to_string().starts_with("UNSUPPORTED_ORG_TRANSFER:"),
                "expected UNSUPPORTED_ORG_TRANSFER for attachment item, got: {att_err}"
            );
        } else {
            assert!(
                att_err.to_string().contains("read-only"),
                "expected read-only error for attachment item on v2-preview build, got: {att_err}"
            );
        }
    }

    #[tokio::test]
    async fn pin_attempt_limit_wipes_after_five_failures_and_disable_requires_unlocked() {
        let _guard = crate::store::TEST_DATA_DIR_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("aw-pin-test-{}", uuid::Uuid::new_v4()));
        crate::store::set_data_dir_override(dir.clone());

        let (mut state, user_key) = build_encrypted_demo_state().unwrap();
        state.account.server = ServerConfig {
            preset: ServerPreset::Custom,
            base_url: Some("https://pin-test.invalid".into()),
        };
        state.account.is_demo = false;
        let acc_id = account_id_for(&state.account.email, &state.account.server);
        let rec = StoredAccountRecord {
            id: acc_id.clone(),
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: state.tokens,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: Some("dummy-bio".into()),
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        upsert_account(&rec).unwrap();
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);

        // Enable PIN while Unlocked -> pin_wrapped_key is OS-protected (not raw "2.")
        svc.enable_pin("2468").unwrap();
        let wrapped_stored = svc
            .active_record
            .as_ref()
            .unwrap()
            .pin_wrapped_key
            .as_ref()
            .unwrap()
            .clone();
        assert!(!wrapped_stored.starts_with("2."));
        #[cfg(target_os = "windows")]
        assert!(wrapped_stored.starts_with("dpapi:"));

        // Lock vault: disable_pin & disable_biometric MUST fail with VaultError::Locked!
        svc.lock();
        assert_eq!(svc.status(), VaultStatus::Locked);
        assert!(matches!(svc.disable_pin(), Err(VaultError::Locked)));
        assert!(matches!(svc.disable_biometric(), Err(VaultError::Locked)));

        // 4 wrong PIN attempts then 1 correct attempt resets counter to 0
        for remaining in [4, 3, 2, 1] {
            let err = svc.unlock_with_pin("0000").unwrap_err().to_string();
            assert!(err.contains(&format!("剩余 {remaining} 次")), "got: {err}");
        }
        svc.unlock_with_pin("2468").unwrap();
        assert_eq!(svc.status(), VaultStatus::Unlocked);
        assert_eq!(
            load_account_by_id(&acc_id).unwrap().pin_failed_attempts,
            0
        );

        // Re-lock and fail 5 consecutive times -> 5th strike wipes PIN from DB and memory
        svc.lock();
        for remaining in [4, 3, 2, 1] {
            let err = svc.unlock_with_pin("9999").unwrap_err().to_string();
            assert!(err.contains(&format!("剩余 {remaining} 次")), "got: {err}");
        }
        let wiped_err = svc.unlock_with_pin("9999").unwrap_err().to_string();
        assert!(wiped_err.starts_with("PIN_WIPED:"), "got: {wiped_err}");
        assert!(!svc.has_pin_enabled());
        let reloaded = load_account_by_id(&acc_id).unwrap();
        assert!(reloaded.pin_wrapped_key.is_none());
        assert!(reloaded.pin_salt.is_none());
        assert_eq!(reloaded.pin_failed_attempts, 0);
        // Even correct PIN fails after wipe
        assert!(svc.unlock_with_pin("2468").is_err());

        // Legacy unwrapped "2." PIN migrates to OS-wrapped on successful unlock
        svc.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let raw_uk = svc.export_active_key_bytes_for_wrapping().unwrap();
        let (legacy_enc, legacy_salt) = wrap_bytes_with_pin(&raw_uk, "1357").unwrap();
        assert!(legacy_enc.starts_with("2."));
        if let Some(rec_mut) = svc.active_record.as_mut() {
            rec_mut.pin_wrapped_key = Some(legacy_enc);
            rec_mut.pin_salt = Some(legacy_salt);
            upsert_account(rec_mut).unwrap();
        }
        svc.lock();
        svc.unlock_with_pin("1357").unwrap();
        assert_eq!(svc.status(), VaultStatus::Unlocked);
        let migrated_pin = load_account_by_id(&acc_id).unwrap().pin_wrapped_key.unwrap();
        assert!(!migrated_pin.starts_with("2."));

        // disable_pin and disable_biometric succeed when Unlocked
        svc.disable_pin().unwrap();
        svc.disable_biometric().unwrap();
        assert!(!svc.has_pin_enabled());
        assert!(!svc.has_biometric_enabled());

        // LoggedOut also rejects disable_pin / disable_biometric
        let _ = delete_account(&acc_id);
        svc.active_record = None;
        svc.lock();
        assert!(matches!(svc.disable_pin(), Err(VaultError::LoggedOut)));
        assert!(matches!(svc.disable_biometric(), Err(VaultError::LoggedOut)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v1_and_v2_org_attachments_fail_closed_on_corrupted_or_missing_cipher_key() {
        let (mut state, user_key) = build_encrypted_demo_state().unwrap();
        state.encrypted_sync.ciphers[0].organization_id = Some("org-missing".into());
        state.encrypted_sync.ciphers[0].key = Some("2.corrupted|cipher|key".into());
        let cipher_id = state.encrypted_sync.ciphers[0].id.clone();

        let rec = StoredAccountRecord {
            id: "att-fail-closed-test".into(),
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: None,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);

        let up_err = svc
            .upload_attachment(&cipher_id, "secret.txt", b"hello")
            .await
            .unwrap_err()
            .to_string();
        assert!(up_err.contains("无法解析条目或组织加密密钥"), "got: {up_err}");

        let dl_err = svc
            .download_attachment(&cipher_id, "att-1")
            .await
            .unwrap_err()
            .to_string();
        assert!(dl_err.contains("无法解析条目或组织加密密钥"), "got: {dl_err}");
    }

    #[test]
    fn clear_unlocked_memory_wipes_sends_and_tokens() {
        let (state, user_key) = build_encrypted_demo_state().unwrap();
        let mut rec = StoredAccountRecord {
            id: "clear-mem-test".into(),
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: Some(StoredTokens {
                access_token: "access-secret".into(),
                refresh_token: Some("refresh-secret".into()),
                expires_at: 9999999999,
            }),
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        rec.is_active = true;
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);
        svc.sends.push(VaultSend {
            id: "s1".into(),
            access_id: "a1".into(),
            send_type: 0,
            name: "SendName".into(),
            notes: "Note".into(),
            text: "SecretText".into(),
            hidden: false,
            file_name: None,
            file_size: None,
            disabled: false,
            hide_email: false,
            access_count: 0,
            max_access_count: None,
            deletion_date: "2027-01-01".into(),
            has_password: false,
            share_url: "https://vault.bitwarden.com/#/send/a1/seed".into(),
        });

        assert!(svc.active_record.as_ref().unwrap().tokens.is_some());
        svc.clear_unlocked_memory();
        assert!(svc.sends.is_empty());
        assert!(svc.items.is_empty());
        assert!(svc.active_record.as_ref().unwrap().tokens.is_none());
    }

    #[test]
    fn v1_relogin_rotation_clears_stale_biometric_and_pin_keys() {
        let (state1, user_key1) = build_encrypted_demo_state().unwrap();
        let (state2, user_key2) = build_encrypted_demo_state().unwrap();
        let mut existing = StoredAccountRecord {
            id: "rot-test".into(),
            account: state1.account,
            protected_user_key: state1.protected_user_key,
            tokens: None,
            encrypted_sync: state1.encrypted_sync,
            biometric_wrapped_key: Some(wrap_bytes_for_biometric(&user_key1.to_bytes()).unwrap()),
            pin_wrapped_key: Some("dpapi:pin".into()),
            pin_salt: Some("salt==".into()),
            pin_failed_attempts: 0,
            is_active: true,
        };

        // Matching user_key preserves biometric & PIN keys
        assert!(VaultService::existing_matches_v1_user_key(
            &existing,
            &user_key1,
            &existing.protected_user_key
        ));
        // Rotated user_key must fail match -> caller clears bio/PIN keys
        assert!(!VaultService::existing_matches_v1_user_key(
            &existing,
            &user_key2,
            &state2.protected_user_key
        ));

        // Even without biometric_wrapped_key, rotated user_key failing old ciphertext check returns false
        existing.biometric_wrapped_key = None;
        assert!(!VaultService::existing_matches_v1_user_key(
            &existing,
            &user_key2,
            &state2.protected_user_key
        ));
    }

    #[tokio::test]
    async fn resolve_item_id_works_in_all_v1_mutations_and_reprompt_filters_work() {
        let _guard = crate::store::TEST_DATA_DIR_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("aw-m1-resolve-{}", uuid::Uuid::new_v4()));
        crate::store::set_data_dir_override(dir.clone());

        let (mut state, user_key) = build_encrypted_demo_state().unwrap();
        state.account.server = ServerConfig {
            preset: ServerPreset::Custom,
            base_url: Some("https://resolve-test.invalid".into()),
        };
        state.account.is_demo = false;
        let id = account_id_for(&state.account.email, &state.account.server);
        let rec = StoredAccountRecord {
            id: id.clone(),
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: None,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        upsert_account(&rec).unwrap();
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);

        let real_id = svc
            .items
            .iter()
            .find(|i| i.id == "demo-github")
            .unwrap()
            .id
            .clone();
        svc.register_id_change_for_test("local-temp-1", &real_id);

        // Filtered helpers exclude reprompt items when requested
        svc.items
            .iter_mut()
            .find(|i| i.id == real_id)
            .unwrap()
            .reprompt = true;
        let matched_all = svc.match_items_for_origin(Some("https://github.com"), None);
        assert_eq!(matched_all.len(), 1);
        let matched_non_reprompt =
            svc.match_items_for_origin_non_reprompt(Some("https://github.com"), None);
        assert!(matched_non_reprompt.is_empty());
        assert!(!svc.exportable_items().iter().any(|i| i.id == real_id));

        // delete_item / restore_item / batch_move_folder / batch_soft_delete via stale local-* ID
        svc.delete_item("local-temp-1").await.unwrap();
        assert!(svc.trashed_items.iter().any(|i| i.id == real_id));
        svc.restore_item("local-temp-1").await.unwrap();
        assert!(svc.items.iter().any(|i| i.id == real_id));

        svc.batch_move_folder(&["local-temp-1".to_string()], Some("folder-finance".into()))
            .unwrap();
        assert_eq!(
            svc.items
                .iter()
                .find(|i| i.id == real_id)
                .unwrap()
                .folder_id
                .as_deref(),
            Some("folder-finance")
        );

        svc.batch_soft_delete(&["local-temp-1".to_string()]).unwrap();
        assert!(svc.trashed_items.iter().any(|i| i.id == real_id));
        svc.permanent_delete_item("local-temp-1").await.unwrap();
        assert!(!svc.trashed_items.iter().any(|i| i.id == real_id));
        assert!(!svc.items.iter().any(|i| i.id == real_id));

        let _ = delete_account(&id);
        if crate::store::data_dir() == dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn respond_auth_request_rejects_weak_rsa_and_malformed_base64() {
        let (state, user_key) = build_encrypted_demo_state().unwrap();
        let rec = StoredAccountRecord {
            id: "rsa-check-test".into(),
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: None,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);

        // 1024-bit RSA key MUST be rejected
        let mut rsa_rng = rand_10::rngs::SysRng;
        let weak_priv = RsaPrivateKey::new(&mut rsa_rng, 1024).unwrap();
        let weak_der = weak_priv.to_public_key().to_public_key_der().unwrap();
        let weak_b64 = B64.encode(weak_der.as_bytes());
        let err = svc
            .respond_auth_request("req-1", &weak_b64, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("2048"), "expected >=2048-bit error, got: {err}");

        // Malformed Base64 must fail rather than encrypting to garbage
        assert!(svc
            .respond_auth_request("req-1", "!!!not-base64!!!", true)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn reconcile_cipher_id_and_delete_attachment_preserve_unrelated_cipher_deltas() {
        let _guard = crate::store::TEST_DATA_DIR_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("aw-m1-deltas-{}", uuid::Uuid::new_v4()));
        crate::store::set_data_dir_override(dir.clone());

        let (mut state, user_key) = build_encrypted_demo_state().unwrap();
        state.account.server = ServerConfig {
            preset: ServerPreset::Custom,
            base_url: Some("https://deltas-preserve.invalid".into()),
        };
        state.account.is_demo = false;
        let id = account_id_for(&state.account.email, &state.account.server);
        let rec = StoredAccountRecord {
            id: id.clone(),
            account: state.account,
            protected_user_key: state.protected_user_key,
            tokens: None,
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        upsert_account(&rec).unwrap();
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = make_service_with_items(vec![]);
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);

        // Bump local_version on an unrelated offline-edited cipher
        {
            let conn = crate::db::open_db().unwrap();
            conn.execute(
                "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at, local_version)
                 VALUES (?1, 'unrelated-offline-cipher', '{}', 123, 7)",
                rusqlite::params![id],
            )
            .unwrap();
        }
        let initial = crate::db::load_cipher_local_versions(&id);
        assert_eq!(initial.get("unrelated-offline-cipher").copied(), Some(7));

        // 1. reconcile_cipher_id must persist cipher update without wiping unrelated deltas
        let target_raw = svc
            .active_record
            .as_ref()
            .unwrap()
            .encrypted_sync
            .ciphers
            .first()
            .unwrap()
            .clone();
        let target_id = target_raw.id.clone();
        svc.reconcile_cipher_id(&target_id, target_raw);
        let after_reconcile = crate::db::load_cipher_local_versions(&id);
        assert_eq!(
            after_reconcile.get("unrelated-offline-cipher").copied(),
            Some(7),
            "reconcile_cipher_id must preserve account_cipher_deltas on unrelated ciphers"
        );

        // 2. delete_attachment persistence must preserve unrelated deltas
        svc.persist_attachment_deletion(&target_id, "att-1").unwrap();
        let after_delete_att = crate::db::load_cipher_local_versions(&id);
        assert_eq!(
            after_delete_att.get("unrelated-offline-cipher").copied(),
            Some(7),
            "delete_attachment must preserve account_cipher_deltas on unrelated ciphers"
        );

        let _ = delete_account(&id);
        if crate::store::data_dir() == dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
