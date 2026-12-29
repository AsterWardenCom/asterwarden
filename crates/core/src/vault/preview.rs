//! Keep account transitions and encrypted cache writes atomic on V2.
use super::*;
use crate::{
    api::TokenSuccess,
    types::SyncResponse,
    v2::{self, Session, View},
};

impl VaultService {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn login_v2(
        &mut self,
        mut sync: SyncResponse,
        tok: TokenSuccess,
        server: ServerConfig,
        email: &str,
        kdf: KdfConfig,
        device_id: String,
        master: &crate::crypto::MasterKey,
    ) -> Result<VaultLoginOutcome, VaultError> {
        let id = account_id_for(email, &server);
        if crate::outbox::next(&id)?.is_some() {
            return Err(VaultError::Custom(
                "本地有待同步修改，已保留原账户缓存。".into(),
            ));
        }
        v2::bind_login(&mut sync, &tok, email, &kdf)?;
        let session = Session::open(&sync, master)?;
        let web_base = resolve_endpoints(&server)
            .map(|e| e.web_vault)
            .unwrap_or_else(|_| "https://vault.bitwarden.com".into());
        let view = session.read(&sync, &web_base)?;
        let now = Utc::now().timestamp();
        let rec = StoredAccountRecord {
            id,
            account: AccountMetadata {
                user_id: sync.profile.id.clone(),
                email: email.to_owned(),
                name: sync
                    .profile
                    .name
                    .clone()
                    .unwrap_or_else(|| email.to_owned()),
                server,
                is_demo: false,
                last_sync: Some(now),
                kdf,
                device_id,
                server_version: None,
            },
            protected_user_key: sync.profile.key.clone(),
            tokens: Some(StoredTokens {
                access_token: tok.access_token,
                refresh_token: tok.refresh_token,
                expires_at: now
                    .checked_add(tok.expires_in)
                    .ok_or(ApiError::Unauthorized)?,
            }),
            encrypted_sync: sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        upsert_account(&rec)?;
        if let Some(two_factor) = tok.two_factor_token {
            save_remembered_2fa(&rec.account.server, email, &two_factor);
        }
        self.active_record = Some(rec);
        self.publish_v2(std::sync::Arc::new(session), view, false);
        self.last_sync_error = None;
        Ok(VaultLoginOutcome::Unlocked)
    }

    pub(super) fn publish_v2(
        &mut self,
        session: std::sync::Arc<Session>,
        view: View,
        is_refresh: bool,
    ) {
        let preserved_tokens = self.active_record.as_mut().and_then(|r| r.tokens.take());
        self.clear_unlocked_memory();
        if let Some(rec) = self.active_record.as_mut() {
            rec.tokens = preserved_tokens;
        }
        self.session_epoch += 1;
        if !is_refresh {
            self.lock_epoch += 1;
        }
        self.v2_session = Some(session);
        self.items = view.items;
        self.trashed_items = view.trash;
        self.folders = view.folders;
        self.sends = view.sends;
        self.organizations = view.organizations;
        self.collections = view.collections;
        self.partial_decrypt_count =
            view.skipped_ciphers + view.skipped_collections + view.skipped_sends;
        self.decrypt_warnings = view.decrypt_warnings;
    }

    pub fn v2_eligible_personal_trash_ids(&self) -> Vec<String> {
        self.active_record
            .as_ref()
            .and_then(|r| r.encrypted_sync.v2.as_ref())
            .map(|v| {
                v.ciphers
                    .iter()
                    .filter(|c| c.deleted_date.is_some() && (1..=5).contains(&c.cipher_type))
                    .map(|c| c.id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn split_v2_batch_ids(
        &self,
        ids: &[String],
    ) -> Result<(Vec<String>, Vec<String>), VaultError> {
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        let v2_ciphers = rec
            .encrypted_sync
            .v2
            .as_ref()
            .map(|v| v.ciphers.as_slice())
            .unwrap_or(&[]);
        let org_ciphers = rec.encrypted_sync.ciphers.as_slice();
        let mut seen = std::collections::HashSet::new();
        let mut personal_ids = Vec::new();
        let mut org_ids = Vec::new();
        for raw_id in ids {
            let id = raw_id.trim();
            if id.is_empty() || !seen.insert(id.to_owned()) {
                continue;
            }
            if v2_ciphers.iter().any(|c| c.id == id) {
                personal_ids.push(id.to_owned());
            } else if org_ciphers.iter().any(|c| c.id == id) {
                org_ids.push(id.to_owned());
            } else {
                return Err(VaultError::Custom("V2_CONFLICT".into()));
            }
        }
        Ok((personal_ids, org_ids))
    }

    pub(super) fn commit_remote_v2(
        &mut self,
        sync: SyncResponse,
        mut view: View,
    ) -> Result<(), VaultError> {
        let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
        if sync.v2.is_none()
            || sync.profile.id != rec.account.user_id
            || sync.profile.email.trim().to_lowercase() != rec.account.email
            || sync.profile.key != rec.protected_user_key
        {
            for item in &mut view.items {
                item.zeroize_secrets();
            }
            for item in &mut view.trash {
                item.zeroize_secrets();
            }
            return Err(ApiError::Unauthorized.into());
        }
        let previous = std::mem::replace(&mut rec.encrypted_sync, sync);
        let last = rec.account.last_sync.replace(Utc::now().timestamp());
        if let Err(err) = upsert_account(rec) {
            rec.encrypted_sync = previous;
            rec.account.last_sync = last;
            for item in &mut view.items {
                item.zeroize_secrets();
            }
            for item in &mut view.trash {
                item.zeroize_secrets();
            }
            return Err(err.into());
        }
        let session = self.v2_session.take().ok_or(VaultError::Locked)?;
        self.publish_v2(session, view, true);
        Ok(())
    }

    pub(super) fn apply_remote_v2(&mut self, mut sync: SyncResponse) -> Result<(), VaultError> {
        let web_base = self.web_vault_base();
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        let old = rec.encrypted_sync.v2.as_ref().ok_or(VaultError::Locked)?;
        let incoming = sync.v2.as_mut().ok_or(ApiError::Unauthorized)?;
        if sync.profile.id != rec.account.user_id
            || sync.profile.email.trim().to_lowercase() != rec.account.email
            || sync.profile.key != rec.protected_user_key
        {
            return Err(ApiError::Unauthorized.into());
        }
        incoming.user_key_id.clone_from(&old.user_key_id);
        let session = self.v2_session.as_ref().ok_or(VaultError::Locked)?;
        session.verify(&sync)?;
        let view = session.read(&sync, &web_base)?;
        self.commit_remote_v2(sync, view)
    }
}

#[cfg(feature = "v2-create")]
fn is_explicit_v2_write_rejection(err: &VaultError) -> bool {
    match err {
        VaultError::Api(ApiError::Unauthorized) => true,
        VaultError::Api(ApiError::NotFound) => true,
        VaultError::Api(ApiError::Http { status, .. }) => matches!(
            *status,
            400 | 401 | 403 | 404 | 405 | 409 | 413 | 415 | 422
        ),
        _ => false,
    }
}

#[cfg(feature = "v2-create")]
impl VaultService {
    pub fn can_create_personal(&self) -> bool {
        self.v2_session.is_some()
            && self.active_record.as_ref().is_some_and(|r| {
                r.encrypted_sync
                    .v2
                    .as_ref()
                    .is_some_and(|v| v.user_key_id.is_some())
            })
    }

    /// One online request. Nothing enters the optimistic V1 queue. Release the mutex
    /// for every vault HTTP request so a lock can invalidate this operation.
    pub async fn change_project(
        vault: &tokio::sync::Mutex<Self>,
        expected_account: &str,
        change: crate::ProjectChange,
    ) -> Result<String, VaultError> {
        let op_kind = change.op_kind();
        let target_id = change.target_id();
        let (api, epoch, plan) = {
            let svc = vault.lock().await;
            if svc.active_account_id() != Some(expected_account) || !svc.can_create_personal() {
                return Err(VaultError::Locked);
            }
            if svc.sync_in_flight || crate::outbox::next(expected_account)?.is_some() {
                return Err(VaultError::Custom("请等待同步完成后再新建。".into()));
            }
            let rec = svc.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let plan = svc.v2_session.as_ref().ok_or(VaultError::Locked)?
                .plan(change,&rec.encrypted_sync)?;
            (svc.api.clone(), svc.generation(), plan)
        };
        let (server, token) = match Self::valid_access_token_shared(vault).await {
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                let mut svc = vault.lock().await;
                if svc.generation() == epoch && svc.active_account_id() == Some(expected_account) {
                    svc.expire_session();
                }
                return Err(ApiError::Unauthorized.into());
            }
            result => result?,
        };
        {
            let mut svc = vault.lock().await;
            if svc.generation() != epoch
                || svc.active_account_id() != Some(expected_account)
                || !svc.can_create_personal()
            {
                return Err(VaultError::Locked);
            }
            if svc.sync_in_flight || crate::outbox::next(expected_account)?.is_some() {
                return Err(VaultError::Custom("请等待同步完成后再新建。".into()));
            }
            svc.sync_in_flight = true;
        }
        let current = |svc: &Self| {
            svc.generation() == epoch && svc.active_account_id() == Some(expected_account)
        };
        let mut write_sent = false;
        let mut write_accepted = false;
        let mut persisted_marker_id: Option<String> = None;
        let result = async {
            // A password change or rotation between login and creation must stop the POST.
            let fresh = api.read_snapshot(&server, &token, true).await?;
            let (
                session,
                web_base,
                expected_user_id,
                expected_email,
                expected_key,
                old_user_key_id,
                old_sync,
            ) = {
                let svc = vault.lock().await;
                if !current(&svc) {
                    return Err(VaultError::Locked);
                }
                let rec = svc.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
                let old_user_key_id = rec
                    .encrypted_sync
                    .v2
                    .as_ref()
                    .ok_or(VaultError::Locked)?
                    .user_key_id
                    .clone();
                let session =
                    std::sync::Arc::clone(svc.v2_session.as_ref().ok_or(VaultError::Locked)?);
                let web_base = svc.web_vault_base();
                (
                    session,
                    web_base,
                    rec.account.user_id.clone(),
                    rec.account.email.clone(),
                    rec.protected_user_key.clone(),
                    old_user_key_id,
                    rec.encrypted_sync.clone(),
                )
            };
            // Run identity check, preflight conflict check, signature verify, and decrypt
            // OUTSIDE the vault mutex so lock/unlock and UI reads are never blocked.
            if fresh.profile.id != expected_user_id
                || fresh.profile.key != expected_key
                || fresh.profile.email.trim().to_lowercase() != expected_email
                || fresh.v2.is_none()
            {
                return Err(ApiError::Unauthorized.into());
            }
            plan.preflight(&old_sync, &fresh)?;
            session.verify(&fresh)?;
            let mut fresh_view = session.read(&fresh, &web_base)?;
            for item in &mut fresh_view.items {
                item.zeroize_secrets();
            }
            for item in &mut fresh_view.trash {
                item.zeroize_secrets();
            }
            // Re-check lock/account state right before issuing the mutating HTTP request.
            {
                let svc = vault.lock().await;
                if !current(&svc) {
                    return Err(VaultError::Locked);
                }
            }
            // B04: Persist non-secret unconfirmed write intent BEFORE sending the mutating HTTP
            // request so an abrupt crash mid-flight still leaves a durable warning on restart.
            let marker_id = uuid::Uuid::new_v4().to_string();
            crate::db::record_unconfirmed_write(crate::db::UnconfirmedWriteMarker {
                id: marker_id.clone(),
                account_id: expected_account.to_owned(),
                op_kind: op_kind.to_owned(),
                target_id: target_id.clone(),
                created_at: Utc::now().timestamp(),
            })?;
            persisted_marker_id = Some(marker_id);
            // Phase 1: send mutating HTTP request.
            write_sent = true;
            let response = api.send_project_change(&server, &token, &plan).await?;
            // Phase 2: write was accepted by the server; now confirm via response ID + read-back.
            write_accepted = true;
            let id = plan.response_id(response.as_deref(), &fresh)?;
            let mut sync = api.read_snapshot(&server, &token, true).await?;
            plan.confirm(&id, &fresh, &sync)?;
            // Verify identity, key rotation, signature, and decrypt post-write snapshot OUTSIDE the lock.
            {
                let incoming = sync.v2.as_mut().ok_or(ApiError::Unauthorized)?;
                if sync.profile.id != expected_user_id
                    || sync.profile.email.trim().to_lowercase() != expected_email
                    || sync.profile.key != expected_key
                {
                    return Err(ApiError::Unauthorized.into());
                }
                incoming.user_key_id = old_user_key_id;
            }
            session.verify(&sync)?;
            let view = session.read(&sync, &web_base)?;
            Ok((id, sync, view))
        }
        .await;
        let mut svc = vault.lock().await;
        svc.sync_in_flight = false;
        let clear_marker = || {
            if let Some(mid) = persisted_marker_id.as_deref() {
                let _ = crate::db::remove_unconfirmed_write(mid);
            }
        };
        let mut result = result;
        if !current(&svc) {
            if let Ok((_, _, ref mut view)) = result {
                for item in &mut view.items {
                    item.zeroize_secrets();
                }
                for item in &mut view.trash {
                    item.zeroize_secrets();
                }
            }
            let explicit_pre_write_reject = write_sent
                && !write_accepted
                && matches!(&result, Err(e) if is_explicit_v2_write_rejection(e));
            if !write_sent || explicit_pre_write_reject {
                clear_marker();
            }
            return Err(VaultError::Locked);
        }
        let result = result.and_then(|(id, sync, view)| {
            svc.commit_remote_v2(sync, view)?;
            Ok(id)
        });
        match result {
            Ok(id) => {
                clear_marker();
                svc.last_sync_error = None;
                Ok(id)
            }
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                if !write_accepted {
                    clear_marker();
                }
                svc.expire_session();
                Err(ApiError::Unauthorized.into())
            }
            Err(e) if write_sent && !write_accepted && is_explicit_v2_write_rejection(&e) => {
                // C07: Phase 1 explicit 4xx validation/rejection before write -> remove marker
                // cleanly and surface the concrete error instead of V2_WRITE_UNCONFIRMED.
                clear_marker();
                svc.last_sync_error = Some(e.to_string());
                Err(e)
            }
            Err(_) if write_sent => {
                svc.last_sync_error = Some(
                    "V2_WRITE_UNCONFIRMED: Server write status uncertain; sync and verify before retrying.".into(),
                );
                Err(VaultError::Custom("V2_WRITE_UNCONFIRMED".into()))
            }
            other => {
                clear_marker();
                other
            }
        }
    }

    pub(super) async fn change_project_self(
        &mut self,
        change: crate::ProjectChange,
    ) -> Result<String, VaultError> {
        let expected_account = self
            .active_account_id()
            .ok_or(VaultError::LoggedOut)?
            .to_owned();
        if !self.can_create_personal() {
            return Err(VaultError::Locked);
        }
        if self.sync_in_flight || crate::outbox::next(&expected_account)?.is_some() {
            return Err(VaultError::Custom("请等待同步完成后再新建。".into()));
        }
        let op_kind = change.op_kind();
        let target_id = change.target_id();
        let (
            plan,
            session,
            web_base,
            expected_user_id,
            expected_email,
            expected_key,
            old_user_key_id,
            old_sync,
        ) = {
            let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let session =
                std::sync::Arc::clone(self.v2_session.as_ref().ok_or(VaultError::Locked)?);
            let plan = session.plan(change, &rec.encrypted_sync)?;
            let old_user_key_id = rec
                .encrypted_sync
                .v2
                .as_ref()
                .ok_or(VaultError::Locked)?
                .user_key_id
                .clone();
            (
                plan,
                session,
                self.web_vault_base(),
                rec.account.user_id.clone(),
                rec.account.email.clone(),
                rec.protected_user_key.clone(),
                old_user_key_id,
                rec.encrypted_sync.clone(),
            )
        };
        let (server, token) = match self.valid_access_token().await {
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                self.expire_session();
                return Err(ApiError::Unauthorized.into());
            }
            result => result?,
        };
        let api = self.api.clone();
        self.sync_in_flight = true;
        let mut write_sent = false;
        let mut write_accepted = false;
        let mut persisted_marker_id: Option<String> = None;
        let result = async {
            let fresh = api.read_snapshot(&server, &token, true).await?;
            if fresh.profile.id != expected_user_id
                || fresh.profile.key != expected_key
                || fresh.profile.email.trim().to_lowercase() != expected_email
                || fresh.v2.is_none()
            {
                return Err(ApiError::Unauthorized.into());
            }
            plan.preflight(&old_sync, &fresh)?;
            session.verify(&fresh)?;
            let mut fresh_view = session.read(&fresh, &web_base)?;
            for item in &mut fresh_view.items {
                item.zeroize_secrets();
            }
            for item in &mut fresh_view.trash {
                item.zeroize_secrets();
            }
            let marker_id = uuid::Uuid::new_v4().to_string();
            crate::db::record_unconfirmed_write(crate::db::UnconfirmedWriteMarker {
                id: marker_id.clone(),
                account_id: expected_account.clone(),
                op_kind: op_kind.to_owned(),
                target_id: target_id.clone(),
                created_at: Utc::now().timestamp(),
            })?;
            persisted_marker_id = Some(marker_id);
            write_sent = true;
            let response = api.send_project_change(&server, &token, &plan).await?;
            write_accepted = true;
            let id = plan.response_id(response.as_deref(), &fresh)?;
            let mut sync = api.read_snapshot(&server, &token, true).await?;
            plan.confirm(&id, &fresh, &sync)?;
            {
                let incoming = sync.v2.as_mut().ok_or(ApiError::Unauthorized)?;
                if sync.profile.id != expected_user_id
                    || sync.profile.email.trim().to_lowercase() != expected_email
                    || sync.profile.key != expected_key
                {
                    return Err(ApiError::Unauthorized.into());
                }
                incoming.user_key_id = old_user_key_id;
            }
            session.verify(&sync)?;
            let view = session.read(&sync, &web_base)?;
            Ok((id, sync, view))
        }
        .await;
        self.sync_in_flight = false;
        let clear_marker = || {
            if let Some(mid) = persisted_marker_id.as_deref() {
                let _ = crate::db::remove_unconfirmed_write(mid);
            }
        };
        let result = result.and_then(|(id, sync, view)| {
            self.commit_remote_v2(sync, view)?;
            Ok(id)
        });
        match result {
            Ok(id) => {
                clear_marker();
                self.last_sync_error = None;
                Ok(id)
            }
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                if !write_accepted {
                    clear_marker();
                }
                self.expire_session();
                Err(ApiError::Unauthorized.into())
            }
            Err(e) if write_sent && !write_accepted && is_explicit_v2_write_rejection(&e) => {
                clear_marker();
                self.last_sync_error = Some(e.to_string());
                Err(e)
            }
            Err(_) if write_sent => {
                self.last_sync_error = Some(
                    "V2_WRITE_UNCONFIRMED: Server write status uncertain; sync and verify before retrying.".into(),
                );
                Err(VaultError::Custom("V2_WRITE_UNCONFIRMED".into()))
            }
            other => {
                clear_marker();
                other
            }
        }
    }
}

// The test database override is process-wide. Run in the same isolated temp directory
// as the offline queue suite, after all the V1 scenarios have completed.
#[cfg(test)]
pub(super) async fn exercise_login() {
    use crate::v2::tests::{EMAIL, PASSWORD, fixture};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{Duration, timeout},
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let server = ServerConfig {
        preset: ServerPreset::Custom,
        base_url: Some(format!("http://{}", listener.local_addr().unwrap())),
    };
    let (token, wire) = fixture();
    let mut damaged = wire.clone();
    damaged["profile"]["accountKeys"]["securityState"]["securityVersion"] = json!(1);
    let mut changed = wire.clone();
    changed["profile"]["key"] = json!("2.changed");
    let task = tokio::spawn(async move {
        for (path, payload, status_line) in [
            (
                "POST /identity/accounts/prelogin",
                json!({"kdf":0,"kdfIterations":5000}),
                "200 OK",
            ),
            ("POST /identity/connect/token", token, "200 OK"),
            ("GET /api/sync", wire.clone(), "200 OK"),
            ("GET /api/sync", damaged.clone(), "200 OK"),
            ("GET /api/sync", wire.clone(), "200 OK"),
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", damaged, "200 OK"),
            // C07: Phase 1 explicit HTTP 400 validation rejection -> clears UnconfirmedWriteMarker!
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", wire.clone(), "200 OK"),
            #[cfg(feature = "v2-create")]
            ("POST /api/ciphers", json!({"message":"invalid field"}), "400 Bad Request"),
            // Phase 1 connection drop -> retains UnconfirmedWriteMarker!
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", wire.clone(), "200 OK"),
            #[cfg(feature = "v2-create")]
            ("POST /api/ciphers", json!(null), "DROP"),
            // C07: Phase 2 post-write read-back failure after HTTP 200 POST -> retains UnconfirmedWriteMarker!
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", wire, "200 OK"),
            #[cfg(feature = "v2-create")]
            ("POST /api/ciphers", json!({"id":"11111111-1111-4111-8111-111111111111","organizationId":null}), "200 OK"),
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", json!({"error":"server down"}), "503 Service Unavailable"),
            ("GET /api/sync", changed, "200 OK"),
        ] {
            let (mut conn, _) = timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut buf = vec![];
            let mut chunk = [0; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = conn.read(&mut chunk).await.unwrap();
                assert!(n > 0 && buf.len() < 16384);
                buf.extend_from_slice(&chunk[..n]);
            }
            let request = String::from_utf8_lossy(&buf);
            assert!(request.starts_with(path), "expected {path}, got {request}");
            if !path.ends_with("prelogin") {
                assert!(
                    request
                        .to_lowercase()
                        .contains("bitwarden-client-version: 2026.10.2")
                );
            }
            if status_line == "DROP" {
                // Drop the connection after accepting the request.
                continue;
            }
            let body = payload.to_string();
            conn.write_all(format!("HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(),body).as_bytes()).await.unwrap();
        }
    });
    let mut svc = VaultService::load();
    svc.login(server, EMAIL, PASSWORD, None, None)
        .await
        .unwrap();
    assert!(svc.is_v2_session());
    assert_eq!(svc.encryption_version(), 2);
    assert_eq!(svc.is_read_only(), !cfg!(feature = "v2-create"));
    let id = svc.active_account_id().unwrap().to_owned();
    assert_eq!(svc.status(), VaultStatus::Unlocked);
    assert!(svc.export_session_user_key_b64().is_none());
    assert!(svc.save_item_optimistic(svc.items[0].clone()).is_err());
    assert!(svc.delete_item("test-item").await.is_err());
    assert!(svc.set_archived("test-item", true).is_err());
    assert!(svc.create_folder("blocked").await.is_err());
    // V2 local PIN unlock works end-to-end (enable -> lock -> reject wrong PIN -> unlock with right PIN -> disable)
    svc.enable_pin("123456").unwrap();
    assert!(svc.has_pin_enabled());
    assert!(crate::outbox::next(&id).unwrap().is_none());
    svc.lock();
    assert!(svc.items.is_empty() && svc.v2_session.is_none());
    assert!(svc.unlock_with_pin("000000").is_err());
    svc.unlock_with_pin("123456").unwrap();
    assert!(svc.is_v2_session());
    assert_eq!(svc.items[0].name, "synthetic-item");
    svc.disable_pin().unwrap();
    assert!(!svc.has_pin_enabled());
    svc.lock();
    drop(svc);
    let mut svc = VaultService::load();
    assert_eq!(svc.status(), VaultStatus::Locked);
    assert!(svc.unlock("bad").is_err());
    svc.unlock(PASSWORD).unwrap();
    svc.verify_master_password(PASSWORD).unwrap();
    assert!(svc.sync().await.is_err());
    assert_eq!(svc.items[0].name, "synthetic-item");
    let mut svc = VaultService::load();
    svc.unlock(PASSWORD).unwrap();
    let lock_epoch_before_sync = svc.lock_generation();
    let shared = tokio::sync::Mutex::new(svc);
    VaultService::sync_shared(&shared, true).await.unwrap();
    assert_eq!(
        shared.lock().await.lock_generation(),
        lock_epoch_before_sync,
        "V2 sync refresh must preserve lock_epoch"
    );
    #[cfg(feature = "v2-create")]
    {
        let base=shared.lock().await.items[0].clone();
        let draft = || {
            let mut item=base.clone();
            item.id.clear();
            item.revision_date=None;
            crate::ProjectChange::Save{item:Box::new(item)}
        };
        let bad = VaultService::change_project(&shared, &id, draft())
            .await
            .unwrap_err();
        assert!(!bad.to_string().contains("UNCONFIRMED"));
        // C07: Phase 1 explicit HTTP 400 clears UnconfirmedWriteMarker and does NOT return V2_WRITE_UNCONFIRMED!
        let rejected_400 = VaultService::change_project(&shared, &id, draft())
            .await
            .unwrap_err();
        assert!(
            matches!(
                rejected_400,
                VaultError::Api(ApiError::Http { status: 400, .. })
            ),
            "expected ApiError::Http 400, got: {rejected_400}"
        );
        assert!(!rejected_400.to_string().contains("V2_WRITE_UNCONFIRMED"));
        assert!(
            crate::db::list_unconfirmed_writes(&id).is_empty(),
            "explicit Phase 1 HTTP 400 must remove UnconfirmedWriteMarker"
        );
        // Phase 1 connection drop retains UnconfirmedWriteMarker!
        let lost = VaultService::change_project(&shared, &id, draft())
            .await
            .unwrap_err();
        assert_eq!(lost.to_string(), "V2_WRITE_UNCONFIRMED");
        let markers = crate::db::list_unconfirmed_writes(&id);
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].op_kind, "create_item");
        assert!(markers[0].target_id.is_none());
        crate::db::clear_unconfirmed_writes(&id).unwrap();
        assert!(crate::db::list_unconfirmed_writes(&id).is_empty());
        // C07: Phase 2 post-write read-back failure after 200 POST retains UnconfirmedWriteMarker!
        let post_read_fail = VaultService::change_project(&shared, &id, draft())
            .await
            .unwrap_err();
        assert_eq!(post_read_fail.to_string(), "V2_WRITE_UNCONFIRMED");
        assert_eq!(crate::db::list_unconfirmed_writes(&id).len(), 1);
        crate::db::clear_unconfirmed_writes(&id).unwrap();
        let svc = shared.lock().await;
        assert_eq!(svc.items.len(), 1);
        assert_eq!(svc.items[0].name, "synthetic-item");
        assert!(!svc.sync_in_flight);
        assert!(crate::outbox::next(&id).unwrap().is_none());
    }
    assert!(VaultService::sync_shared(&shared, true).await.is_err());
    assert_eq!(shared.lock().await.status(), VaultStatus::LoggedOut);
    assert_eq!(VaultService::load().status(), VaultStatus::LoggedOut);
    task.await.unwrap();
}

#[cfg(test)]
mod lock_epoch_tests {
    use super::*;
    use crate::v2::tests::{EMAIL, PASSWORD, fixture};

    #[test]
    fn v2_refresh_preserves_lock_epoch_while_lock_increments_it() {
        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        v2::bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();

        let session1 = Session::open(&sync, &master).unwrap();
        let view1 = session1.read(&sync, "https://vault.bitwarden.com").unwrap();
        let session2 = Session::open(&sync, &master).unwrap();
        let view2 = session2.read(&sync, "https://vault.bitwarden.com").unwrap();

        let mut svc = VaultService {
            api: BitwardenClient::new(),
            active_record: None,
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
        };

        // Initial unlock increments lock_epoch
        svc.publish_v2(std::sync::Arc::new(session1), view1, false);
        let after_unlock = svc.lock_generation();
        let gen_after_unlock = svc.generation();
        assert_eq!(after_unlock, 1);

        // In-place V2 refresh preserves lock_epoch while incrementing session_epoch
        svc.publish_v2(std::sync::Arc::new(session2), view2, true);
        assert_eq!(svc.lock_generation(), after_unlock);
        assert_eq!(svc.generation(), gen_after_unlock + 1);
        assert_eq!(svc.items.len(), 1);

        // Explicit lock() increments lock_epoch and clears memory
        svc.lock();
        assert_eq!(svc.lock_generation(), after_unlock + 1);
        assert!(svc.items.is_empty());
    }
}
