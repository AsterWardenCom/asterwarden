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
            is_active: true,
        };
        upsert_account(&rec)?;
        if let Some(two_factor) = tok.two_factor_token {
            save_remembered_2fa(&rec.account.server, email, &two_factor);
        }
        self.active_record = Some(rec);
        self.publish_v2(session, view);
        self.last_sync_error = None;
        Ok(VaultLoginOutcome::Unlocked)
    }

    pub(super) fn publish_v2(&mut self, session: Session, view: View) {
        self.lock();
        self.v2_session = Some(session);
        self.items = view.items;
        self.trashed_items = view.trash;
        self.folders = view.folders;
        self.sends = view.sends;
        self.organizations = view.organizations;
        self.collections = view.collections;
    }

    pub(super) fn apply_remote_v2(&mut self, mut sync: SyncResponse) -> Result<(), VaultError> {
        let web_base = self.web_vault_base();
        let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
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
        let previous = std::mem::replace(&mut rec.encrypted_sync, sync);
        let last = rec.account.last_sync.replace(Utc::now().timestamp());
        if let Err(err) = upsert_account(rec) {
            rec.encrypted_sync = previous;
            rec.account.last_sync = last;
            return Err(err.into());
        }
        let session = self.v2_session.take().ok_or(VaultError::Locked)?;
        self.publish_v2(session, view);
        Ok(())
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
        let (api, epoch, server, token, plan) = {
            let mut svc = vault.lock().await;
            if svc.active_account_id() != Some(expected_account) || !svc.can_create_personal() {
                return Err(VaultError::Locked);
            }
            if svc.sync_in_flight || crate::outbox::next(expected_account)?.is_some() {
                return Err(VaultError::Custom("请等待同步完成后再新建。".into()));
            }
            let rec = svc.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
            let plan = svc.v2_session.as_ref().ok_or(VaultError::Locked)?
                .plan(change,&rec.encrypted_sync)?;
            let (server, token) = match svc.valid_access_token().await {
                Err(VaultError::Api(ApiError::Unauthorized)) => {
                    svc.expire_session();
                    return Err(ApiError::Unauthorized.into());
                }
                result => result?,
            };
            svc.sync_in_flight = true;
            (svc.api.clone(), svc.generation(), server, token, plan)
        };
        let current = |svc: &Self| {
            svc.generation() == epoch && svc.active_account_id() == Some(expected_account)
        };
        let mut posted = false;
        let result = async {
            // A password change or rotation between login and creation must stop the POST.
            let fresh = api.read_snapshot(&server, &token, true).await?;
            {
                let svc = vault.lock().await;
                if !current(&svc) {
                    return Err(VaultError::Locked);
                }
                let rec = svc.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
                if fresh.profile.id != rec.account.user_id
                    || fresh.profile.key != rec.protected_user_key
                    || fresh.profile.email.trim().to_lowercase() != rec.account.email
                    || fresh.v2.is_none()
                {
                    return Err(ApiError::Unauthorized.into());
                }
                let session = svc.v2_session.as_ref().ok_or(VaultError::Locked)?;
                let web_base = svc.web_vault_base();
                plan.preflight(&rec.encrypted_sync,&fresh)?;
                session.verify(&fresh)?;
                session.read(&fresh, &web_base)?;
            }
            posted = true;
            let response=api.send_project_change(&server,&token,&plan).await?;
            let id=plan.response_id(response.as_deref(),&fresh)?;
            let sync=api.read_snapshot(&server,&token,true).await?;
            plan.confirm(&id,&fresh,&sync)?;
            Ok((id,sync))
        }
        .await;
        let mut svc = vault.lock().await;
        svc.sync_in_flight = false;
        if !current(&svc) {
            return Err(VaultError::Locked);
        }
        let result = result.and_then(|(id, sync)| {
            svc.apply_remote_v2(sync)?;
            Ok(id)
        });
        match result {
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                svc.expire_session();
                Err(ApiError::Unauthorized.into())
            }
            Err(_) if posted => Err(VaultError::Custom("V2_WRITE_UNCONFIRMED".into())),
            other => other,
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
        for (path, payload) in [
            (
                "POST /identity/accounts/prelogin",
                json!({"kdf":0,"kdfIterations":5000}),
            ),
            ("POST /identity/connect/token", token),
            ("GET /api/sync", wire.clone()),
            ("GET /api/sync", damaged.clone()),
            ("GET /api/sync", wire.clone()),
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", damaged),
            #[cfg(feature = "v2-create")]
            ("GET /api/sync", wire),
            #[cfg(feature = "v2-create")]
            ("POST /api/ciphers", json!(null)),
            ("GET /api/sync", changed),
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
            assert!(request.starts_with(path));
            if !path.ends_with("prelogin") {
                assert!(
                    request
                        .to_lowercase()
                        .contains("bitwarden-client-version: 2026.10.2")
                );
            }
            if path == "POST /api/ciphers" {
                // Drop the connection after accepting the request. Next expected request
                // must be the manual GET, never a repeated POST.
                continue;
            }
            let body = payload.to_string();
            conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(),body).as_bytes()).await.unwrap();
        }
    });
    let mut svc = VaultService::load();
    svc.login(server, EMAIL, PASSWORD, None, None)
        .await
        .unwrap();
    assert!(svc.is_read_only());
    let id = svc.active_account_id().unwrap().to_owned();
    assert_eq!(svc.status(), VaultStatus::Unlocked);
    assert!(svc.export_session_user_key_b64().is_none());
    assert!(svc.save_item_optimistic(svc.items[0].clone()).is_err());
    assert!(svc.delete_item("test-item").await.is_err());
    assert!(svc.set_archived("test-item", true).is_err());
    assert!(svc.create_folder("blocked").await.is_err());
    assert!(svc.enable_pin("123456").is_err());
    assert!(crate::outbox::next(&id).unwrap().is_none());
    svc.lock();
    assert!(svc.items.is_empty() && svc.v2_session.is_none());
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
    let shared = tokio::sync::Mutex::new(svc);
    VaultService::sync_shared(&shared, true).await.unwrap();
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
        let lost = VaultService::change_project(&shared, &id, draft())
            .await
            .unwrap_err();
        assert_eq!(lost.to_string(), "V2_WRITE_UNCONFIRMED");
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
