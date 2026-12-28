use super::*;
use crate::{
    db::PendingOpRecord,
    outbox::{self, RemoteCreateCandidate, UnconfirmedCreateCheckResult},
    types::{CipherType, SyncResponse},
};
use tokio::sync::Mutex;

enum UploadOutcome {
    Created {
        new_id: String,
        server_revision: Option<String>,
    },
    Updated {
        cipher_id: String,
        server_revision: Option<String>,
    },
    Done,
}

async fn upload(
    api: &BitwardenClient,
    server: &ServerConfig,
    token: &str,
    op: &PendingOpRecord,
) -> Result<UploadOutcome, VaultError> {
    let payload: serde_json::Value =
        serde_json::from_str(&op.payload_json).map_err(ApiError::from)?;
    let mut outcome = UploadOutcome::Done;
    if !matches!(
        op.op_type.as_str(),
        "move_ciphers_folder" | "soft_delete_ciphers_batch" | "permanent_delete_ciphers_batch"
    ) && op.target_id.as_deref().is_none_or(str::is_empty)
    {
        return Err(VaultError::Custom("Missing sync target".into()));
    }
    let exec_res: Result<(), ApiError> = match op.op_type.as_str() {
        "create_cipher" => match api.create_cipher(server, token, &payload).await {
            Ok(saved_raw) => {
                outcome = UploadOutcome::Created {
                    new_id: saved_raw.id,
                    server_revision: saved_raw.revision_date,
                };
                Ok(())
            }
            Err(e) => Err(e),
        },
        "create_org_cipher" => {
            let cipher_payload = payload.get("cipher").unwrap_or(&payload);
            let col_ids: Vec<String> = payload
                .get("collectionIds")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            match api
                .create_org_cipher(server, token, cipher_payload, &col_ids)
                .await
            {
                Ok(saved_raw) => {
                    outcome = UploadOutcome::Created {
                        new_id: saved_raw.id,
                        server_revision: saved_raw.revision_date,
                    };
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        "update_cipher" => {
            if let Some(cid) = op.target_id.as_deref() {
                match api.update_cipher(server, token, cid, &payload).await {
                    Ok(saved_raw) => {
                        outcome = UploadOutcome::Updated {
                            cipher_id: cid.to_owned(),
                            server_revision: saved_raw.revision_date,
                        };
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            }
        }
        "soft_delete_cipher" => {
            if let Some(cid) = op.target_id.as_deref() {
                match api.soft_delete_cipher(server, token, cid).await {
                    Ok(()) | Err(ApiError::NotFound) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            }
        }
        "archive_cipher" | "unarchive_cipher" => {
            api.set_archive(
                server,
                token,
                op.target_id.as_deref().unwrap_or_default(),
                op.op_type == "archive_cipher",
            )
            .await
        }
        "restore_cipher" => {
            if let Some(cid) = op.target_id.as_deref() {
                match api.restore_cipher(server, token, cid).await {
                    Ok(()) | Err(ApiError::NotFound) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            }
        }
        "permanent_delete_cipher" => {
            if let Some(cid) = op.target_id.as_deref() {
                match api.permanent_delete_cipher(server, token, cid).await {
                    Ok(()) | Err(ApiError::NotFound) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            }
        }
        "move_ciphers_folder" => {
            let ids: Vec<String> =
                serde_json::from_value(payload["ids"].clone()).map_err(ApiError::from)?;
            let folder_id = payload.get("folderId").and_then(|v| v.as_str());
            api.move_ciphers_folder(server, token, &ids, folder_id)
                .await
        }
        "soft_delete_ciphers_batch" => {
            let ids: Vec<String> =
                serde_json::from_value(payload["ids"].clone()).map_err(ApiError::from)?;
            api.soft_delete_ciphers_batch(server, token, &ids).await
        }
        "permanent_delete_ciphers_batch" => {
            let ids: Vec<String> =
                serde_json::from_value(payload["ids"].clone()).map_err(ApiError::from)?;
            api.permanent_delete_ciphers_batch(server, token, &ids)
                .await
        }
        "create_folder" => {
            let enc_name = payload["name"]
                .as_str()
                .ok_or_else(|| VaultError::Custom("Missing folder name".into()))?;
            match api.create_folder(server, token, enc_name).await {
                Ok(raw_f) => {
                    outcome = UploadOutcome::Created {
                        new_id: raw_f.id,
                        server_revision: raw_f.revision_date,
                    };
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        "rename_folder" => {
            let enc_name = payload["name"]
                .as_str()
                .ok_or_else(|| VaultError::Custom("Missing folder name".into()))?;
            if let Some(fid) = op.target_id.as_deref() {
                api.update_folder(server, token, fid, enc_name)
                    .await
                    .map(|_| ())
            } else {
                Ok(())
            }
        }
        "delete_folder" => {
            if let Some(fid) = op.target_id.as_deref() {
                match api.delete_folder(server, token, fid).await {
                    Ok(()) | Err(ApiError::NotFound) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            }
        }
        "share_cipher" => {
            if let Some(cid) = op.target_id.as_deref() {
                let cipher_payload = payload
                    .get("cipher")
                    .cloned()
                    .ok_or_else(|| VaultError::Custom("Missing cipher".into()))?;
                let col_ids: Vec<String> = serde_json::from_value(payload["collectionIds"].clone())
                    .map_err(ApiError::from)?;
                match api
                    .share_cipher(server, token, cid, &cipher_payload, &col_ids)
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                Ok(())
            }
        }
        "update_collections" => {
            if let Some(cid) = op.target_id.as_deref() {
                let col_ids: Vec<String> = serde_json::from_value(payload["collectionIds"].clone())
                    .map_err(ApiError::from)?;
                api.update_cipher_collections(server, token, cid, &col_ids)
                    .await
            } else {
                Ok(())
            }
        }
        _ => return Err(VaultError::Custom("Unknown sync operation".into())),
    };

    exec_res?;
    Ok(outcome)
}

enum InspectTarget {
    Folder { name: String },
    Cipher(Box<VaultItem>),
}

struct InspectContext {
    seq: i64,
    attempts: i64,
    op_type: String,
    target_id: String,
    local_name: String,
    dependent_edit_count: usize,
    match_target: InspectTarget,
    user_key: SymmetricKey,
    web_base: String,
    expected_profile_key: String,
}

fn extract_primary_uri_host(uris: &[String]) -> Option<String> {
    for raw in uris {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = url::Url::parse(trimmed)
            .or_else(|_| url::Url::parse(&format!("https://{trimmed}")));
        if let Ok(u) = parsed {
            if let Some(host) = u.host_str() {
                let h = host.trim().to_lowercase();
                if !h.is_empty() {
                    return Some(h);
                }
            }
        }
    }
    None
}

fn decrypt_create_op_target(
    op: &PendingOpRecord,
    target_id: &str,
    ring: &KeyRing,
) -> Option<InspectTarget> {
    let payload: serde_json::Value = serde_json::from_str(&op.payload_json).ok()?;
    if op.op_type == "create_folder" {
        let enc_name = payload.get("name")?.as_str()?;
        let name = crate::crypto::decrypt_string(Some(enc_name), &ring.user_key).ok()?;
        return Some(InspectTarget::Folder { name });
    }
    let mut cipher_val = if op.op_type == "create_org_cipher" {
        payload.get("cipher").cloned()?
    } else {
        payload
    };
    if let Some(obj) = cipher_val.as_object_mut() {
        obj.insert("id".into(), serde_json::Value::String(target_id.to_owned()));
    }
    let raw: RawCipher = serde_json::from_value(cipher_val).ok()?;
    let item = decrypt_cipher(&raw, ring).ok().flatten()?;
    Some(InspectTarget::Cipher(Box::new(item)))
}

fn match_remote_create_candidates(
    target: &InspectTarget,
    remote_sync: &SyncResponse,
    user_key: SymmetricKey,
    web_base: &str,
) -> (String, Vec<RemoteCreateCandidate>) {
    let mut bundle = decrypt_sync_vault(remote_sync, user_key, web_base);
    let mut candidates = Vec::new();
    match target {
        InspectTarget::Folder { name } => {
            let needle = name.trim().to_lowercase();
            if !needle.is_empty() {
                for rf in &bundle.folders {
                    if rf.name.trim().to_lowercase() == needle {
                        let rev = remote_sync
                            .folders
                            .iter()
                            .find(|raw| raw.id == rf.id)
                            .and_then(|raw| raw.revision_date.clone());
                        candidates.push(RemoteCreateCandidate {
                            id: rf.id.clone(),
                            name: rf.name.clone(),
                            subtitle: String::new(),
                            revision_date: rev,
                            creation_date: None,
                            exact_match: true,
                        });
                    }
                }
            }
        }
        InspectTarget::Cipher(local) => {
            let local_name_norm = local.name.trim().to_lowercase();
            let local_login = local.login.as_ref();
            let local_user_norm = local_login
                .map(|l| l.username.trim().to_lowercase())
                .unwrap_or_default();
            let local_host = local_login.and_then(|l| extract_primary_uri_host(&l.uris));

            for remote in &bundle.items {
                if remote.cipher_type != local.cipher_type {
                    continue;
                }
                if remote.organization_id != local.organization_id {
                    continue;
                }
                let remote_name_norm = remote.name.trim().to_lowercase();
                let name_match = !local_name_norm.is_empty() && remote_name_norm == local_name_norm;

                let (matched, exact_match) = match local.cipher_type {
                    CipherType::Login => {
                        let remote_login = remote.login.as_ref();
                        let remote_user_norm = remote_login
                            .map(|l| l.username.trim().to_lowercase())
                            .unwrap_or_default();
                        let remote_host =
                            remote_login.and_then(|l| extract_primary_uri_host(&l.uris));
                        let username_match =
                            !local_user_norm.is_empty() && remote_user_norm == local_user_norm;
                        let host_match = local_host.is_some() && remote_host == local_host;
                        let is_candidate = name_match || (username_match && host_match);
                        let is_exact = if !local_user_norm.is_empty() {
                            name_match && username_match
                        } else {
                            name_match
                                && remote_user_norm.is_empty()
                                && (local_host.is_none() || host_match)
                        };
                        (is_candidate, is_exact)
                    }
                    CipherType::SecureNote => {
                        let is_exact = name_match && remote.notes.trim() == local.notes.trim();
                        (name_match, is_exact)
                    }
                    CipherType::Card => {
                        let same_num = remote.card.as_ref().map(|c| c.number.trim())
                            == local.card.as_ref().map(|c| c.number.trim());
                        (name_match, name_match && same_num)
                    }
                    CipherType::Identity => {
                        let same_email = remote
                            .identity
                            .as_ref()
                            .map(|i| i.email.trim().to_lowercase())
                            == local
                                .identity
                                .as_ref()
                                .map(|i| i.email.trim().to_lowercase());
                        (name_match, name_match && same_email)
                    }
                    CipherType::SshKey => {
                        let same_pub = remote.ssh_key.as_ref().map(|s| s.public_key.trim())
                            == local.ssh_key.as_ref().map(|s| s.public_key.trim());
                        (name_match, name_match && same_pub)
                    }
                };

                if matched {
                    candidates.push(RemoteCreateCandidate {
                        id: remote.id.clone(),
                        name: remote.name.clone(),
                        subtitle: remote.subtitle(),
                        revision_date: remote.revision_date.clone(),
                        creation_date: remote.creation_date.clone(),
                        exact_match,
                    });
                }
            }
        }
    }

    for item in &mut bundle.items {
        item.zeroize_secrets();
    }
    for item in &mut bundle.trashed_items {
        item.zeroize_secrets();
    }

    candidates.sort_by(|a, b| {
        b.exact_match
            .cmp(&a.exact_match)
            .then_with(|| {
                b.creation_date
                    .as_deref()
                    .unwrap_or("")
                    .cmp(a.creation_date.as_deref().unwrap_or(""))
            })
            .then_with(|| {
                b.revision_date
                    .as_deref()
                    .unwrap_or("")
                    .cmp(a.revision_date.as_deref().unwrap_or(""))
            })
    });

    let status = if candidates.is_empty() {
        "not_found"
    } else if candidates.len() == 1 && candidates[0].exact_match {
        "matched"
    } else {
        "ambiguous"
    };
    (status.to_owned(), candidates)
}

impl VaultService {
    fn begin_sync(&mut self) -> Result<Option<String>, VaultError> {
        if !self.has_unlocked_keys() {
            return Err(VaultError::Locked);
        }
        if self.sync_in_flight {
            return Err(VaultError::Custom("Sync already in progress".into()));
        }
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        if rec.account.is_demo {
            return Ok(None);
        }
        self.sync_in_flight = true;
        Ok(Some(rec.id.clone()))
    }

    fn finish_sync(&mut self, result: &Result<usize, VaultError>) {
        self.sync_in_flight = false;
        self.last_sync_error = result.as_ref().err().map(ToString::to_string);
        if matches!(result, Err(VaultError::Api(ApiError::Unauthorized))) {
            self.expire_session();
        }
    }

    fn apply_remote(&mut self, sync: SyncResponse) -> Result<(), VaultError> {
        #[cfg(feature = "v2-preview")]
        if self.is_v2_session() {
            return self.apply_remote_v2(sync);
        }
        if sync.v2.is_some() {
            return Err(ApiError::Unauthorized.into());
        }
        let user_key = self
            .key_ring
            .as_ref()
            .ok_or(VaultError::Locked)?
            .user_key
            .clone();
        let base = self.web_vault_base();
        let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
        if !rec.encrypted_sync.profile.key.is_empty()
            && !sync.profile.key.is_empty()
            && rec.encrypted_sync.profile.key != sync.profile.key
        {
            return Err(ApiError::Unauthorized.into());
        }
        // Local edits may arrive during GET. Keep the optimistic view and let
        // the next sync pull a fresh snapshot after those edits have uploaded.
        if outbox::next(&rec.id)?.is_some() {
            return Err(VaultError::Custom("Local edits pending sync".into()));
        }
        let old = std::mem::replace(&mut rec.encrypted_sync, sync);
        let previous = rec.account.last_sync.replace(Utc::now().timestamp());
        if let Err(err) = upsert_account(rec) {
            rec.encrypted_sync = old;
            rec.account.last_sync = previous;
            return Err(err.into());
        }
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, &base);
        self.apply_bundle(bundle);
        Ok(())
    }

    fn finish_upload(
        &mut self,
        op: &PendingOpRecord,
        result: Result<UploadOutcome, VaultError>,
    ) -> Result<(), VaultError> {
        match result {
            Err(e) => {
                let uncertain = match &e {
                    VaultError::Api(ApiError::Network(_)) => true,
                    VaultError::Api(ApiError::Http { status, .. }) => {
                        *status >= 500 || *status == 408
                    }
                    _ => false,
                };
                if outbox::is_create_op(&op.op_type) && uncertain {
                    let msg = format!("{}{}", outbox::UNCONFIRMED_CREATE_PREFIX, e);
                    mark_pending_op_error(op.seq, &msg)?;
                    return Err(VaultError::Custom(msg));
                }
                let err_str = e.to_string();
                let safe_err = if err_str.starts_with(outbox::UNCONFIRMED_CREATE_PREFIX) {
                    format!("REJECTED: {err_str}")
                } else {
                    err_str
                };
                mark_pending_op_error(op.seq, &safe_err)?;
                Err(e)
            }
            Ok(UploadOutcome::Created {
                new_id,
                server_revision,
            }) => self.confirm_creation(op, &new_id, server_revision.as_deref()),
            Ok(UploadOutcome::Updated {
                cipher_id,
                server_revision,
            }) => self.confirm_update(op, &cipher_id, server_revision.as_deref()),
            Ok(UploadOutcome::Done) => Ok(outbox::acknowledge(op, None)?),
        }
    }

    fn prepare_inspect_unconfirmed_create(&self, seq: i64) -> Result<InspectContext, VaultError> {
        self.require_v1()?;
        let ring = self.key_ring.as_ref().ok_or(VaultError::Locked)?;
        let rec = self.active_record.as_ref().ok_or(VaultError::LoggedOut)?;
        if rec.account.is_demo {
            return Err(VaultError::Custom(
                "Demo account does not sync with a remote server".into(),
            ));
        }
        let op = outbox::get_pending_op(&rec.id, seq)?
            .ok_or_else(|| VaultError::Custom("Pending operation not found".into()))?;
        if !outbox::is_unconfirmed_create(&op) {
            return Err(VaultError::Custom(
                "Operation is no longer awaiting confirmation".into(),
            ));
        }
        let target_id = op
            .target_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VaultError::Custom("Missing temporary target ID".into()))?;
        let dependent_edit_count = outbox::count_dependent_ops(&rec.id, op.seq, &target_id)?;

        let decrypted_target = decrypt_create_op_target(&op, &target_id, ring);
        let (local_name, match_target) = if op.op_type == "create_folder" {
            let current_name = self
                .folders
                .iter()
                .find(|f| f.id == target_id)
                .map(|f| f.name.clone());
            let target = decrypted_target.or_else(|| {
                current_name
                    .clone()
                    .map(|name| InspectTarget::Folder { name })
            });
            let Some(target) = target else {
                return Err(VaultError::Custom(
                    "Local pending folder could not be resolved".into(),
                ));
            };
            let display_name = current_name.unwrap_or_else(|| match &target {
                InspectTarget::Folder { name } => name.clone(),
                InspectTarget::Cipher(item) => item.name.clone(),
            });
            (display_name, target)
        } else {
            let current_item = self
                .items
                .iter()
                .chain(&self.trashed_items)
                .find(|i| i.id == target_id)
                .cloned();
            let target = decrypted_target
                .or_else(|| current_item.clone().map(|i| InspectTarget::Cipher(Box::new(i))));
            let Some(target) = target else {
                return Err(VaultError::Custom(
                    "Local pending item could not be resolved".into(),
                ));
            };
            let display_name = current_item.map(|i| i.name).unwrap_or_else(|| match &target {
                InspectTarget::Cipher(item) => item.name.clone(),
                InspectTarget::Folder { name } => name.clone(),
            });
            (display_name, target)
        };

        Ok(InspectContext {
            seq: op.seq,
            attempts: op.attempts,
            op_type: op.op_type,
            target_id,
            local_name,
            dependent_edit_count,
            match_target,
            user_key: ring.user_key.clone(),
            web_base: self.web_vault_base(),
            expected_profile_key: rec.encrypted_sync.profile.key.clone(),
        })
    }

    fn finalize_inspect_unconfirmed_create(
        mut ctx: InspectContext,
        remote_sync: SyncResponse,
    ) -> Result<UnconfirmedCreateCheckResult, VaultError> {
        if remote_sync.v2.is_some()
            || (!ctx.expected_profile_key.is_empty()
                && !remote_sync.profile.key.is_empty()
                && ctx.expected_profile_key != remote_sync.profile.key)
        {
            if let InspectTarget::Cipher(item) = &mut ctx.match_target {
                item.zeroize_secrets();
            }
            return Err(ApiError::Unauthorized.into());
        }
        let (status, candidates) = match_remote_create_candidates(
            &ctx.match_target,
            &remote_sync,
            ctx.user_key,
            &ctx.web_base,
        );
        if let InspectTarget::Cipher(item) = &mut ctx.match_target {
            item.zeroize_secrets();
        }
        Ok(UnconfirmedCreateCheckResult {
            seq: ctx.seq,
            attempts: ctx.attempts,
            op_type: ctx.op_type,
            target_id: ctx.target_id,
            local_name: ctx.local_name,
            dependent_edit_count: ctx.dependent_edit_count,
            status,
            candidates,
        })
    }

    /// B02: Strictly read-only remote check for an unconfirmed create operation.
    /// Does NOT flush `pending_ops`, does NOT call `apply_remote`, and does NOT mutate local storage.
    pub async fn inspect_unconfirmed_create(
        &mut self,
        seq: i64,
    ) -> Result<UnconfirmedCreateCheckResult, VaultError> {
        let ctx = self.prepare_inspect_unconfirmed_create(seq)?;
        let (server, token) = match self.valid_access_token().await {
            Ok(creds) => creds,
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                self.expire_session();
                return Err(ApiError::Unauthorized.into());
            }
            Err(e) => return Err(e),
        };
        let remote_sync = match self.api.read_snapshot(&server, &token, false).await {
            Ok(sync) => sync,
            Err(ApiError::Unauthorized) => {
                self.expire_session();
                return Err(ApiError::Unauthorized.into());
            }
            Err(e) => return Err(e.into()),
        };
        Self::finalize_inspect_unconfirmed_create(ctx, remote_sync)
    }

    /// B02: Strictly read-only remote check for an unconfirmed create operation,
    /// releasing the vault mutex across the network GET and decryption.
    pub async fn inspect_unconfirmed_create_shared(
        vault: &Mutex<Self>,
        seq: i64,
    ) -> Result<UnconfirmedCreateCheckResult, VaultError> {
        let (ctx, api, server, token, epoch, account_id) = {
            let mut svc = vault.lock().await;
            let ctx = svc.prepare_inspect_unconfirmed_create(seq)?;
            let api = svc.api.clone();
            let epoch = svc.session_epoch;
            let account_id = svc
                .active_account_id()
                .map(str::to_owned)
                .ok_or(VaultError::LoggedOut)?;
            let (server, token) = match svc.valid_access_token().await {
                Ok(creds) => creds,
                Err(VaultError::Api(ApiError::Unauthorized)) => {
                    svc.expire_session();
                    return Err(ApiError::Unauthorized.into());
                }
                Err(e) => return Err(e),
            };
            (ctx, api, server, token, epoch, account_id)
        };
        let remote_sync = match api.read_snapshot(&server, &token, false).await {
            Ok(sync) => sync,
            Err(ApiError::Unauthorized) => {
                let mut svc = vault.lock().await;
                if svc.session_epoch == epoch && svc.active_account_id() == Some(account_id.as_str())
                {
                    svc.expire_session();
                }
                return Err(ApiError::Unauthorized.into());
            }
            Err(e) => return Err(e.into()),
        };
        Self::finalize_inspect_unconfirmed_create(ctx, remote_sync)
    }

    pub async fn sync(&mut self) -> Result<(), VaultError> {
        self.run_sync(true).await.map(|_| ())
    }

    pub async fn flush_pending_ops(&mut self) -> Result<usize, VaultError> {
        self.run_sync(false).await
    }

    async fn run_sync(&mut self, pull: bool) -> Result<usize, VaultError> {
        let Some(account) = self.begin_sync()? else {
            return Ok(0);
        };
        let result = async {
            let mut count = 0;
            while let Some(op) = outbox::next(&account)? {
                self.require_v1()?;
                if outbox::is_unconfirmed_create(&op) {
                    let err = op.last_error.clone().unwrap_or_else(|| {
                        format!(
                            "{}Create operation unconfirmed; sync and reconcile before retrying.",
                            outbox::UNCONFIRMED_CREATE_PREFIX
                        )
                    });
                    return Err(VaultError::Custom(err));
                }
                let (server, token) = self.valid_access_token().await?;
                outbox::claim(&op)?;
                let res = upload(&self.api, &server, &token, &op).await;
                self.finish_upload(&op, res)?;
                count += 1;
            }
            if pull {
                let (server, token) = self.valid_access_token().await?;
                let sync = self
                    .api
                    .read_snapshot(&server, &token, self.is_v2_session())
                    .await?;
                self.apply_remote(sync)?;
            }
            Ok(count)
        }
        .await;
        self.finish_sync(&result);
        result
    }

    // Engine path: keep keys inside the service, take only the encrypted request
    // and credentials across the network await. Lock, search and save stay usable.
    pub async fn sync_shared(vault: &Mutex<Self>, pull: bool) -> Result<usize, VaultError> {
        let (account, epoch, api, is_v2) = {
            let mut svc = vault.lock().await;
            let Some(account) = svc.begin_sync()? else {
                return Ok(0);
            };
            (
                account,
                svc.session_epoch,
                svc.api.clone(),
                svc.is_v2_session(),
            )
        };
        let result = async {
            let mut count = 0;
            loop {
                let (op, server, token) = {
                    let mut svc = vault.lock().await;
                    if svc.session_epoch != epoch
                        || svc.active_account_id() != Some(account.as_str())
                    {
                        return Err(VaultError::Locked);
                    }
                    let op = outbox::next(&account)?;
                    if op.is_none() && !pull {
                        break;
                    }
                    if let Some(op) = &op {
                        svc.require_v1()?;
                        if outbox::is_unconfirmed_create(op) {
                            let err = op.last_error.clone().unwrap_or_else(|| {
                                format!(
                                    "{}Create operation unconfirmed; sync and reconcile before retrying.",
                                    outbox::UNCONFIRMED_CREATE_PREFIX
                                )
                            });
                            return Err(VaultError::Custom(err));
                        }
                    }
                    let (server, token) = svc.valid_access_token().await?;
                    if let Some(op) = &op {
                        outbox::claim(op)?;
                    }
                    (op, server, token)
                };
                if let Some(op) = op {
                    let reply = upload(&api, &server, &token, &op).await;
                    let mut svc = vault.lock().await;
                    if svc.active_account_id() != Some(&account) {
                        // A completed create still needs an ID mapping for the old
                        // encrypted vault. Never apply it to the newly active one.
                        if let Some(rec) = load_account_by_id(&account) {
                            let mut detached = VaultService::load();
                            detached.active_record = Some(rec);
                            detached.finish_upload(&op, reply)?;
                        }
                        return Err(VaultError::Locked);
                    }
                    svc.finish_upload(&op, reply)?;
                    count += 1;
                } else {
                    let sync = api.read_snapshot(&server, &token, is_v2).await?;
                    let mut svc = vault.lock().await;
                    if svc.session_epoch != epoch
                        || svc.active_account_id() != Some(account.as_str())
                    {
                        return Err(VaultError::Locked);
                    }
                    svc.apply_remote(sync)?;
                    break;
                }
            }
            Ok(count)
        }
        .await;
        let mut svc = vault.lock().await;
        if svc.active_account_id() == Some(&account)
            && (svc.session_epoch == epoch || result.is_ok())
        {
            svc.finish_sync(&result);
        } else {
            svc.sync_in_flight = false;
        }
        result
    }

    // Only change identities (and verified server revision) here. A server response
    // may be older than local edits, moves or deletes still waiting behind the create.
    fn confirm_creation(
        &mut self,
        op: &crate::db::PendingOpRecord,
        new: &str,
        server_revision: Option<&str>,
    ) -> Result<(), VaultError> {
        let old = op
            .target_id
            .as_deref()
            .ok_or_else(|| VaultError::Custom("Missing temporary ID".into()))?;
        if new.is_empty() {
            return Err(VaultError::Custom("Missing server ID".into()));
        }
        let rev = server_revision.map(str::trim).filter(|s| !s.is_empty());
        let rec = self.active_record.as_mut().ok_or(VaultError::LoggedOut)?;
        let folder = op.op_type == "create_folder";
        if folder {
            let mut sync = rec.encrypted_sync.clone();
            for c in &mut sync.ciphers {
                if c.folder_id.as_deref() == Some(old) {
                    c.folder_id = Some(new.into());
                }
            }
            for f in &mut sync.folders {
                if f.id == old {
                    f.id = new.into();
                    if let Some(r) = rev {
                        f.revision_date = Some(r.to_owned());
                    }
                }
            }
            crate::outbox::acknowledge(op, Some((old, new, &sync)))?;
            rec.encrypted_sync = sync;
        } else {
            let pos = rec
                .encrypted_sync
                .ciphers
                .iter()
                .position(|c| c.id == old);
            let updated_cipher = pos.map(|idx| {
                let mut c = rec.encrypted_sync.ciphers[idx].clone();
                c.id = new.into();
                if let Some(r) = rev {
                    c.revision_date = Some(r.to_owned());
                }
                c
            });
            crate::outbox::acknowledge_cipher_remap(op, old, new, updated_cipher.as_ref(), rev)?;
            if let (Some(idx), Some(c)) = (pos, updated_cipher) {
                rec.encrypted_sync.ciphers[idx] = c;
            }
        }
        if self.key_ring.is_some() {
            self.id_changes.insert(old.into(), new.into());
        }
        for item in self.items.iter_mut().chain(&mut self.trashed_items) {
            if !folder && item.id == old {
                item.id = new.into();
                if let Some(r) = rev {
                    item.revision_date = Some(r.to_owned());
                }
            }
            if folder && item.folder_id.as_deref() == Some(old) {
                item.folder_id = Some(new.into());
            }
        }
        if folder {
            for f in &mut self.folders {
                if f.id == old {
                    f.id = new.into();
                }
            }
        }
        Ok(())
    }

    fn confirm_update(
        &mut self,
        op: &crate::db::PendingOpRecord,
        cipher_id: &str,
        server_revision: Option<&str>,
    ) -> Result<(), VaultError> {
        let rev = server_revision.map(str::trim).filter(|s| !s.is_empty());
        let fallback_cipher = self
            .active_record
            .as_ref()
            .and_then(|r| r.encrypted_sync.ciphers.iter().find(|c| c.id == cipher_id))
            .cloned();
        crate::outbox::acknowledge_update(op, cipher_id, rev, fallback_cipher.as_ref())?;
        if let Some(r) = rev {
            if let Some(rec) = self.active_record.as_mut() {
                if let Some(c) = rec
                    .encrypted_sync
                    .ciphers
                    .iter_mut()
                    .find(|c| c.id == cipher_id)
                {
                    c.revision_date = Some(r.to_owned());
                }
            }
            for item in self.items.iter_mut().chain(&mut self.trashed_items) {
                if item.id == cipher_id {
                    item.revision_date = Some(r.to_owned());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{list_pending_ops, open_db};
    #[tokio::test]
    async fn queued_edits_survive_rollback_restart_and_id_resolution() {
        let dir = std::env::temp_dir().join(format!("aw-test-{}", uuid::Uuid::new_v4()));
        crate::store::set_data_dir_override(dir.clone());
        let mut v = VaultService::load();
        v.start_demo().unwrap();
        let rec = v.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        upsert_account(rec).unwrap();
        let id = rec.id.clone();
        let remote = rec.encrypted_sync.clone();
        let mut item = v.items.iter().find(|x| x.login.is_some()).unwrap().clone();
        item.id.clear();
        let mut local = v.save_item_optimistic(item).unwrap();
        local.name = "offline edit".into();
        let local = v.save_item_optimistic(local).unwrap();
        assert_eq!(list_pending_ops(&id).len(), 1);
        assert_eq!(v.list_accounts()[0].item_count, remote.ciphers.len() + 1);
        assert!(v.apply_remote(remote.clone()).is_err());
        assert!(v.sync().await.is_err()); // fixture has no network credentials
        assert!(v.sync_status().last_error.is_some());

        let db = open_db().unwrap();
        db.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON pending_ops BEGIN SELECT RAISE(ABORT,'forced failure'); END;").unwrap();
        assert!(v.delete_item(&local.id).await.is_err());
        assert!(v.items.iter().any(|i| i.id == local.id));
        db.execute_batch("DROP TRIGGER fail").unwrap();
        drop(db);
        v.lock();
        let mut v = VaultService::load();
        v.unlock(crate::store::DEMO_PASSWORD).unwrap();
        assert!(v.items.iter().any(|i| i.name == "offline edit"));
        let first = outbox::next(&id).unwrap().unwrap();
        outbox::claim(&first).unwrap();
        let mut edited = local.clone();
        edited.name = "edited in flight".into();
        v.save_item_optimistic(edited).unwrap();
        let folder = v.create_folder("work").await.unwrap();
        v.batch_move_folder(std::slice::from_ref(&local.id), Some(folder.id.clone()))
            .unwrap();
        v.confirm_creation(&first, "server-id", Some("2026-01-01T00:00:00Z"))
            .unwrap();
        let ops = list_pending_ops(&id);
        assert_eq!(ops[0].op_type, "update_cipher");
        assert_eq!(ops[0].target_id.as_deref(), Some("server-id"));
        assert!(ops[2].payload_json.contains("server-id"));
        assert!(
            v.items
                .iter()
                .any(|i| i.name == "edited in flight" && i.id == "server-id")
        );
        outbox::acknowledge(&ops[0], None).unwrap();
        v.confirm_creation(&ops[1], "server-folder", None).unwrap();
        assert!(
            outbox::next(&id)
                .unwrap()
                .unwrap()
                .payload_json
                .contains("server-folder")
        );
        assert_eq!(
            v.items
                .iter()
                .find(|i| i.id == "server-id")
                .unwrap()
                .folder_id
                .as_deref(),
            Some("server-folder")
        );
        let mut other = local.clone();
        other.id.clear();
        let new = v.save_item_optimistic(other).unwrap();
        v.permanent_delete_item(&new.id).await.unwrap();
        assert_eq!(list_pending_ops(&id).len(), 1);
        // Stale revision_date on an existing item must be rejected before enqueueing.
        let mut stale_local = local.clone();
        stale_local.revision_date = Some("2000-01-01T00:00:00Z".into());
        assert!(
            v.save_item_optimistic(stale_local)
                .unwrap_err()
                .to_string()
                .starts_with("CONFLICT:")
        );
        assert_eq!(list_pending_ops(&id).len(), 1);
        // Simulate an editor that was opened with the current revision before the create response.
        let mut refreshed_local = local;
        refreshed_local.revision_date = v
            .items
            .iter()
            .find(|i| i.id == "server-id")
            .and_then(|i| i.revision_date.clone());
        let resolved = v.save_item_optimistic(refreshed_local).unwrap();
        assert_eq!(resolved.id, "server-id");
        assert_eq!(
            list_pending_ops(&id).last().unwrap().op_type,
            "update_cipher"
        );
        exercise_http(v, &id).await;
        exercise_unconfirmed_create_dedup().await;
        exercise_offline_revision_baseline().await;
        exercise_cipher_deltas().await;
        exercise_b01_safe_resolution_and_stale_guard().await;
        exercise_b02_readonly_inspect_unconfirmed().await;
        exercise_b03_server_revision_propagation().await;
        exercise_b04_crash_safe_claim_and_explicit_rejection().await;
        #[cfg(feature = "v2-preview")]
        super::super::preview::exercise_login().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn exercise_cipher_deltas() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        let db = open_db().unwrap();
        let sync_json_before: String = db
            .query_row(
                "SELECT sync_json FROM accounts WHERE id = ?1",
                rusqlite::params![account_id],
                |r| r.get(0),
            )
            .unwrap();
        let delta_count_initial: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM account_cipher_deltas WHERE account_id = ?1",
                rusqlite::params![account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(delta_count_initial, 0);

        // 1. Single-item V1 create/edit writes to `account_cipher_deltas` WITHOUT rewriting `accounts.sync_json`.
        let mut draft = vault.items[0].clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.name = "Delta Created Item".into();
        let created = vault.save_item_optimistic(draft).unwrap();
        let temp_id = created.id.clone();

        let sync_json_after_save: String = db
            .query_row(
                "SELECT sync_json FROM accounts WHERE id = ?1",
                rusqlite::params![account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            sync_json_before, sync_json_after_save,
            "single-item V1 save must NOT rewrite accounts.sync_json"
        );
        let delta_count_after_save: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM account_cipher_deltas WHERE account_id = ?1 AND cipher_id = ?2 AND cipher_json IS NOT NULL",
                rusqlite::params![account_id, temp_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(delta_count_after_save, 1);

        // Also test archive, soft-delete, restore, and permanent-delete deltas without touching sync_json.
        let existing_id = vault
            .items
            .iter()
            .find(|i| i.id != temp_id)
            .unwrap()
            .id
            .clone();
        vault.set_archived(&existing_id, true).unwrap();
        vault.delete_item(&existing_id).await.unwrap();
        vault.restore_item(&existing_id).await.unwrap();
        let sync_json_after_ops: String = db
            .query_row(
                "SELECT sync_json FROM accounts WHERE id = ?1",
                rusqlite::params![account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sync_json_before, sync_json_after_ops);

        // 2. Reloading the account from SQLite merges the deltas cleanly.
        let reloaded_rec = load_account_by_id(&account_id).unwrap();
        assert!(
            reloaded_rec
                .encrypted_sync
                .ciphers
                .iter()
                .any(|c| c.id == temp_id),
            "reloaded account must contain delta-created cipher"
        );
        assert!(
            reloaded_rec
                .encrypted_sync
                .ciphers
                .iter()
                .any(|c| c.id == existing_id && c.archived_date.is_some() && c.deleted_date.is_none()),
            "reloaded account must reflect delta archive/restore mutations"
        );
        let mut reloaded_svc = VaultService::load();
        reloaded_svc.unlock(crate::store::DEMO_PASSWORD).unwrap();
        assert!(
            reloaded_svc
                .items
                .iter()
                .any(|i| i.id == temp_id && i.name == "Delta Created Item")
        );

        // 3. ID remap moves the delta row from `temp_id` to `server-delta-id` without rewriting sync_json.
        let create_op = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(create_op.op_type, "create_cipher");
        assert_eq!(create_op.target_id.as_deref(), Some(temp_id.as_str()));
        vault
            .confirm_creation(&create_op, "server-delta-id", Some("2026-01-01T00:00:00Z"))
            .unwrap();

        let old_delta_exists: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM account_cipher_deltas WHERE account_id = ?1 AND cipher_id = ?2",
                rusqlite::params![account_id, temp_id],
                |r| r.get(0),
            )
            .unwrap();
        let new_delta_json: String = db
            .query_row(
                "SELECT cipher_json FROM account_cipher_deltas WHERE account_id = ?1 AND cipher_id = ?2",
                rusqlite::params![account_id, "server-delta-id"],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_delta_exists, 0, "old temp ID delta row must be removed after remap");
        let parsed_new: RawCipher = serde_json::from_str(&new_delta_json).unwrap();
        assert_eq!(parsed_new.id, "server-delta-id");
        let sync_json_after_remap: String = db
            .query_row(
                "SELECT sync_json FROM accounts WHERE id = ?1",
                rusqlite::params![account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            sync_json_before, sync_json_after_remap,
            "cipher ID remap must not rewrite accounts.sync_json"
        );

        // Permanent delete writes a NULL tombstone in account_cipher_deltas and removes cipher on reload.
        vault.permanent_delete_item("server-delta-id").await.unwrap();
        let tombstone: Option<String> = db
            .query_row(
                "SELECT cipher_json FROM account_cipher_deltas WHERE account_id = ?1 AND cipher_id = ?2",
                rusqlite::params![account_id, "server-delta-id"],
                |r| r.get(0),
            )
            .unwrap();
        assert!(tombstone.is_none());
        let after_del = load_account_by_id(&account_id).unwrap();
        assert!(!after_del.encrypted_sync.ciphers.iter().any(|c| c.id == "server-delta-id"));

        // 4. `upsert_account` after full sync clears the delta table cleanly.
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        let rec = vault.active_record.as_ref().unwrap();
        upsert_account(rec).unwrap();
        let delta_count_after_sync: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM account_cipher_deltas WHERE account_id = ?1",
                rusqlite::params![account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            delta_count_after_sync, 0,
            "upsert_account must clear account_cipher_deltas atomically"
        );
    }

    async fn exercise_unconfirmed_create_dedup() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };
        use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&post_hits);

        // Server accepts one POST /api/ciphers and drops the TCP connection without responding.
        let server_task = tokio::spawn(async move {
            if let Ok(Ok((mut conn, _))) =
                timeout(Duration::from_secs(5), listener.accept()).await
            {
                let mut buf = [0u8; 8192];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"POST /api/ciphers ") {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                }
                drop(conn);
            }
            // Wait briefly to prove no second request arrives.
            if let Ok(Ok((mut conn, _))) =
                timeout(Duration::from_millis(300), listener.accept()).await
            {
                let mut buf = [0u8; 8192];
                let _ = conn.read(&mut buf).await;
                hits_clone.fetch_add(1, Ordering::SeqCst);
                drop(conn);
            }
        });

        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        rec.account.server = ServerConfig {
            preset: ServerPreset::Custom,
            base_url: Some(format!("http://{addr}")),
        };
        rec.tokens = Some(StoredTokens {
            access_token: "local-fixture".into(),
            refresh_token: None,
            expires_at: Utc::now().timestamp() + 600,
        });
        let account_id = rec.id.clone();
        // Clear any leftover ops from previous scenarios on demo account
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        let mut draft = vault.items[0].clone();
        draft.id.clear();
        draft.name = "Dedup Test Item".into();
        draft.revision_date = None;
        vault.save_item_optimistic(draft).unwrap();
        let ops = list_pending_ops(&account_id);
        assert_eq!(ops.len(), 1);
        let create_seq = ops[0].seq;

        // First flush: sends POST, server drops connection -> recorded as UNCONFIRMED_CREATE:
        let err1 = vault.flush_pending_ops().await.unwrap_err();
        assert!(
            err1.to_string()
                .starts_with(outbox::UNCONFIRMED_CREATE_PREFIX),
            "expected UNCONFIRMED_CREATE prefix, got: {err1}"
        );
        let op_after_1 = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(op_after_1.attempts, 1);
        assert!(
            op_after_1
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with(outbox::UNCONFIRMED_CREATE_PREFIX))
        );

        // Second flush: MUST pause without sending a second POST!
        let err2 = vault.flush_pending_ops().await.unwrap_err();
        assert!(err2
            .to_string()
            .starts_with(outbox::UNCONFIRMED_CREATE_PREFIX));
        assert!(
            vault
                .last_sync_error
                .as_deref()
                .is_some_and(|e| e.starts_with(outbox::UNCONFIRMED_CREATE_PREFIX))
        );
        assert_eq!(outbox::next(&account_id).unwrap().unwrap().attempts, 1);

        server_task.await.unwrap();
        assert_eq!(
            post_hits.load(Ordering::SeqCst),
            1,
            "must NOT blindly re-POST an unconfirmed create"
        );

        // Expose unconfirmed creates via list_unconfirmed_creates (metadata only, zero secrets)
        let unconfirmed = outbox::list_unconfirmed_creates(&account_id).unwrap();
        assert_eq!(unconfirmed.len(), 1);
        assert_eq!(unconfirmed[0].seq, create_seq);
        assert_eq!(unconfirmed[0].op_type, "create_cipher");
        assert!(unconfirmed[0].last_error.starts_with(outbox::UNCONFIRMED_CREATE_PREFIX));

        // Resolve helper: reset for retry -> no longer listed as unconfirmed
        outbox::resolve_unconfirmed_op(&account_id, create_seq, false).unwrap();
        let reset_op = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(reset_op.attempts, 0);
        assert!(reset_op.last_error.is_none());
        assert!(outbox::list_unconfirmed_creates(&account_id).unwrap().is_empty());

        // Test discard WITH matched_remote_id remap: queue a follow-up update on temp_id
        let temp_id = reset_op.target_id.clone().unwrap();
        outbox::claim(&reset_op).unwrap();
        mark_pending_op_error(create_seq, "UNCONFIRMED_CREATE:timeout").unwrap();
        let mut follow_up = vault.items.iter().find(|i| i.id == temp_id).unwrap().clone();
        follow_up.name = "Follow-up Edit".into();
        vault.save_item_optimistic(follow_up).unwrap();
        assert_eq!(list_pending_ops(&account_id).len(), 2);

        vault
            .resolve_unconfirmed_pending_op(
                &account_id,
                create_seq,
                true,
                Some("remote-matched-123"),
                Some("2026-02-02T00:00:00Z"),
                Some(1),
            )
            .unwrap();
        let remaining = list_pending_ops(&account_id);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].op_type, "update_cipher");
        assert_eq!(remaining[0].target_id.as_deref(), Some("remote-matched-123"));
        assert!(vault.items.iter().any(|i| i.id == "remote-matched-123"));
        assert!(!vault.items.iter().any(|i| i.id == temp_id));
        let reloaded = load_account_by_id(&account_id).unwrap();
        assert!(
            reloaded
                .encrypted_sync
                .ciphers
                .iter()
                .any(|c| c.id == "remote-matched-123")
        );
        assert!(!reloaded.encrypted_sync.ciphers.iter().any(|c| c.id == temp_id));
        outbox::acknowledge(&remaining[0], None).unwrap();

        // Test discard WITHOUT matched_remote_id: removes create, dependent ops, AND temp delta cleanly
        let mut draft2 = vault.items[0].clone();
        draft2.id.clear();
        draft2.name = "Discard Me".into();
        draft2.revision_date = None;
        let created2 = vault.save_item_optimistic(draft2).unwrap();
        let temp_id2 = created2.id.clone();
        let op2 = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op2).unwrap();
        mark_pending_op_error(op2.seq, "UNCONFIRMED_CREATE:drop").unwrap();
        let mut edited2 = created2.clone();
        edited2.name = "Discard Me Follow-up".into();
        vault.save_item_optimistic(edited2).unwrap();
        assert_eq!(list_pending_ops(&account_id).len(), 2);

        vault
            .resolve_unconfirmed_pending_op(&account_id, op2.seq, true, None, None, Some(1))
            .unwrap();
        assert!(list_pending_ops(&account_id).is_empty());
        assert!(!vault.items.iter().any(|i| i.id == temp_id2));
        let reloaded2 = load_account_by_id(&account_id).unwrap();
        assert!(!reloaded2.encrypted_sync.ciphers.iter().any(|c| c.id == temp_id2));
    }

    async fn exercise_offline_revision_baseline() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }

        // Pin an existing server item's revisionDate to a known server baseline.
        let server_rev = "2026-01-01T00:00:00Z";
        let target_id = rec.encrypted_sync.ciphers[0].id.clone();
        rec.encrypted_sync.ciphers[0].revision_date = Some(server_rev.into());
        upsert_account(rec).unwrap();

        // Unlock cleanly from SQLite so in-memory item carries the exact server baseline.
        vault.lock();
        let mut vault = VaultService::load();
        vault.unlock(crate::store::DEMO_PASSWORD).unwrap();

        let mut item = vault
            .items
            .iter()
            .find(|i| i.id == target_id)
            .unwrap()
            .clone();
        assert_eq!(item.revision_date.as_deref(), Some(server_rev));

        // Offline Edit #1 (B03: must preserve server_rev instead of overwriting with local clock)
        item.name = "Offline Edit #1".into();
        let after_edit1 = vault.save_item_optimistic(item).unwrap();
        assert_eq!(
            after_edit1.revision_date.as_deref(),
            Some(server_rev),
            "offline edit must preserve server-confirmed revision_date"
        );
        let ops1 = list_pending_ops(&account_id);
        assert_eq!(ops1.len(), 1);
        let payload1: serde_json::Value = serde_json::from_str(&ops1[0].payload_json).unwrap();
        assert_eq!(
            payload1["lastKnownRevisionDate"].as_str(),
            Some(server_rev)
        );

        // Offline Edit #2 (coalesced onto Edit #1, using the item returned by Edit #1)
        let mut edit2 = after_edit1.clone();
        edit2.name = "Offline Edit #2".into();
        let after_edit2 = vault.save_item_optimistic(edit2).unwrap();
        let ops2 = list_pending_ops(&account_id);
        assert_eq!(ops2.len(), 1, "adjacent unattempted updates should coalesce");
        let payload2: serde_json::Value = serde_json::from_str(&ops2[0].payload_json).unwrap();
        assert_eq!(
            payload2["lastKnownRevisionDate"].as_str(),
            Some(server_rev),
            "coalesced offline edit #2 must preserve server baseline lastKnownRevisionDate"
        );

        // Simulate app reload AND previous op already attempted (attempts > 0 -> cannot coalesce!)
        outbox::claim(&ops2[0]).unwrap();
        vault.lock();
        let mut reloaded_vault = VaultService::load();
        reloaded_vault.unlock(crate::store::DEMO_PASSWORD).unwrap();

        let mut edit3 = reloaded_vault
            .items
            .iter()
            .find(|i| i.id == target_id)
            .unwrap()
            .clone();
        assert_eq!(edit3.revision_date, after_edit2.revision_date);
        edit3.name = "Offline Edit #3 After Reload".into();
        reloaded_vault.save_item_optimistic(edit3).unwrap();

        let ops3 = list_pending_ops(&account_id);
        assert_eq!(ops3.len(), 2);
        let payload3: serde_json::Value = serde_json::from_str(&ops3[1].payload_json).unwrap();
        assert_eq!(
            payload3["lastKnownRevisionDate"].as_str(),
            Some(server_rev),
            "non-coalesced offline edit after reload must still preserve server baseline lastKnownRevisionDate"
        );
        assert_eq!(
            outbox::pending_server_revision(&account_id, &target_id).unwrap().as_deref(),
            Some(server_rev)
        );

        // Also verify create_cipher + update_cipher coalescing omits lastKnownRevisionDate.
        let mut brand_new = reloaded_vault.items[0].clone();
        brand_new.id.clear();
        brand_new.revision_date = None;
        brand_new.name = "New Offline Item".into();
        let mut created_new = reloaded_vault.save_item_optimistic(brand_new).unwrap();
        created_new.name = "New Offline Item Edited".into();
        reloaded_vault.save_item_optimistic(created_new).unwrap();
        let last_op = list_pending_ops(&account_id).pop().unwrap();
        assert_eq!(last_op.op_type, "create_cipher");
        let create_payload: serde_json::Value =
            serde_json::from_str(&last_op.payload_json).unwrap();
        assert!(
            create_payload.get("lastKnownRevisionDate").is_none()
                || create_payload["lastKnownRevisionDate"].is_null(),
            "coalesced create_cipher + update_cipher must omit lastKnownRevisionDate"
        );

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_b01_safe_resolution_and_stale_guard() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        // 1. Create A -> claim (unconfirmed) -> Edit B -> link with remote ID + server revision
        let mut draft = vault.items.iter().find(|i| i.login.is_some()).unwrap().clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.name = "B01 Create A".into();
        let created_a = vault.save_item_optimistic(draft).unwrap();
        let create_op = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&create_op).unwrap();

        let mut edit_b = created_a.clone();
        edit_b.name = "B01 Edit B".into();
        if let Some(l) = edit_b.login.as_mut() {
            l.password = "UpdatedPassword#B".into();
        }
        vault.save_item_optimistic(edit_b).unwrap();

        // Check sync_status == "needs_attention" and enriched UnconfirmedPendingOp metadata
        assert_eq!(vault.sync_status().state, "needs_attention");
        let unconfirmed = vault.unconfirmed_pending_ops();
        assert_eq!(unconfirmed.len(), 1);
        assert_eq!(unconfirmed[0].item_name.as_deref(), Some("B01 Edit B"));
        assert_eq!(unconfirmed[0].dependent_edit_count, 1);

        // Wrong expected_attempts MUST be rejected
        let wrong_attempts_err = vault
            .resolve_unconfirmed_pending_op(
                &account_id,
                create_op.seq,
                true,
                Some("remote-a-1"),
                Some("2026-03-01T10:00:00Z"),
                Some(99),
            )
            .unwrap_err();
        assert!(wrong_attempts_err.to_string().contains("Stale decision"));

        // Link with matched remote ID + server revision preserves Edit B with remapped ID & server revision
        vault
            .resolve_unconfirmed_pending_op(
                &account_id,
                create_op.seq,
                true,
                Some("remote-a-1"),
                Some("2026-03-01T10:00:00Z"),
                Some(1),
            )
            .unwrap();
        let remaining = list_pending_ops(&account_id);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].op_type, "update_cipher");
        assert_eq!(remaining[0].target_id.as_deref(), Some("remote-a-1"));
        let rem_payload: serde_json::Value =
            serde_json::from_str(&remaining[0].payload_json).unwrap();
        assert_eq!(
            rem_payload["lastKnownRevisionDate"].as_str(),
            Some("2026-03-01T10:00:00Z")
        );

        // Survives restart cleanly
        vault.lock();
        let mut reloaded = VaultService::load();
        reloaded.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let item_b = reloaded
            .items
            .iter()
            .find(|i| i.id == "remote-a-1")
            .expect("remapped item B must survive reload");
        assert_eq!(item_b.name, "B01 Edit B");
        assert_eq!(
            item_b.revision_date.as_deref(),
            Some("2026-03-01T10:00:00Z")
        );
        assert_eq!(
            item_b.login.as_ref().unwrap().password,
            "UpdatedPassword#B"
        );
        outbox::acknowledge(&remaining[0], None).unwrap();

        // 2. Retry then submit stale discard -> MUST be rejected!
        let mut draft_stale = reloaded.items[0].clone();
        draft_stale.id.clear();
        draft_stale.revision_date = None;
        draft_stale.name = "B01 Stale Guard".into();
        reloaded.save_item_optimistic(draft_stale).unwrap();
        let stale_op = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&stale_op).unwrap();
        reloaded
            .resolve_unconfirmed_pending_op(&account_id, stale_op.seq, false, None, None, Some(1))
            .unwrap();
        let stale_discard_err = reloaded
            .resolve_unconfirmed_pending_op(&account_id, stale_op.seq, true, None, None, None)
            .unwrap_err();
        assert!(
            stale_discard_err.to_string().contains("Stale decision"),
            "stale discard after retry must be rejected, got: {stale_discard_err}"
        );
        assert_eq!(list_pending_ops(&account_id).len(), 1);
        outbox::acknowledge(&outbox::next(&account_id).unwrap().unwrap(), None).unwrap();

        // 3. Discard temp folder -> clears folderId from child items (DB + memory) and batch moves
        let temp_folder = reloaded.create_folder("Temp Folder B01").await.unwrap();
        let folder_op = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&folder_op).unwrap();

        let existing_item_id = reloaded.items[0].id.clone();
        reloaded
            .batch_move_folder(
                std::slice::from_ref(&existing_item_id),
                Some(temp_folder.id.clone()),
            )
            .unwrap();
        let mut child_draft = reloaded.items[0].clone();
        child_draft.id.clear();
        child_draft.revision_date = None;
        child_draft.name = "Child In Temp Folder".into();
        child_draft.folder_id = Some(temp_folder.id.clone());
        let child_created = reloaded.save_item_optimistic(child_draft).unwrap();

        let unconfirmed_f = reloaded.unconfirmed_pending_ops();
        assert_eq!(unconfirmed_f.len(), 1);
        assert_eq!(
            unconfirmed_f[0].item_name.as_deref(),
            Some("Temp Folder B01")
        );
        assert_eq!(unconfirmed_f[0].dependent_edit_count, 2);

        reloaded
            .resolve_unconfirmed_pending_op(&account_id, folder_op.seq, true, None, None, Some(1))
            .unwrap();
        assert!(!reloaded.folders.iter().any(|f| f.id == temp_folder.id));
        assert!(
            reloaded
                .items
                .iter()
                .find(|i| i.id == existing_item_id)
                .unwrap()
                .folder_id
                .is_none()
        );
        assert!(
            reloaded
                .items
                .iter()
                .find(|i| i.id == child_created.id)
                .unwrap()
                .folder_id
                .is_none()
        );
        let ops_after_folder_discard = list_pending_ops(&account_id);
        assert_eq!(ops_after_folder_discard.len(), 2);
        let move_payload: serde_json::Value =
            serde_json::from_str(&ops_after_folder_discard[0].payload_json).unwrap();
        assert!(move_payload["folderId"].is_null());
        let child_payload: serde_json::Value =
            serde_json::from_str(&ops_after_folder_discard[1].payload_json).unwrap();
        assert!(child_payload["folderId"].is_null());

        // Reload from SQLite to confirm accounts.sync_json AND account_cipher_deltas cleared folderId
        reloaded.lock();
        let mut reopened = VaultService::load();
        reopened.unlock(crate::store::DEMO_PASSWORD).unwrap();
        assert!(!reopened.folders.iter().any(|f| f.id == temp_folder.id));
        assert!(
            reopened
                .items
                .iter()
                .find(|i| i.id == existing_item_id)
                .unwrap()
                .folder_id
                .is_none()
        );
        assert!(
            reopened
                .items
                .iter()
                .find(|i| i.id == child_created.id)
                .unwrap()
                .folder_id
                .is_none()
        );

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_b02_readonly_inspect_unconfirmed() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::timeout,
        };

        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        // Create a login item, mark unconfirmed, then edit its name locally to verify matching
        // against the originally sent create payload works even after offline edits!
        let mut draft = vault.items.iter().find(|i| i.login.is_some()).unwrap().clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.name = "Acme Cloud".into();
        if let Some(l) = draft.login.as_mut() {
            l.username = "alice@acme.test".into();
            l.uris = vec!["https://cloud.acme.test/login".into()];
        }
        let created = vault.save_item_optimistic(draft).unwrap();
        let create_op = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&create_op).unwrap();

        let mut local_edit = created.clone();
        local_edit.name = "Acme Cloud (Edited Locally)".into();
        vault.save_item_optimistic(local_edit).unwrap();

        // Build three synthetic remote SyncResponses: not_found, matched (1 exact), ambiguous (2 same name)
        let base_sync = vault.active_record.as_ref().unwrap().encrypted_sync.clone();
        let mut sync_not_found = base_sync.clone();
        sync_not_found.ciphers.retain(|c| c.id != created.id);

        let mut remote_cipher_1 = {
            let mut v: serde_json::Value = serde_json::from_str(&create_op.payload_json).unwrap();
            v["id"] = serde_json::Value::String("remote-acme-1".into());
            v["revisionDate"] = serde_json::Value::String("2026-04-01T12:00:00Z".into());
            v["creationDate"] = serde_json::Value::String("2026-04-01T12:00:00Z".into());
            serde_json::from_value::<RawCipher>(v).unwrap()
        };
        let mut sync_matched = sync_not_found.clone();
        sync_matched.ciphers.push(remote_cipher_1.clone());

        let mut sync_ambiguous = sync_matched.clone();
        remote_cipher_1.id = "remote-acme-2".into();
        remote_cipher_1.creation_date = Some("2026-04-01T12:05:00Z".into());
        sync_ambiguous.ciphers.push(remote_cipher_1);

        let responses = vec![
            serde_json::to_string(&sync_not_found).unwrap(),
            serde_json::to_string(&sync_matched).unwrap(),
            serde_json::to_string(&sync_ambiguous).unwrap(),
        ];

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let get_hits = Arc::new(AtomicUsize::new(0));
        let non_get_hits = Arc::new(AtomicUsize::new(0));
        let get_clone = Arc::clone(&get_hits);
        let non_get_clone = Arc::clone(&non_get_hits);

        let server_task = tokio::spawn(async move {
            for body in responses {
                let (mut conn, _) = timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut buf = [0u8; 8192];
                let n = conn.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /api/sync") {
                    get_clone.fetch_add(1, Ordering::SeqCst);
                } else {
                    non_get_clone.fetch_add(1, Ordering::SeqCst);
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                conn.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        {
            let rec = vault.active_record.as_mut().unwrap();
            rec.account.server = ServerConfig {
                preset: ServerPreset::Custom,
                base_url: Some(format!("http://{addr}")),
            };
            rec.tokens = Some(StoredTokens {
                access_token: "local-fixture".into(),
                refresh_token: None,
                expires_at: Utc::now().timestamp() + 600,
            });
        }

        let pending_before = list_pending_ops(&account_id);
        let item_count_before = vault.items.len();

        // 1. not_found
        let r1 = vault.inspect_unconfirmed_create(create_op.seq).await.unwrap();
        assert_eq!(r1.status, "not_found");
        assert!(r1.candidates.is_empty());
        assert_eq!(r1.dependent_edit_count, 1);
        assert_eq!(r1.local_name, "Acme Cloud (Edited Locally)");
        assert_eq!(r1.attempts, 1);

        // 2. matched
        let r2 = vault.inspect_unconfirmed_create(create_op.seq).await.unwrap();
        assert_eq!(r2.status, "matched");
        assert_eq!(r2.candidates.len(), 1);
        assert_eq!(r2.candidates[0].id, "remote-acme-1");
        assert_eq!(
            r2.candidates[0].revision_date.as_deref(),
            Some("2026-04-01T12:00:00Z")
        );
        assert!(r2.candidates[0].exact_match);

        // 3. ambiguous (newest creationDate sorted first, never auto-merged)
        let r3 = vault.inspect_unconfirmed_create(create_op.seq).await.unwrap();
        assert_eq!(r3.status, "ambiguous");
        assert_eq!(r3.candidates.len(), 2);
        assert_eq!(r3.candidates[0].id, "remote-acme-2");
        assert_eq!(r3.candidates[1].id, "remote-acme-1");

        server_task.await.unwrap();
        assert_eq!(get_hits.load(Ordering::SeqCst), 3);
        assert_eq!(
            non_get_hits.load(Ordering::SeqCst),
            0,
            "inspect_unconfirmed_create must ONLY issue GET /api/sync"
        );
        // Queue and local vault state MUST be 100% untouched!
        assert_eq!(list_pending_ops(&account_id).len(), pending_before.len());
        assert_eq!(vault.items.len(), item_count_before);
        assert!(vault.items.iter().any(|i| i.id == created.id));

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_b03_server_revision_propagation() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }

        let item_a_id = rec.encrypted_sync.ciphers[0].id.clone();
        let item_b_id = rec.encrypted_sync.ciphers[1].id.clone();
        rec.encrypted_sync.ciphers[0].revision_date = Some("2026-01-01T00:00:00Z".into());
        rec.encrypted_sync.ciphers[1].revision_date = Some("2026-01-02T00:00:00Z".into());
        upsert_account(rec).unwrap();

        vault.lock();
        let mut vault = VaultService::load();
        vault.unlock(crate::store::DEMO_PASSWORD).unwrap();

        // Edit A1 -> claim (in flight) -> Edit B1 -> Edit A2 (interleaved A -> B -> A)
        let mut a1 = vault.items.iter().find(|i| i.id == item_a_id).unwrap().clone();
        a1.name = "A Edit 1".into();
        let after_a1 = vault.save_item_optimistic(a1).unwrap();
        assert_eq!(
            after_a1.revision_date.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        let op_a1 = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op_a1).unwrap();

        let mut b1 = vault.items.iter().find(|i| i.id == item_b_id).unwrap().clone();
        b1.name = "B Edit 1".into();
        vault.save_item_optimistic(b1).unwrap();

        let mut a2 = after_a1.clone();
        a2.name = "A Edit 2".into();
        vault.save_item_optimistic(a2).unwrap();

        let ops_before = list_pending_ops(&account_id);
        assert_eq!(ops_before.len(), 3);

        // Acknowledge Edit A1 with server revision R1
        let r1 = "2026-01-01T00:05:00Z";
        vault.confirm_update(&op_a1, &item_a_id, Some(r1)).unwrap();

        let ops_after_a1 = list_pending_ops(&account_id);
        assert_eq!(ops_after_a1.len(), 2);
        // Edit B1 MUST still carry R0_B untouched
        let p_b1: serde_json::Value =
            serde_json::from_str(&ops_after_a1[0].payload_json).unwrap();
        assert_eq!(
            p_b1["lastKnownRevisionDate"].as_str(),
            Some("2026-01-02T00:00:00Z")
        );
        // Edit A2 MUST now carry R1!
        let p_a2: serde_json::Value =
            serde_json::from_str(&ops_after_a1[1].payload_json).unwrap();
        assert_eq!(p_a2["lastKnownRevisionDate"].as_str(), Some(r1));
        assert_eq!(
            vault
                .items
                .iter()
                .find(|i| i.id == item_a_id)
                .unwrap()
                .name,
            "A Edit 2",
            "local edited content from A2 must be preserved"
        );

        // Acknowledge B1 with R1_B and A2 with R2 (queue now completely EMPTY, NO pull!)
        let r2 = "2026-01-01T00:10:00Z";
        vault
            .confirm_update(&ops_after_a1[0], &item_b_id, Some("2026-01-02T00:05:00Z"))
            .unwrap();
        vault
            .confirm_update(&ops_after_a1[1], &item_a_id, Some(r2))
            .unwrap();
        assert!(list_pending_ops(&account_id).is_empty());

        // Simulate restart with NO server pull -> Edit A3 MUST send R2 (NEVER a local timestamp!)
        vault.lock();
        let mut reopened = VaultService::load();
        reopened.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let mut a3 = reopened
            .items
            .iter()
            .find(|i| i.id == item_a_id)
            .unwrap()
            .clone();
        assert_eq!(a3.revision_date.as_deref(), Some(r2));
        a3.name = "A Edit 3 After Drain And Restart".into();
        let after_a3 = reopened.save_item_optimistic(a3).unwrap();
        assert_eq!(after_a3.revision_date.as_deref(), Some(r2));
        let op_a3 = outbox::next(&account_id).unwrap().unwrap();
        let p_a3: serde_json::Value = serde_json::from_str(&op_a3.payload_json).unwrap();
        assert_eq!(
            p_a3["lastKnownRevisionDate"].as_str(),
            Some(r2),
            "post-drain edit must send true server revision R2 (preserving other-device conflict detection)"
        );

        // Concurrent other-device edit conflict guard: stale revision R1 != current R2 must be rejected locally
        let mut stale_a = after_a3.clone();
        stale_a.revision_date = Some(r1.into());
        assert!(
            reopened
                .save_item_optimistic(stale_a)
                .unwrap_err()
                .to_string()
                .starts_with("CONFLICT:")
        );

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_b04_crash_safe_claim_and_explicit_rejection() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        // 1. Claim create_cipher -> simulate abrupt crash (NO finish_upload!) -> reload
        let mut draft = vault.items[0].clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.name = "B04 Crash Test".into();
        vault.save_item_optimistic(draft).unwrap();
        let op = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op).unwrap();

        // Drop & reload VaultService without ever calling finish_upload
        drop(vault);
        let mut crashed_reload = VaultService::load();
        crashed_reload.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let head = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(head.attempts, 1);
        assert!(
            outbox::is_unconfirmed_create(&head),
            "claimed create op must be immediately unconfirmed even without finish_upload"
        );
        let listed = crashed_reload.unconfirmed_pending_ops();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].seq, op.seq);
        assert_eq!(listed[0].item_name.as_deref(), Some("B04 Crash Test"));
        assert_eq!(crashed_reload.sync_status().state, "needs_attention");

        // 2. Also verify legacy crashed row (attempts=1, last_error=NULL) is treated as unconfirmed
        {
            let conn = open_db().unwrap();
            conn.execute(
                "UPDATE pending_ops SET last_error = NULL WHERE seq = ?1",
                rusqlite::params![op.seq],
            )
            .unwrap();
        }
        let legacy_head = outbox::next(&account_id).unwrap().unwrap();
        assert!(legacy_head.last_error.is_none());
        assert!(outbox::is_unconfirmed_create(&legacy_head));
        assert_eq!(outbox::list_unconfirmed_creates(&account_id).unwrap().len(), 1);

        // 3. Explicit HTTP 400 server rejection clears unconfirmed state so retry is allowed
        let err_400 = VaultError::Api(ApiError::Http {
            status: 400,
            body: "Bad Request".into(),
        });
        assert!(crashed_reload.finish_upload(&legacy_head, Err(err_400)).is_err());
        let after_400 = outbox::next(&account_id).unwrap().unwrap();
        assert!(
            !outbox::is_unconfirmed_create(&after_400),
            "explicit 400 rejection must clear unconfirmed state"
        );
        assert!(outbox::list_unconfirmed_creates(&account_id).unwrap().is_empty());

        // 4. mark_pending_op_error returns Err when target seq does not exist
        assert!(mark_pending_op_error(-999_999, "missing").is_err());

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_http(mut vault: VaultService, id: &str) {
        use std::{sync::Arc, time::Duration};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::timeout,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.server = ServerConfig {
            preset: ServerPreset::Custom,
            base_url: Some(format!("http://{}", listener.local_addr().unwrap())),
        };
        rec.tokens = Some(StoredTokens {
            access_token: "local-fixture".into(),
            refresh_token: None,
            expires_at: Utc::now().timestamp() + 600,
        });
        let body = serde_json::to_string(&rec.encrypted_sync).unwrap();
        let shared = Arc::new(Mutex::new(vault));
        let run = || {
            let shared = shared.clone();
            tokio::spawn(async move { VaultService::sync_shared(&shared, true).await })
        };
        let sending = run();
        let (mut conn, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0; 8192];
        let n = conn.read(&mut buf).await.unwrap();
        assert!(!buf[..n].starts_with(b"GET "));
        conn.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        drop(conn);
        assert!(
            timeout(Duration::from_secs(5), sending)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert_eq!(shared.lock().await.sync_status().pending_count, 2);
        for op in list_pending_ops(id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        let pulling = run();
        let (mut conn, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"GET /api/sync"));
        // Holding back the server response must not block a lock request.
        timeout(Duration::from_millis(500), shared.lock())
            .await
            .unwrap()
            .lock();
        conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
        assert!(matches!(pulling.await.unwrap(), Err(VaultError::Locked)));
        let mut svc = shared.lock().await;
        assert_eq!(svc.status(), VaultStatus::Locked);
        assert!(svc.items.is_empty() && !svc.sync_in_flight);
        svc.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let item_id = svc
            .items
            .iter()
            .find(|i| i.archived_date.is_none())
            .unwrap()
            .id
            .clone();
        svc.set_archived(&item_id, true).unwrap();
        assert!(
            svc.items
                .iter()
                .any(|i| i.id == item_id && i.archived_date.is_some())
        );
        svc.set_archived(&item_id, false).unwrap();
        assert!(
            svc.items
                .iter()
                .any(|i| i.id == item_id && i.archived_date.is_none())
        );
        svc.enable_pin("9136").unwrap();
        let pending = svc.sync_status().pending_count;
        assert!(pending > 0);
        drop(svc);
        let revoked = run();
        let (mut conn, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n])
                .starts_with(&format!("PUT /api/ciphers/{item_id}/archive "))
        );
        conn.write_all(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        drop(conn);
        assert!(matches!(
            revoked.await.unwrap(),
            Err(VaultError::Api(ApiError::Unauthorized))
        ));
        assert_eq!(shared.lock().await.status(), VaultStatus::LoggedOut);
        let mut reopened = VaultService::load();
        assert_eq!(reopened.status(), VaultStatus::LoggedOut);
        assert!(reopened.unlock(crate::store::DEMO_PASSWORD).is_err());
        assert!(reopened.unlock_with_pin("9136").is_err());
        assert!(!reopened.has_biometric_enabled());
        assert_eq!(reopened.sync_status().pending_count, pending);
    }
}
