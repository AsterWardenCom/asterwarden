use super::*;
use crate::{db::PendingOpRecord, outbox, types::SyncResponse};
use tokio::sync::Mutex;

async fn upload(
    api: &BitwardenClient,
    server: &ServerConfig,
    token: &str,
    op: &PendingOpRecord,
) -> Result<Option<String>, VaultError> {
    let payload: serde_json::Value =
        serde_json::from_str(&op.payload_json).map_err(ApiError::from)?;
    let mut replacement = None;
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
                replacement = Some(saved_raw.id);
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
                    replacement = Some(saved_raw.id);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        "update_cipher" => {
            if let Some(cid) = op.target_id.as_deref() {
                match api.update_cipher(server, token, cid, &payload).await {
                    Ok(_) => Ok(()),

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
                    replacement = Some(raw_f.id);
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
    Ok(replacement)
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
        result: Result<Option<String>, VaultError>,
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
                    mark_pending_op_error(op.seq, &msg);
                    return Err(VaultError::Custom(msg));
                }
                mark_pending_op_error(op.seq, &e.to_string());
                Err(e)
            }
            Ok(Some(new)) => self.confirm_creation(op, &new),
            Ok(None) => Ok(outbox::acknowledge(op, None)?),
        }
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

    // Only change identities here. A server response may be older than local
    // edits, moves or deletes still waiting behind the create in the queue.
    fn confirm_creation(
        &mut self,
        op: &crate::db::PendingOpRecord,
        new: &str,
    ) -> Result<(), VaultError> {
        let old = op
            .target_id
            .as_deref()
            .ok_or_else(|| VaultError::Custom("Missing temporary ID".into()))?;
        if new.is_empty() {
            return Err(VaultError::Custom("Missing server ID".into()));
        }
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
                c
            });
            crate::outbox::acknowledge_cipher_remap(op, old, new, updated_cipher.as_ref())?;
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
        v.confirm_creation(&first, "server-id").unwrap();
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
        v.confirm_creation(&ops[1], "server-folder").unwrap();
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
        vault.confirm_creation(&create_op, "server-delta-id").unwrap();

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
        mark_pending_op_error(create_seq, "UNCONFIRMED_CREATE:timeout");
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
        mark_pending_op_error(op2.seq, "UNCONFIRMED_CREATE:drop");
        let mut edited2 = created2.clone();
        edited2.name = "Discard Me Follow-up".into();
        vault.save_item_optimistic(edited2).unwrap();
        assert_eq!(list_pending_ops(&account_id).len(), 2);

        vault
            .resolve_unconfirmed_pending_op(&account_id, op2.seq, true, None)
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

        // Offline Edit #1
        item.name = "Offline Edit #1".into();
        let after_edit1 = vault.save_item_optimistic(item).unwrap();
        assert_ne!(
            after_edit1.revision_date.as_deref(),
            Some(server_rev),
            "optimistic local revision_date should advance to now"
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
