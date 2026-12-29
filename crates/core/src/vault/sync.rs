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
                if saved_raw.id.trim().is_empty() {
                    return Err(VaultError::Custom(
                        "Server returned empty ID for created item".into(),
                    ));
                }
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
                    if saved_raw.id.trim().is_empty() {
                        return Err(VaultError::Custom(
                            "Server returned empty ID for created item".into(),
                        ));
                    }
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
                    if raw_f.id.trim().is_empty() {
                        return Err(VaultError::Custom(
                            "Server returned empty ID for created item".into(),
                        ));
                    }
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
    state_version: i64,
    decision_token: String,
    created_at: i64,
    op_type: String,
    target_id: String,
    local_name: String,
    dependent_edit_count: usize,
    existing_local_ids: std::collections::HashSet<String>,
    match_target: InspectTarget,
    user_key: SymmetricKey,
    web_base: String,
    expected_profile_key: String,
}

fn is_definite_create_rejection(err: &VaultError) -> bool {
    match err {
        VaultError::Api(ApiError::Unauthorized | ApiError::NotFound) => true,
        VaultError::Api(ApiError::Http { status, .. }) => matches!(
            *status,
            400 | 401 | 403 | 404 | 405 | 409 | 413 | 415 | 422 | 429
        ),
        _ => false,
    }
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

fn primary_website(uris: &[String]) -> Option<String> {
    uris.iter()
        .map(|u| u.trim())
        .find(|u| !u.is_empty())
        .map(str::to_owned)
}

fn normalized_uris(uris: &[String]) -> Vec<String> {
    let mut out: Vec<String> = uris
        .iter()
        .map(|u| u.trim().trim_end_matches('/').to_lowercase())
        .filter(|u| !u.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn within_creation_window(creation_date: Option<&str>, op_created_at: i64) -> bool {
    let Some(raw) = creation_date.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) else {
        return true;
    };
    dt.timestamp() >= op_created_at.saturating_sub(300)
}

fn custom_fields_match(local: &VaultItem, remote: &VaultItem) -> bool {
    let normalize = |item: &VaultItem| -> Vec<(String, String, u8, Option<u32>)> {
        let mut out: Vec<_> = item
            .fields
            .iter()
            .filter(|f| {
                !(f.name.trim().is_empty() && f.value.trim().is_empty() && f.field_type != 3)
            })
            .map(|f| {
                (
                    f.name.trim().to_owned(),
                    f.value.trim().to_owned(),
                    f.field_type,
                    f.linked_id,
                )
            })
            .collect();
        out.sort();
        out
    };
    normalize(local) == normalize(remote)
}

fn has_non_template_field_value(item: &VaultItem) -> bool {
    item.fields
        .iter()
        .any(|f| !f.name.starts_with("aw:") && !f.value.trim().is_empty())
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
    op_created_at: i64,
    existing_local_ids: &std::collections::HashSet<String>,
    remote_sync: &SyncResponse,
    user_key: SymmetricKey,
    web_base: &str,
) -> (String, Vec<RemoteCreateCandidate>) {
    let mut bundle = decrypt_sync_vault(remote_sync, user_key, web_base);
    let folder_names: std::collections::HashMap<String, String> = bundle
        .folders
        .iter()
        .map(|f| (f.id.clone(), f.name.clone()))
        .collect();
    let mut candidates = Vec::new();
    match target {
        InspectTarget::Folder { name } => {
            let needle = name.trim().to_lowercase();
            if !needle.is_empty() {
                for rf in &bundle.folders {
                    // C01: Exclude folders already owned in the local vault.
                    if existing_local_ids.contains(&rf.id) {
                        continue;
                    }
                    if rf.name.trim().to_lowercase() == needle {
                        let rev = remote_sync
                            .folders
                            .iter()
                            .find(|raw| raw.id == rf.id)
                            .and_then(|raw| raw.revision_date.clone());
                        // C01: Folders only carry a name; never auto-verify as exact_match.
                        candidates.push(RemoteCreateCandidate {
                            id: rf.id.clone(),
                            name: rf.name.clone(),
                            subtitle: String::new(),
                            website: None,
                            folder_name: None,
                            match_reason: "same_name".into(),
                            revision_date: rev,
                            creation_date: None,
                            exact_match: false,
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
            let local_uris = local_login
                .map(|l| normalized_uris(&l.uris))
                .unwrap_or_default();
            let local_pwd = local_login.map(|l| l.password.as_str()).unwrap_or("");
            let local_totp = local_login.map(|l| l.totp.trim()).unwrap_or("");

            for remote in &bundle.items {
                // C01: An item ID already tracked in the local vault before/independently of this
                // create can NEVER be the remote copy of this temp create.
                if existing_local_ids.contains(&remote.id) {
                    continue;
                }
                if remote.cipher_type != local.cipher_type {
                    continue;
                }
                if remote.organization_id != local.organization_id {
                    continue;
                }
                let remote_name_norm = remote.name.trim().to_lowercase();
                let name_match = !local_name_norm.is_empty() && remote_name_norm == local_name_norm;
                let time_ok = within_creation_window(remote.creation_date.as_deref(), op_created_at);
                let notes_match = remote.notes.trim() == local.notes.trim();
                let fields_ok = custom_fields_match(local, remote);

                let (matched, exact_match, match_reason) = match local.cipher_type {
                    CipherType::Login => {
                        let remote_login = remote.login.as_ref();
                        let remote_user_norm = remote_login
                            .map(|l| l.username.trim().to_lowercase())
                            .unwrap_or_default();
                        let remote_host =
                            remote_login.and_then(|l| extract_primary_uri_host(&l.uris));
                        let remote_uris = remote_login
                            .map(|l| normalized_uris(&l.uris))
                            .unwrap_or_default();
                        let remote_pwd = remote_login.map(|l| l.password.as_str()).unwrap_or("");
                        let remote_totp = remote_login.map(|l| l.totp.trim()).unwrap_or("");

                        let username_match =
                            !local_user_norm.is_empty() && remote_user_norm == local_user_norm;
                        let host_match = local_host.is_some() && remote_host == local_host;
                        let uris_exact = remote_uris == local_uris;
                        let has_distinguishing = !local_user_norm.is_empty()
                            || !local_uris.is_empty()
                            || !local_pwd.is_empty()
                            || !local.notes.trim().is_empty()
                            || has_non_template_field_value(local);

                        let is_candidate = name_match || (username_match && host_match);
                        let is_exact = name_match
                            && time_ok
                            && has_distinguishing
                            && remote_user_norm == local_user_norm
                            && uris_exact
                            && remote_pwd == local_pwd
                            && remote_totp == local_totp
                            && notes_match
                            && fields_ok;
                        let reason = if is_exact {
                            "verified_fields"
                        } else if username_match || host_match {
                            "similar_fields"
                        } else {
                            "same_name"
                        };
                        (is_candidate, is_exact, reason)
                    }
                    CipherType::SecureNote => {
                        let has_distinguishing =
                            !local.notes.trim().is_empty() || has_non_template_field_value(local);
                        let is_exact =
                            name_match && time_ok && has_distinguishing && notes_match && fields_ok;
                        let reason = if is_exact {
                            "verified_fields"
                        } else {
                            "same_name"
                        };
                        (name_match, is_exact, reason)
                    }
                    CipherType::Card => {
                        let lc = local.card.as_ref();
                        let rc = remote.card.as_ref();
                        let l_num = lc.map(|c| c.number.trim()).unwrap_or("");
                        let r_num = rc.map(|c| c.number.trim()).unwrap_or("");
                        let l_brand = lc.map(|c| c.brand.trim().to_lowercase()).unwrap_or_default();
                        let r_brand = rc.map(|c| c.brand.trim().to_lowercase()).unwrap_or_default();
                        let same_num = !l_num.is_empty() && l_num == r_num;
                        let same_brand = l_brand == r_brand;
                        let same_holder = lc.map(|c| c.cardholder_name.trim().to_lowercase())
                            == rc.map(|c| c.cardholder_name.trim().to_lowercase());
                        let same_exp = lc.map(|c| (c.exp_month.trim(), c.exp_year.trim()))
                            == rc.map(|c| (c.exp_month.trim(), c.exp_year.trim()));
                        let same_code =
                            lc.map(|c| c.code.trim()) == rc.map(|c| c.code.trim());
                        let is_exact = name_match
                            && time_ok
                            && same_num
                            && same_brand
                            && same_holder
                            && same_exp
                            && same_code
                            && notes_match
                            && fields_ok;
                        let reason = if is_exact {
                            "verified_fields"
                        } else if !l_brand.is_empty() && same_brand {
                            "similar_fields"
                        } else {
                            "same_name"
                        };
                        (name_match, is_exact, reason)
                    }
                    CipherType::Identity => {
                        let li = local.identity.as_ref();
                        let ri = remote.identity.as_ref();
                        let norm = |opt: Option<&crate::types::DecryptedIdentity>| {
                            opt.map(|i| {
                                [
                                    i.first_name.trim().to_lowercase(),
                                    i.middle_name.trim().to_lowercase(),
                                    i.last_name.trim().to_lowercase(),
                                    i.email.trim().to_lowercase(),
                                    i.phone.trim().to_lowercase(),
                                    i.company.trim().to_lowercase(),
                                    i.username.trim().to_lowercase(),
                                    i.ssn.trim().to_owned(),
                                    i.passport_number.trim().to_owned(),
                                    i.license_number.trim().to_owned(),
                                    i.address1.trim().to_lowercase(),
                                    i.city.trim().to_lowercase(),
                                    i.postal_code.trim().to_lowercase(),
                                    i.country.trim().to_lowercase(),
                                ]
                            })
                        };
                        let l_email = li.map(|i| i.email.trim().to_lowercase()).unwrap_or_default();
                        let r_email = ri.map(|i| i.email.trim().to_lowercase()).unwrap_or_default();
                        let has_distinguishing = li.is_some_and(|i| {
                            !i.first_name.trim().is_empty()
                                || !i.last_name.trim().is_empty()
                                || !i.email.trim().is_empty()
                                || !i.phone.trim().is_empty()
                                || !i.username.trim().is_empty()
                                || !i.ssn.trim().is_empty()
                                || !i.passport_number.trim().is_empty()
                                || !i.license_number.trim().is_empty()
                        });
                        let is_exact = name_match
                            && time_ok
                            && has_distinguishing
                            && norm(li) == norm(ri)
                            && notes_match
                            && fields_ok;
                        let reason = if is_exact {
                            "verified_fields"
                        } else if !l_email.is_empty() && l_email == r_email {
                            "similar_fields"
                        } else {
                            "same_name"
                        };
                        (name_match, is_exact, reason)
                    }
                    CipherType::SshKey => {
                        let ls = local.ssh_key.as_ref();
                        let rs = remote.ssh_key.as_ref();
                        let l_pub = ls.map(|s| s.public_key.trim()).unwrap_or("");
                        let r_pub = rs.map(|s| s.public_key.trim()).unwrap_or("");
                        let l_fp = ls.map(|s| s.key_fingerprint.trim()).unwrap_or("");
                        let r_fp = rs.map(|s| s.key_fingerprint.trim()).unwrap_or("");
                        let l_priv = ls.map(|s| s.private_key.trim()).unwrap_or("");
                        let r_priv = rs.map(|s| s.private_key.trim()).unwrap_or("");
                        let has_distinguishing = !l_pub.is_empty() || !l_fp.is_empty();
                        let is_exact = name_match
                            && time_ok
                            && has_distinguishing
                            && l_pub == r_pub
                            && l_fp == r_fp
                            && l_priv == r_priv
                            && notes_match
                            && fields_ok;
                        let reason = if is_exact {
                            "verified_fields"
                        } else {
                            "same_name"
                        };
                        (name_match, is_exact, reason)
                    }
                };

                if matched {
                    let website = remote
                        .login
                        .as_ref()
                        .and_then(|l| primary_website(&l.uris));
                    let folder_name = remote
                        .folder_id
                        .as_deref()
                        .and_then(|fid| folder_names.get(fid).cloned());
                    candidates.push(RemoteCreateCandidate {
                        id: remote.id.clone(),
                        name: remote.name.clone(),
                        subtitle: remote.subtitle(),
                        website,
                        folder_name,
                        match_reason: match_reason.into(),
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
                if outbox::is_create_op(&op.op_type) {
                    if is_definite_create_rejection(&e) {
                        let err_str = e.to_string();
                        let safe_err = if err_str.starts_with(outbox::UNCONFIRMED_CREATE_PREFIX) {
                            format!("REJECTED: {err_str}")
                        } else {
                            err_str
                        };
                        mark_pending_op_error(op.seq, &safe_err, false)?;
                        return Err(e);
                    }
                    // C04: Any uncertain create error (including HTTP 200 JSON decode errors,
                    // empty body, missing/empty ID, network drop, 408, 5xx) keeps unconfirmed=1
                    // so the queue pauses for read-only reconciliation instead of duplicating!
                    let msg = format!("{}{}", outbox::UNCONFIRMED_CREATE_PREFIX, e);
                    mark_pending_op_error(op.seq, &msg, true)?;
                    return Err(VaultError::Custom(msg));
                }
                let err_str = e.to_string();
                let safe_err = if err_str.starts_with(outbox::UNCONFIRMED_CREATE_PREFIX) {
                    format!("REJECTED: {err_str}")
                } else {
                    err_str
                };
                mark_pending_op_error(op.seq, &safe_err, false)?;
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
        let dep_fp = outbox::dependent_fingerprint(&rec.id, op.seq, &target_id)?;
        let decision_token =
            outbox::compute_decision_token(op.attempts, op.state_version, &dep_fp);

        // C01: Collect all existing local IDs (snapshot + committed deltas + memory, excluding target_id)
        // so an unrelated item already present in the local vault is never offered as a create candidate.
        let mut existing_local_ids = std::collections::HashSet::new();
        if op.op_type == "create_folder" {
            for f in &rec.encrypted_sync.folders {
                if f.id != target_id {
                    existing_local_ids.insert(f.id.clone());
                }
            }
            for f in &self.folders {
                if f.id != target_id {
                    existing_local_ids.insert(f.id.clone());
                }
            }
        } else {
            for c in &rec.encrypted_sync.ciphers {
                if c.id != target_id {
                    existing_local_ids.insert(c.id.clone());
                }
            }
            if let Some(disk_rec) = load_account_by_id(&rec.id) {
                for c in &disk_rec.encrypted_sync.ciphers {
                    if c.id != target_id {
                        existing_local_ids.insert(c.id.clone());
                    }
                }
            }
            for i in self.items.iter().chain(&self.trashed_items) {
                if i.id != target_id {
                    existing_local_ids.insert(i.id.clone());
                }
            }
        }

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
            let display_name = current_item.map(|i| i.name.clone()).unwrap_or_else(|| match &target {
                InspectTarget::Cipher(item) => item.name.clone(),
                InspectTarget::Folder { name } => name.clone(),
            });
            (display_name, target)
        };

        Ok(InspectContext {
            seq: op.seq,
            attempts: op.attempts,
            state_version: op.state_version,
            decision_token,
            created_at: op.created_at,
            op_type: op.op_type,
            target_id,
            local_name,
            dependent_edit_count,
            existing_local_ids,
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
            ctx.created_at,
            &ctx.existing_local_ids,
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
            state_version: ctx.state_version,
            decision_token: ctx.decision_token,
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
        let (ctx, api, epoch, account_id) = {
            let svc = vault.lock().await;
            let ctx = svc.prepare_inspect_unconfirmed_create(seq)?;
            let api = svc.api.clone();
            let epoch = svc.session_epoch;
            let account_id = svc
                .active_account_id()
                .map(str::to_owned)
                .ok_or(VaultError::LoggedOut)?;
            (ctx, api, epoch, account_id)
        };
        let (server, token) = match Self::valid_access_token_shared(vault).await {
            Ok(creds) => creds,
            Err(VaultError::Api(ApiError::Unauthorized)) => {
                let mut svc = vault.lock().await;
                if svc.session_epoch == epoch && svc.active_account_id() == Some(account_id.as_str())
                {
                    svc.expire_session();
                }
                return Err(ApiError::Unauthorized.into());
            }
            Err(e) => return Err(e),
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
                let op = {
                    let svc = vault.lock().await;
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
                    op
                };
                let (server, token) = Self::valid_access_token_shared(vault).await?;
                if let Some(op) = op {
                    {
                        let svc = vault.lock().await;
                        if svc.session_epoch != epoch
                            || svc.active_account_id() != Some(account.as_str())
                        {
                            return Err(VaultError::Locked);
                        }
                        outbox::claim(&op)?;
                    }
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
        if !folder {
            if let Some(ver) = self.cipher_local_versions.remove(old) {
                self.cipher_local_versions.insert(new.into(), ver);
            }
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
        let _guard = crate::store::TEST_DATA_DIR_MUTEX.lock().await;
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
        // Simulate an editor that was opened with the current revision & local version before the create response.
        let mut refreshed_local = local;
        let current_server_item = v
            .items
            .iter()
            .find(|i| i.id == "server-id")
            .unwrap();
        refreshed_local.revision_date = current_server_item.revision_date.clone();
        refreshed_local.local_version = current_server_item.local_version;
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
        exercise_c01_strict_matching_and_local_id_guard().await;
        exercise_c02_local_version_concurrency_guard().await;
        exercise_c03_monotonic_attempts_and_decision_token().await;
        exercise_c04_malformed_http200_keeps_unconfirmed().await;
        exercise_c06_disk_backed_passkey_verification().await;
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
        crate::db::update_account_runtime(rec).unwrap();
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

        // Resolve helper: reset for retry -> no longer listed as unconfirmed, attempts stays monotonic (1)!
        outbox::resolve_unconfirmed_op(&account_id, create_seq, false).unwrap();
        let reset_op = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(reset_op.attempts, 1);
        assert!(!reset_op.unconfirmed);
        assert!(reset_op.last_error.is_none());
        assert!(outbox::list_unconfirmed_creates(&account_id).unwrap().is_empty());

        // Test discard WITH matched_remote_id remap: queue a follow-up update on temp_id
        let temp_id = reset_op.target_id.clone().unwrap();
        outbox::claim(&reset_op).unwrap();
        mark_pending_op_error(create_seq, "UNCONFIRMED_CREATE:timeout", true).unwrap();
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
                Some(2),
                None,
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
        mark_pending_op_error(op2.seq, "UNCONFIRMED_CREATE:drop", true).unwrap();
        let mut edited2 = created2.clone();
        edited2.name = "Discard Me Follow-up".into();
        vault.save_item_optimistic(edited2).unwrap();
        assert_eq!(list_pending_ops(&account_id).len(), 2);

        vault
            .resolve_unconfirmed_pending_op(&account_id, op2.seq, true, None, None, Some(1), None)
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
                None,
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
                Some(&unconfirmed[0].decision_token),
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
            .resolve_unconfirmed_pending_op(&account_id, stale_op.seq, false, None, None, Some(1), None)
            .unwrap();
        let stale_discard_err = reloaded
            .resolve_unconfirmed_pending_op(&account_id, stale_op.seq, true, None, None, None, None)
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
            .resolve_unconfirmed_pending_op(&account_id, folder_op.seq, true, None, None, Some(1), None)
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
            l.uri_items.clear();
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

        let now_rfc3339 = Utc::now().to_rfc3339();
        let later_rfc3339 = (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339();
        let mut remote_cipher_1 = {
            let mut v: serde_json::Value = serde_json::from_str(&create_op.payload_json).unwrap();
            v["id"] = serde_json::Value::String("remote-acme-1".into());
            v["revisionDate"] = serde_json::Value::String(now_rfc3339.clone());
            v["creationDate"] = serde_json::Value::String(now_rfc3339.clone());
            serde_json::from_value::<RawCipher>(v).unwrap()
        };
        let mut sync_matched = sync_not_found.clone();
        sync_matched.ciphers.push(remote_cipher_1.clone());

        let mut sync_ambiguous = sync_matched.clone();
        remote_cipher_1.id = "remote-acme-2".into();
        remote_cipher_1.creation_date = Some(later_rfc3339);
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
            Some(now_rfc3339.as_str())
        );
        assert!(r2.candidates[0].exact_match);
        assert_eq!(r2.candidates[0].match_reason, "verified_fields");
        assert_eq!(
            r2.candidates[0].website.as_deref(),
            Some("https://cloud.acme.test/login")
        );
        assert!(!r2.decision_token.is_empty());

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
        assert!(mark_pending_op_error(-999_999, "missing", false).is_err());

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_c01_strict_matching_and_local_id_guard() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        let ring = vault.key_ring.as_ref().unwrap().clone();
        let base_sync = vault.active_record.as_ref().unwrap().encrypted_sync.clone();

        // Create existing local item A ("Acme", "alice@example.com", "https://site-a.example", pwdA)
        let mut item_a = vault.items.iter().find(|i| i.login.is_some()).unwrap().clone();
        item_a.id = "existing-remote-a".into();
        item_a.name = "Acme Portal".into();
        item_a.notes = "item A notes".into();
        if let Some(l) = item_a.login.as_mut() {
            l.username = "alice@example.com".into();
            l.password = "Password-Site-A!".into();
            l.uris = vec!["https://site-a.example/login".into()];
            l.uri_items.clear();
            l.totp.clear();
        }
        let mut raw_a_val = encrypt_cipher_request(&item_a, &ring, None).unwrap();
        raw_a_val["id"] = serde_json::Value::String("existing-remote-a".into());
        raw_a_val["creationDate"] = serde_json::Value::String(Utc::now().to_rfc3339());
        raw_a_val["revisionDate"] = serde_json::Value::String(Utc::now().to_rfc3339());
        let raw_a: RawCipher = serde_json::from_value(raw_a_val).unwrap();
        {
            let rec = vault.active_record.as_mut().unwrap();
            rec.encrypted_sync.ciphers.push(raw_a.clone());
            upsert_account(rec).unwrap();
        }
        vault.lock();
        vault.unlock(crate::store::DEMO_PASSWORD).unwrap();

        // Now create item B locally: same name & username as A, DIFFERENT website & password
        let mut item_b = item_a.clone();
        item_b.id.clear();
        item_b.revision_date = None;
        item_b.local_version = None;
        item_b.notes = "item B notes".into();
        if let Some(l) = item_b.login.as_mut() {
            l.password = "Password-Site-B!".into();
            l.uris = vec!["https://site-b.example/login".into()];
        }
        let created_b = vault.save_item_optimistic(item_b).unwrap();
        let op_b = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op_b).unwrap();

        // Scenario 1: Server only has existing item A (already tracked in local vault).
        // A MUST be excluded from candidates -> status == "not_found"!
        let ctx1 = vault.prepare_inspect_unconfirmed_create(op_b.seq).unwrap();
        let mut remote_only_a = base_sync.clone();
        remote_only_a.ciphers.push(raw_a.clone());
        let res1 = VaultService::finalize_inspect_unconfirmed_create(ctx1, remote_only_a).unwrap();
        assert_eq!(res1.status, "not_found");
        assert!(
            res1.candidates.is_empty(),
            "already-owned local item A must never be offered as candidate for B"
        );

        // Scenario 2: Server has an UNKNOWN remote item X with same name + same username + DIFFERENT website.
        // MUST NOT be exactMatch and MUST NOT be matched!
        let mut raw_diff_site = raw_a.clone();
        raw_diff_site.id = "remote-unknown-diff-site".into();
        let ctx2 = vault.prepare_inspect_unconfirmed_create(op_b.seq).unwrap();
        let mut remote_diff_site = base_sync.clone();
        remote_diff_site.ciphers.push(raw_diff_site);
        let res2 =
            VaultService::finalize_inspect_unconfirmed_create(ctx2, remote_diff_site).unwrap();
        assert_eq!(res2.status, "ambiguous");
        assert_eq!(res2.candidates.len(), 1);
        assert!(!res2.candidates[0].exact_match);
        assert_eq!(res2.candidates[0].match_reason, "similar_fields");
        assert_eq!(
            res2.candidates[0].website.as_deref(),
            Some("https://site-a.example/login")
        );

        // Scenario 3: Server has an UNKNOWN remote item with same name + username + SAME website + DIFFERENT password.
        // MUST NOT be exactMatch!
        let mut diff_pwd_item = created_b.clone();
        if let Some(l) = diff_pwd_item.login.as_mut() {
            l.password = "CompletelyDifferentPwd!".into();
        }
        let mut raw_diff_pwd_val = encrypt_cipher_request(&diff_pwd_item, &ring, None).unwrap();
        raw_diff_pwd_val["id"] = serde_json::Value::String("remote-unknown-diff-pwd".into());
        raw_diff_pwd_val["creationDate"] = serde_json::Value::String(Utc::now().to_rfc3339());
        let raw_diff_pwd: RawCipher = serde_json::from_value(raw_diff_pwd_val).unwrap();
        let ctx3 = vault.prepare_inspect_unconfirmed_create(op_b.seq).unwrap();
        let mut remote_diff_pwd = base_sync.clone();
        remote_diff_pwd.ciphers.push(raw_diff_pwd);
        let res3 =
            VaultService::finalize_inspect_unconfirmed_create(ctx3, remote_diff_pwd).unwrap();
        assert_eq!(res3.status, "ambiguous");
        assert!(!res3.candidates[0].exact_match);

        // Scenario 4: Server has an OLDER item (created 1 hour before op_b) even with identical fields.
        // MUST NOT be exactMatch!
        let mut raw_old_val: serde_json::Value = serde_json::from_str(&op_b.payload_json).unwrap();
        raw_old_val["id"] = serde_json::Value::String("remote-too-old".into());
        raw_old_val["creationDate"] =
            serde_json::Value::String((Utc::now() - chrono::Duration::hours(2)).to_rfc3339());
        let raw_old: RawCipher = serde_json::from_value(raw_old_val).unwrap();
        let ctx4 = vault.prepare_inspect_unconfirmed_create(op_b.seq).unwrap();
        let mut remote_old = base_sync.clone();
        remote_old.ciphers.push(raw_old);
        let res4 = VaultService::finalize_inspect_unconfirmed_create(ctx4, remote_old).unwrap();
        assert_eq!(res4.status, "ambiguous");
        assert!(!res4.candidates[0].exact_match);

        // Scenario 5: Direct attempt to link B's temp_id to already-owned local ID `existing-remote-a`
        // MUST be rejected (both in VaultService AND in outbox transaction)!
        let link_err = vault
            .resolve_unconfirmed_pending_op(
                &account_id,
                op_b.seq,
                true,
                Some("existing-remote-a"),
                None,
                Some(1),
                None,
            )
            .unwrap_err();
        assert!(
            link_err
                .to_string()
                .contains("already exists in your local vault"),
            "unexpected error: {link_err}"
        );
        let outbox_err = outbox::resolve_unconfirmed_op_with_remap(
            &account_id,
            op_b.seq,
            true,
            Some("existing-remote-a"),
            None,
            Some(1),
            None,
        )
        .unwrap_err();
        assert!(outbox_err
            .to_string()
            .contains("already exists in your local vault"));
        // Verify A's password was NEVER overwritten and queue still has op_b!
        let intact_a = vault
            .items
            .iter()
            .find(|i| i.id == "existing-remote-a")
            .unwrap();
        assert_eq!(intact_a.login.as_ref().unwrap().password, "Password-Site-A!");
        assert_eq!(list_pending_ops(&account_id).len(), 1);

        // Clean up op_b, then test Folder create & empty Identity never return exact_match=true.
        outbox::acknowledge(&op_b, None).unwrap();
        let empty_id = VaultItem {
            id: String::new(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Identity,
            name: "Empty Profile".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: Some(crate::types::DecryptedIdentity::default()),
            ssh_key: None,
            fields: vec![],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };
        vault.save_item_optimistic(empty_id).unwrap();
        let op_id = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op_id).unwrap();
        let mut raw_empty_id_val: serde_json::Value =
            serde_json::from_str(&op_id.payload_json).unwrap();
        raw_empty_id_val["id"] = serde_json::Value::String("remote-empty-id".into());
        raw_empty_id_val["creationDate"] = serde_json::Value::String(Utc::now().to_rfc3339());
        let raw_empty_id: RawCipher = serde_json::from_value(raw_empty_id_val).unwrap();
        let ctx_id = vault.prepare_inspect_unconfirmed_create(op_id.seq).unwrap();
        let mut remote_empty_id = base_sync.clone();
        remote_empty_id.ciphers.push(raw_empty_id);
        let res_id =
            VaultService::finalize_inspect_unconfirmed_create(ctx_id, remote_empty_id).unwrap();
        assert_eq!(res_id.status, "ambiguous");
        assert!(!res_id.candidates[0].exact_match);
        outbox::acknowledge(&op_id, None).unwrap();

        let temp_f = vault.create_folder("Shared Name Folder").await.unwrap();
        let op_f = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op_f).unwrap();
        let enc_f_name =
            crate::crypto::encrypt_string("Shared Name Folder", &ring.user_key).unwrap();
        let ctx_f = vault.prepare_inspect_unconfirmed_create(op_f.seq).unwrap();
        let mut remote_f = base_sync.clone();
        remote_f.folders.push(RawFolder {
            id: "remote-folder-new".into(),
            name: enc_f_name,
            revision_date: None,
        });
        let res_f = VaultService::finalize_inspect_unconfirmed_create(ctx_f, remote_f).unwrap();
        assert_eq!(res_f.status, "ambiguous");
        assert_eq!(res_f.candidates.len(), 1);
        assert!(!res_f.candidates[0].exact_match);
        assert_eq!(res_f.candidates[0].match_reason, "same_name");
        let _ = temp_f;
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_c02_local_version_concurrency_guard() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        let target_id = rec.encrypted_sync.ciphers[0].id.clone();
        rec.encrypted_sync.ciphers[0].revision_date = Some("2026-01-01T00:00:00Z".into());
        upsert_account(rec).unwrap();

        vault.lock();
        let mut vault = VaultService::load();
        vault.unlock(crate::store::DEMO_PASSWORD).unwrap();

        // Take TWO copies of the same login item at R0 (both have local_version == Some(0))
        let mut copy1 = vault
            .items
            .iter()
            .find(|i| i.id == target_id && i.login.is_some())
            .or_else(|| vault.items.iter().find(|i| i.login.is_some()))
            .unwrap()
            .clone();
        let item_id = copy1.id.clone();
        let mut copy2 = copy1.clone();
        assert_eq!(copy1.local_version, Some(0));
        assert_eq!(copy2.local_version, Some(0));

        // Copy 1 updates password -> succeeds, local_version becomes Some(1)
        copy1.login.as_mut().unwrap().password = "BrandNewSecretPwd#C02".into();
        let saved1 = vault.save_item_optimistic(copy1).unwrap();
        assert_eq!(saved1.local_version, Some(1));

        // Copy 2 tries to save notes with stale local_version == Some(0) (same revisionDate R0!)
        // MUST be rejected with Conflict, and Copy 1's new password MUST be preserved!
        copy2.notes = "Stale note edit from copy 2".into();
        let err = vault.save_item_optimistic(copy2.clone()).unwrap_err();
        assert!(
            matches!(err, VaultError::Conflict(_)) && err.to_string().starts_with("CONFLICT:"),
            "expected Conflict error, got: {err}"
        );
        let current = vault.items.iter().find(|i| i.id == item_id).unwrap();
        assert_eq!(
            current.login.as_ref().unwrap().password,
            "BrandNewSecretPwd#C02"
        );
        assert_eq!(current.local_version, Some(1));

        // Restart from SQLite -> local_version == Some(1) MUST survive restart!
        vault.lock();
        let mut reloaded = VaultService::load();
        reloaded.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let reloaded_item = reloaded
            .items
            .iter()
            .find(|i| i.id == item_id)
            .unwrap()
            .clone();
        assert_eq!(reloaded_item.local_version, Some(1));
        assert!(matches!(
            reloaded.save_item_optimistic(copy2),
            Err(VaultError::Conflict(_))
        ));

        // Coalesced edit with up-to-date local_version == Some(1) succeeds -> bumps to Some(2)
        let mut copy3 = reloaded_item;
        copy3.notes = "Fresh note edit on top of v1".into();
        let saved3 = reloaded.save_item_optimistic(copy3).unwrap();
        assert_eq!(saved3.local_version, Some(2));
        // Outbox still coalesced into 1 update_cipher, and stale v1 is now rejected!
        assert_eq!(list_pending_ops(&account_id).len(), 1);
        assert!(matches!(
            reloaded.save_item_optimistic(saved1),
            Err(VaultError::Conflict(_))
        ));

        // Temp-to-real ID remap preserves local_version!
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        let mut draft = reloaded.items[0].clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.local_version = None;
        draft.name = "C02 Remap Version".into();
        let created = reloaded.save_item_optimistic(draft).unwrap();
        assert_eq!(created.local_version, Some(1));
        let mut edited_created = created.clone();
        edited_created.name = "C02 Remap Version Edited".into();
        let after_edit = reloaded.save_item_optimistic(edited_created).unwrap();
        assert_eq!(after_edit.local_version, Some(2));
        let create_op = outbox::next(&account_id).unwrap().unwrap();
        reloaded
            .confirm_creation(&create_op, "c02-server-id", Some("2026-05-01T00:00:00Z"))
            .unwrap();
        reloaded.lock();
        let mut after_remap = VaultService::load();
        after_remap.unlock(crate::store::DEMO_PASSWORD).unwrap();
        let remapped = after_remap
            .items
            .iter()
            .find(|i| i.id == "c02-server-id")
            .unwrap();
        assert_eq!(remapped.local_version, Some(2));

        // Fresh apply_remote resets local_version cleanly to Some(0)
        let remote_sync = after_remap
            .active_record
            .as_ref()
            .unwrap()
            .encrypted_sync
            .clone();
        after_remap.apply_remote(remote_sync).unwrap();
        assert!(
            after_remap
                .items
                .iter()
                .all(|i| i.local_version == Some(0))
        );
    }

    async fn exercise_c03_monotonic_attempts_and_decision_token() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        // Verify partial index exists & is used by EXPLAIN QUERY PLAN for list_unconfirmed_creates
        {
            let conn = open_db().unwrap();
            let mut stmt = conn
                .prepare(
                    "EXPLAIN QUERY PLAN
                     SELECT seq, op_type, target_id, created_at, attempts, state_version, last_error
                     FROM pending_ops
                     WHERE account_id=?1 AND unconfirmed = 1
                     ORDER BY seq ASC",
                )
                .unwrap();
            let details: Vec<String> = stmt
                .query_map(rusqlite::params![account_id], |r| r.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(
                details
                    .iter()
                    .any(|d| d.contains("idx_pending_ops_account_unconfirmed_seq")),
                "expected partial index usage in query plan, got: {details:?}"
            );
        }

        // 1. Create item -> claim #1 (attempts=1, state_version=2) -> snapshot old decision token
        let mut draft = vault.items[0].clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.local_version = None;
        draft.name = "C03 Monotonic Item".into();
        let created = vault.save_item_optimistic(draft).unwrap();
        let op1 = outbox::next(&account_id).unwrap().unwrap();
        outbox::claim(&op1).unwrap();
        let u1 = vault.unconfirmed_pending_ops();
        assert_eq!(u1.len(), 1);
        assert_eq!(u1[0].attempts, 1);
        assert_eq!(u1[0].state_version, 2);
        let old_token_1 = u1[0].decision_token.clone();

        // 2. Retry -> attempts MUST stay 1 (NOT reset to 0!), state_version -> 3, unconfirmed -> 0
        vault
            .resolve_unconfirmed_pending_op(
                &account_id,
                op1.seq,
                false,
                None,
                None,
                Some(1),
                Some(&old_token_1),
            )
            .unwrap();
        let after_retry = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(after_retry.attempts, 1);
        assert_eq!(after_retry.state_version, 3);
        assert!(!after_retry.unconfirmed);

        // 3. Second claim -> attempts becomes 2, state_version becomes 4, unconfirmed=1
        outbox::claim(&after_retry).unwrap();
        let u2 = vault.unconfirmed_pending_ops();
        assert_eq!(u2.len(), 1);
        assert_eq!(u2[0].attempts, 2);
        assert_eq!(u2[0].state_version, 4);
        let token_2 = u2[0].decision_token.clone();
        assert_ne!(token_2, old_token_1);

        // Submitting old (attempts=1, old_token_1) MUST fail!
        assert!(
            vault
                .resolve_unconfirmed_pending_op(
                    &account_id,
                    op1.seq,
                    true,
                    None,
                    None,
                    Some(1),
                    Some(&old_token_1),
                )
                .is_err()
        );
        // Even without expected_attempts, submitting old_token_1 MUST fail!
        assert!(
            vault
                .resolve_unconfirmed_pending_op(
                    &account_id,
                    op1.seq,
                    true,
                    None,
                    None,
                    None,
                    Some(&old_token_1),
                )
                .is_err()
        );

        // 4. Add a new dependent edit while dialog is open -> state_version & token MUST change!
        let mut dep1 = created.clone();
        dep1.name = "C03 Dependent Edit 1".into();
        let after_dep1 = vault.save_item_optimistic(dep1).unwrap();
        let u3 = vault.unconfirmed_pending_ops();
        assert_eq!(u3[0].dependent_edit_count, 1);
        assert_ne!(u3[0].decision_token, token_2);
        assert!(u3[0].state_version > u2[0].state_version);
        // Old token_2 (from before dependent edit) MUST be rejected!
        assert!(
            vault
                .resolve_unconfirmed_pending_op(
                    &account_id,
                    op1.seq,
                    true,
                    None,
                    None,
                    Some(2),
                    Some(&token_2),
                )
                .is_err()
        );
        let token_3 = u3[0].decision_token.clone();

        // 5. Coalesce ANOTHER edit onto the dependent edit (dependent_edit_count stays 1, payload & state_version change!)
        let mut dep2 = after_dep1.clone();
        dep2.notes = "Coalesced second edit".into();
        vault.save_item_optimistic(dep2).unwrap();
        let u4 = vault.unconfirmed_pending_ops();
        assert_eq!(u4[0].dependent_edit_count, 1);
        assert_ne!(
            u4[0].decision_token, token_3,
            "coalesced dependent edit MUST invalidate prior decision_token even when count stays 1"
        );
        assert!(
            vault
                .resolve_unconfirmed_pending_op(
                    &account_id,
                    op1.seq,
                    true,
                    None,
                    None,
                    Some(2),
                    Some(&token_3),
                )
                .is_err()
        );

        // Submitting the CURRENT token_4 succeeds!
        vault
            .resolve_unconfirmed_pending_op(
                &account_id,
                op1.seq,
                true,
                None,
                None,
                Some(2),
                Some(&u4[0].decision_token),
            )
            .unwrap();
        assert!(list_pending_ops(&account_id).is_empty());
    }

    async fn exercise_c04_malformed_http200_keeps_unconfirmed() {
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

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&post_hits);

        // Server responds HTTP 200 `{}` (missing `id` -> ApiError::Json) on first POST,
        // and HTTP 200 with empty string `id: ""` on second POST after explicit test reset.
        let server_task = tokio::spawn(async move {
            let responses = [
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"id\":\"\",\"type\":1,\"name\":\"2.x\"}",
            ];
            for resp in responses {
                let Ok(Ok((mut conn, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"POST /api/ciphers ") {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                }
                let _ = conn.write_all(resp.as_bytes()).await;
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
        crate::db::update_account_runtime(rec).unwrap();
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        let mut draft = vault.items[0].clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.local_version = None;
        draft.name = "C04 Malformed 200".into();
        vault.save_item_optimistic(draft).unwrap();
        let op = outbox::next(&account_id).unwrap().unwrap();

        // 1. Flush receives HTTP 200 `{}` (missing id -> JSON decode error) -> MUST keep unconfirmed = 1!
        let err1 = vault.flush_pending_ops().await.unwrap_err();
        assert!(
            err1.to_string()
                .starts_with(outbox::UNCONFIRMED_CREATE_PREFIX),
            "expected UNCONFIRMED_CREATE prefix on HTTP 200 decode error, got: {err1}"
        );
        let head1 = outbox::next(&account_id).unwrap().unwrap();
        assert!(head1.unconfirmed);
        assert!(outbox::is_unconfirmed_create(&head1));
        assert_eq!(outbox::list_unconfirmed_creates(&account_id).unwrap().len(), 1);

        // Second flush MUST pause without sending another POST!
        assert!(vault.flush_pending_ops().await.is_err());
        assert_eq!(post_hits.load(Ordering::SeqCst), 1);

        // 2. Explicitly choose Retry -> next flush receives HTTP 200 with empty `id: ""` -> MUST STILL keep unconfirmed = 1!
        vault
            .resolve_unconfirmed_pending_op(&account_id, op.seq, false, None, None, Some(1), None)
            .unwrap();
        let err2 = vault.flush_pending_ops().await.unwrap_err();
        assert!(
            err2.to_string()
                .starts_with(outbox::UNCONFIRMED_CREATE_PREFIX),
            "expected UNCONFIRMED_CREATE prefix on empty ID response, got: {err2}"
        );
        let head2 = outbox::next(&account_id).unwrap().unwrap();
        assert_eq!(head2.attempts, 2);
        assert!(head2.unconfirmed);
        assert!(outbox::is_unconfirmed_create(&head2));

        server_task.await.unwrap();
        assert_eq!(post_hits.load(Ordering::SeqCst), 2);

        // 3. Explicit HTTP 400 clears unconfirmed = 0
        let err_400 = VaultError::Api(ApiError::Http {
            status: 400,
            body: "Validation failed".into(),
        });
        assert!(vault.finish_upload(&head2, Err(err_400)).is_err());
        let after_400 = outbox::next(&account_id).unwrap().unwrap();
        assert!(!after_400.unconfirmed);
        assert!(!outbox::is_unconfirmed_create(&after_400));

        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
    }

    async fn exercise_c06_disk_backed_passkey_verification() {
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let rec = vault.active_record.as_mut().unwrap();
        rec.account.is_demo = false;
        let account_id = rec.id.clone();
        for op in list_pending_ops(&account_id) {
            outbox::acknowledge(&op, None).unwrap();
        }
        upsert_account(rec).unwrap();

        let cred = crate::types::DecryptedFido2Credential {
            credential_id: "cred-disk-check-999".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTEST".into(),
            rp_id: "passkey.example.test".into(),
            user_handle: "dXNlcg==".into(),
            user_name: "alice@example.test".into(),
            counter: "0".into(),
            rp_name: "Passkey Example".into(),
            user_display_name: "Alice".into(),
            discoverable: "true".into(),
            creation_date: Utc::now().to_rfc3339(),
        };
        let mut draft = vault.items.iter().find(|i| i.login.is_some()).unwrap().clone();
        draft.id.clear();
        draft.revision_date = None;
        draft.local_version = None;
        draft.name = "C06 Disk Passkey".into();
        if let Some(l) = draft.login.as_mut() {
            l.fido2_credentials = vec![cred];
            l.fido2_credentials_modified = true;
            l.has_passkey = true;
        }
        let saved = vault.save_item_optimistic(draft).unwrap();

        // Wipe in-memory `vault.items` completely to prove verification reads fresh from encrypted SQLite!
        vault.items.clear();
        assert!(vault.items.is_empty());

        let check = vault
            .verify_persisted_passkey(Some(&saved.id), "cred-disk-check-999")
            .unwrap();
        assert!(check.persisted);
        assert!(!check.synced);
        assert_eq!(check.pending_ops_count, 1);
        assert_eq!(check.item_id.as_deref(), Some(saved.id.as_str()));

        // Also succeeds when item_id is None (scans disk ciphers)
        let check_any = vault
            .verify_persisted_passkey(None, "cred-disk-check-999")
            .unwrap();
        assert!(check_any.persisted);
        assert_eq!(check_any.item_id.as_deref(), Some(saved.id.as_str()));

        // Missing credential returns persisted = false
        let check_missing = vault
            .verify_persisted_passkey(Some(&saved.id), "cred-does-not-exist")
            .unwrap();
        assert!(!check_missing.persisted);
        assert!(check_missing.item_id.is_none());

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
        crate::db::update_account_runtime(rec).unwrap();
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

    #[tokio::test]
    async fn single_flight_token_refresh_releases_vault_lock_and_deduplicates_http() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::time::{timeout, Duration};

        let _guard = crate::store::TEST_DATA_DIR_MUTEX.lock().await;
        let dir = std::env::temp_dir().join(format!("aw-refresh-sf-{}", uuid::Uuid::new_v4()));
        crate::store::set_data_dir_override(dir.clone());

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = ServerConfig {
            preset: ServerPreset::Custom,
            base_url: Some(format!("http://{addr}")),
        };

        let (state, user_key) = crate::store::build_encrypted_demo_state().unwrap();
        let acc_id = account_id_for(&state.account.email, &server);
        let mut rec = StoredAccountRecord {
            id: acc_id.clone(),
            account: AccountMetadata {
                server: server.clone(),
                is_demo: false,
                ..state.account
            },
            protected_user_key: state.protected_user_key,
            tokens: Some(crate::store::StoredTokens {
                access_token: "expired-access".into(),
                refresh_token: Some("single-use-rt-1".into()),
                expires_at: 0,
            }),
            encrypted_sync: state.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };
        upsert_account(&rec).unwrap();
        let bundle = decrypt_sync_vault(&rec.encrypted_sync, user_key, "https://vault.bitwarden.com");
        let mut svc = VaultService::load();
        rec.is_active = true;
        svc.active_record = Some(rec);
        svc.apply_bundle(bundle);
        let shared = std::sync::Arc::new(Mutex::new(svc));

        let refresh_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits_clone = std::sync::Arc::clone(&refresh_hits);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let srv_task = tokio::spawn(async move {
            let (mut conn, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /identity/connect/token"));
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let _ = started_tx.send(());
            let _ = release_rx.await;
            let body = serde_json::json!({
                "access_token": "fresh-access-2",
                "refresh_token": "single-use-rt-2",
                "expires_in": 3600,
                "token_type": "Bearer"
            })
            .to_string();
            conn.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let s1 = std::sync::Arc::clone(&shared);
        let s2 = std::sync::Arc::clone(&shared);
        let t1 = tokio::spawn(async move { VaultService::valid_access_token_shared(&s1).await });
        started_rx.await.unwrap();

        // While HTTP refresh is blocked on the network, vault.lock() MUST NOT be held!
        {
            let guard = timeout(Duration::from_millis(500), shared.lock())
                .await
                .expect("vault.lock() must remain free during OAuth refresh HTTP I/O");
            assert_eq!(guard.status(), VaultStatus::Unlocked);
        }

        // Second concurrent caller blocks on refresh_mutex, NOT double-spending single-use RT
        let t2 = tokio::spawn(async move { VaultService::valid_access_token_shared(&s2).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = release_tx.send(());

        let (_, tok1) = t1.await.unwrap().unwrap();
        let (_, tok2) = t2.await.unwrap().unwrap();
        assert_eq!(tok1, "fresh-access-2");
        assert_eq!(tok2, "fresh-access-2");
        assert_eq!(refresh_hits.load(Ordering::SeqCst), 1);

        srv_task.await.unwrap();
        let _ = delete_account(&acc_id);
        if crate::store::data_dir() == dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
