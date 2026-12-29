//! Zero-Knowledge SyncResponse Mapper
//! (Personal + Org RSA Keys + Collections + Per-Cipher Keys + Trash + SSH Keys + History + Sends)

use std::collections::HashMap;
use zeroize::Zeroize;

use crate::crypto::{
    decrypt_bytes_authenticated, decrypt_string, encrypt_string, rsa_decrypt, CryptoError,
    SymmetricKey,
};
use crate::send::decrypt_send;
use crate::types::{
    CipherType, DecryptedAttachment, DecryptedCard, DecryptedFido2Credential, DecryptedField,
    DecryptedIdentity, DecryptedLogin, DecryptedPasswordHistory, DecryptedSshKey, DecryptedUri,
    RawCipher, RawFido2Credential, SyncResponse, VaultCollection, VaultFolder, VaultItem,
    VaultOrganization, VaultSend,
};

#[derive(Clone)]
pub struct KeyRing {
    pub user_key: SymmetricKey,
    pub org_keys: HashMap<String, SymmetricKey>,
}

pub struct DecryptedVaultBundle {
    pub items: Vec<VaultItem>,
    pub trashed_items: Vec<VaultItem>,
    pub folders: Vec<VaultFolder>,
    pub organizations: Vec<VaultOrganization>,
    pub collections: Vec<VaultCollection>,
    pub sends: Vec<VaultSend>,
    pub ring: KeyRing,
}

pub fn build_key_ring(user_key: SymmetricKey, sync: &SyncResponse) -> KeyRing {
    let mut org_keys = HashMap::new();

    if let (Some(enc_priv), Some(orgs)) = (&sync.profile.private_key, &sync.profile.organizations) {
        if let Ok(mut pkcs8) = decrypt_bytes_authenticated(enc_priv, &user_key) {
            for org in orgs {
                if !org.enabled {
                    continue;
                }
                if let Some(enc_org_key) = &org.key {
                    if let Ok(mut raw_org) = rsa_decrypt(enc_org_key, &pkcs8) {
                        if let Ok(sk) = SymmetricKey::from_bytes(&raw_org) {
                            org_keys.insert(org.id.clone(), sk);
                        }
                        raw_org.zeroize();
                    }
                }
            }
            pkcs8.zeroize();
        }
    }

    KeyRing { user_key, org_keys }
}

pub(crate) fn resolve_cipher_key(raw: &RawCipher, ring: &KeyRing) -> Option<SymmetricKey> {
    let base = match &raw.organization_id {
        Some(oid) => ring.org_keys.get(oid)?,
        None => &ring.user_key,
    };

    if let Some(enc_cipher_key) = &raw.key {
        let mut raw_bytes = decrypt_bytes_authenticated(enc_cipher_key, base).ok()?;
        let ck = SymmetricKey::from_bytes(&raw_bytes).ok();
        raw_bytes.zeroize();
        ck
    } else {
        Some(base.clone())
    }
}

/// Decrypt a cipher (both active and trashed; caller checks `item.deleted_date.is_some()`).
pub fn decrypt_cipher(raw: &RawCipher, ring: &KeyRing) -> Result<Option<VaultItem>, CryptoError> {
    let Some(key) = resolve_cipher_key(raw, ring) else {
        return Ok(None);
    };

    let ctype = CipherType::from_u8(raw.cipher_type);
    let name = decrypt_string(Some(&raw.name), &key)?;
    let notes = decrypt_string(raw.notes.as_deref(), &key)?;

    let mut fields = Vec::new();
    if let Some(raw_fields) = &raw.fields {
        for f in raw_fields {
            fields.push(DecryptedField {
                name: decrypt_string(f.name.as_deref(), &key).unwrap_or_default(),
                value: decrypt_string(f.value.as_deref(), &key).unwrap_or_default(),
                hidden: f.field_type == 1,
                field_type: f.field_type,
                linked_id: f.linked_id,
            });
        }
    }

    let mut password_history = Vec::new();
    if let Some(raw_hist) = &raw.password_history {
        for h in raw_hist {
            if let Ok(pwd) = decrypt_string(h.password.as_deref(), &key) {
                if !pwd.is_empty() {
                    password_history.push(DecryptedPasswordHistory {
                        password: pwd,
                        last_used_date: h.last_used_date.clone().unwrap_or_default(),
                    });
                }
            }
        }
    }

    let mut attachments = Vec::new();
    if let Some(raw_atts) = &raw.attachments {
        for a in raw_atts {
            attachments.push(DecryptedAttachment {
                id: a.id.clone(),
                file_name: decrypt_string(a.file_name.as_deref(), &key)
                    .unwrap_or_else(|_| "附件".into()),
                size_name: a.size_name.clone().unwrap_or_default(),
                size_bytes: a.size.as_deref().and_then(|s| s.parse::<u64>().ok()),
                has_key: a.key.is_some(),
            });
        }
    }

    let login = if ctype == CipherType::Login {
        if let Some(rl) = &raw.login {
            let mut uris = Vec::new();
            let mut uri_items = Vec::new();
            if let Some(raw_uris) = &rl.uris {
                for u in raw_uris {
                    if let Ok(s) = decrypt_string(u.uri.as_deref(), &key) {
                        if !s.is_empty() {
                            uris.push(s.clone());
                            uri_items.push(DecryptedUri {
                                uri: s,
                                match_type: u.match_type,
                            });
                        }
                    }
                }
            }
            let mut fido2_credentials = Vec::new();
            if let Some(raw_fido2) = &rl.fido2_credentials {
                for c in raw_fido2 {
                    fido2_credentials.push(DecryptedFido2Credential {
                        credential_id: decrypt_string(c.credential_id.as_deref(), &key)
                            .unwrap_or_default(),
                        key_type: decrypt_string(c.key_type.as_deref(), &key).unwrap_or_default(),
                        key_algorithm: decrypt_string(c.key_algorithm.as_deref(), &key)
                            .unwrap_or_default(),
                        key_curve: decrypt_string(c.key_curve.as_deref(), &key).unwrap_or_default(),
                        key_value: decrypt_string(c.key_value.as_deref(), &key).unwrap_or_default(),
                        rp_id: decrypt_string(c.rp_id.as_deref(), &key).unwrap_or_default(),
                        user_handle: decrypt_string(c.user_handle.as_deref(), &key)
                            .unwrap_or_default(),
                        user_name: decrypt_string(c.user_name.as_deref(), &key).unwrap_or_default(),
                        counter: decrypt_string(c.counter.as_deref(), &key).unwrap_or_default(),
                        rp_name: decrypt_string(c.rp_name.as_deref(), &key).unwrap_or_default(),
                        user_display_name: decrypt_string(c.user_display_name.as_deref(), &key)
                            .unwrap_or_default(),
                        discoverable: decrypt_string(c.discoverable.as_deref(), &key)
                            .unwrap_or_default(),
                        creation_date: c.creation_date.clone().unwrap_or_default(),
                    });
                }
            }
            Some(DecryptedLogin {
                username: decrypt_string(rl.username.as_deref(), &key).unwrap_or_default(),
                password: decrypt_string(rl.password.as_deref(), &key).unwrap_or_default(),
                totp: decrypt_string(rl.totp.as_deref(), &key).unwrap_or_default(),
                uris,
                uri_items,
                has_passkey: !fido2_credentials.is_empty(),
                password_revision_date: rl.password_revision_date.clone(),
                fido2_credentials,
                fido2_credentials_modified: false,
            })
        } else {
            None
        }
    } else {
        None
    };

    let card = if ctype == CipherType::Card {
        if let Some(rc) = &raw.card {
            Some(DecryptedCard {
                cardholder_name: decrypt_string(rc.cardholder_name.as_deref(), &key)
                    .unwrap_or_default(),
                brand: decrypt_string(rc.brand.as_deref(), &key).unwrap_or_default(),
                number: decrypt_string(rc.number.as_deref(), &key).unwrap_or_default(),
                exp_month: decrypt_string(rc.exp_month.as_deref(), &key).unwrap_or_default(),
                exp_year: decrypt_string(rc.exp_year.as_deref(), &key).unwrap_or_default(),
                code: decrypt_string(rc.code.as_deref(), &key).unwrap_or_default(),
            })
        } else {
            None
        }
    } else {
        None
    };

    let identity = if ctype == CipherType::Identity {
        if let Some(ri) = &raw.identity {
            Some(DecryptedIdentity {
                title: decrypt_string(ri.title.as_deref(), &key).unwrap_or_default(),
                first_name: decrypt_string(ri.first_name.as_deref(), &key).unwrap_or_default(),
                middle_name: decrypt_string(ri.middle_name.as_deref(), &key).unwrap_or_default(),
                last_name: decrypt_string(ri.last_name.as_deref(), &key).unwrap_or_default(),
                company: decrypt_string(ri.company.as_deref(), &key).unwrap_or_default(),
                email: decrypt_string(ri.email.as_deref(), &key).unwrap_or_default(),
                phone: decrypt_string(ri.phone.as_deref(), &key).unwrap_or_default(),
                address1: decrypt_string(ri.address1.as_deref(), &key).unwrap_or_default(),
                address2: decrypt_string(ri.address2.as_deref(), &key).unwrap_or_default(),
                address3: decrypt_string(ri.address3.as_deref(), &key).unwrap_or_default(),
                city: decrypt_string(ri.city.as_deref(), &key).unwrap_or_default(),
                state: decrypt_string(ri.state.as_deref(), &key).unwrap_or_default(),
                postal_code: decrypt_string(ri.postal_code.as_deref(), &key).unwrap_or_default(),
                country: decrypt_string(ri.country.as_deref(), &key).unwrap_or_default(),
                ssn: decrypt_string(ri.ssn.as_deref(), &key).unwrap_or_default(),
                username: decrypt_string(ri.username.as_deref(), &key).unwrap_or_default(),
                passport_number: decrypt_string(ri.passport_number.as_deref(), &key)
                    .unwrap_or_default(),
                license_number: decrypt_string(ri.license_number.as_deref(), &key)
                    .unwrap_or_default(),
            })
        } else {
            None
        }
    } else {
        None
    };

    let ssh_key = if ctype == CipherType::SshKey {
        if let Some(rs) = &raw.ssh_key {
            Some(DecryptedSshKey {
                private_key: decrypt_string(rs.private_key.as_deref(), &key).unwrap_or_default(),
                public_key: decrypt_string(rs.public_key.as_deref(), &key).unwrap_or_default(),
                key_fingerprint: decrypt_string(rs.key_fingerprint.as_deref(), &key)
                    .unwrap_or_default(),
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok(Some(VaultItem {
        id: raw.id.clone(),
        organization_id: raw.organization_id.clone(),
        folder_id: raw.folder_id.clone(),
        collection_ids: raw.collection_ids.clone().unwrap_or_default(),
        cipher_type: ctype,
        name,
        notes,
        favorite: raw.favorite,
        reprompt: raw.reprompt > 0,
        login,
        card,
        identity,
        ssh_key,
        fields,
        password_history,
        attachments,
        creation_date: raw.creation_date.clone(),
        revision_date: raw.revision_date.clone(),
        deleted_date: raw.deleted_date.clone(),
        archived_date: raw.archived_date.clone(),
        local_version: None,
    }))
}

pub fn decrypt_sync_vault(
    sync: &SyncResponse,
    user_key: SymmetricKey,
    web_vault_base: &str,
) -> DecryptedVaultBundle {
    let ring = build_key_ring(user_key, sync);

    let mut folders: Vec<VaultFolder> = sync
        .folders
        .iter()
        .map(|f| VaultFolder {
            id: f.id.clone(),
            name: decrypt_string(Some(&f.name), &ring.user_key)
                .unwrap_or_else(|_| "[无法解密]".into()),
        })
        .collect();
    folders.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    let organizations: Vec<VaultOrganization> = sync
        .profile
        .organizations
        .as_ref()
        .map(|orgs| {
            orgs.iter()
                .filter(|o| o.enabled)
                .map(|o| VaultOrganization {
                    id: o.id.clone(),
                    name: o.name.clone(),
                })
                .collect()
        })
        .unwrap_or_default();

    let mut collections: Vec<VaultCollection> = sync
        .collections
        .iter()
        .filter_map(|c| {
            let org_key = ring.org_keys.get(&c.organization_id)?;
            let name = decrypt_string(Some(&c.name), org_key).ok()?;
            Some(VaultCollection {
                id: c.id.clone(),
                organization_id: c.organization_id.clone(),
                name,
            })
        })
        .collect();
    collections.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    let mut items = Vec::new();
    let mut trashed_items = Vec::new();
    for rc in &sync.ciphers {
        if let Ok(Some(item)) = decrypt_cipher(rc, &ring) {
            if item.deleted_date.is_some() {
                trashed_items.push(item);
            } else {
                items.push(item);
            }
        }
    }
    items.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    trashed_items.sort_by(|a, b| b.deleted_date.cmp(&a.deleted_date));

    let mut sends = Vec::new();
    for rs in &sync.sends {
        if let Ok(s) = decrypt_send(rs, &ring.user_key, web_vault_base) {
            sends.push(s);
        }
    }
    sends.sort_by(|a, b| b.deletion_date.cmp(&a.deletion_date));

    DecryptedVaultBundle {
        items,
        trashed_items,
        folders,
        organizations,
        collections,
        sends,
        ring,
    }
}

fn enc_opt(val: &str, key: &SymmetricKey) -> Result<Option<String>, CryptoError> {
    if val.is_empty() {
        Ok(None)
    } else {
        Ok(Some(encrypt_string(val, key)?))
    }
}

/// Zero-knowledge cipher serializer for Bitwarden `POST /api/ciphers` and `PUT /api/ciphers/{id}`.
/// Preserves per-cipher `key` and `fido2Credentials` when editing an existing cipher!
pub fn encrypt_cipher_request(
    item: &VaultItem,
    ring: &KeyRing,
    existing_raw: Option<&RawCipher>,
) -> Result<serde_json::Value, CryptoError> {
    if let Some(oid) = &item.organization_id {
        if !ring.org_keys.contains_key(oid) {
            return Err(CryptoError::InvalidFormat(
                "缺少目标组织的加密密钥".into(),
            ));
        }
    }
    let key = match existing_raw {
        Some(r) => resolve_cipher_key(r, ring).ok_or_else(|| {
            CryptoError::InvalidFormat(
                "无法解析目标条目密钥（缺少组织密钥或条目密钥损坏）".into(),
            )
        })?,
        None => match &item.organization_id {
            Some(oid) => ring.org_keys.get(oid).cloned().ok_or_else(|| {
                CryptoError::InvalidFormat("缺少目标组织的加密密钥".into())
            })?,
            None => ring.user_key.clone(),
        },
    };

    let enc_name = encrypt_string(&item.name, &key)?;
    let enc_notes = enc_opt(&item.notes, &key)?;

    let mut fields_json = Vec::new();
    for f in &item.fields {
        if f.name.trim().is_empty() && f.value.trim().is_empty() && f.field_type != 3 {
            continue;
        }
        let ft = if f.field_type > 0 {
            f.field_type
        } else if f.hidden {
            1
        } else {
            0
        };
        fields_json.push(serde_json::json!({
            "name": enc_opt(&f.name, &key)?,
            "value": enc_opt(&f.value, &key)?,
            "type": ft,
            "linkedId": f.linked_id,
        }));
    }

    let mut password_history_entries: Vec<serde_json::Value> = if let Some(raw) = existing_raw {
        raw.password_history
            .as_ref()
            .map(|list| {
                list.iter()
                    .filter_map(|h| {
                        let pwd = h.password.as_ref()?;
                        let date = h.last_used_date.as_ref()?;
                        Some(serde_json::json!({
                            "password": pwd,
                            "lastUsedDate": date,
                        }))
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        let mut entries = Vec::new();
        for h in item
            .password_history
            .iter()
            .filter(|h| !h.password.is_empty())
            .take(5)
        {
            let date = if h.last_used_date.trim().is_empty() {
                chrono::Utc::now().to_rfc3339()
            } else {
                h.last_used_date.clone()
            };
            entries.push(serde_json::json!({
                "password": encrypt_string(&h.password, &key)?,
                "lastUsedDate": date,
            }));
        }
        entries
    };

    let mut password_revision_date = existing_raw
        .and_then(|r| r.login.as_ref())
        .and_then(|rl| rl.password_revision_date.clone());

    let login_json = if item.cipher_type == CipherType::Login {
        let l = item.login.as_ref();
        let mut uris = Vec::new();
        if let Some(login) = l {
            if !login.uri_items.is_empty() {
                for u in &login.uri_items {
                    let trimmed = u.uri.trim();
                    if !trimmed.is_empty() {
                        uris.push(serde_json::json!({
                            "uri": encrypt_string(trimmed, &key)?,
                            "match": u.match_type,
                        }));
                    }
                }
            } else {
                for u in &login.uris {
                    let trimmed = u.trim();
                    if !trimmed.is_empty() {
                        uris.push(serde_json::json!({
                            "uri": encrypt_string(trimmed, &key)?,
                            "match": serde_json::Value::Null,
                        }));
                    }
                }
            }
        }
        let existing_fido2 = existing_raw
            .and_then(|r| r.login.as_ref())
            .and_then(|rl| rl.fido2_credentials.clone());

        let encrypt_fido2_list = |creds: &[DecryptedFido2Credential]| -> Result<Option<Vec<RawFido2Credential>>, CryptoError> {
            if creds.is_empty() {
                return Ok(None);
            }
            let mut enc_list = Vec::with_capacity(creds.len());
            for cred in creds {
                enc_list.push(RawFido2Credential {
                    credential_id: enc_opt(&cred.credential_id, &key)?,
                    key_type: enc_opt(&cred.key_type, &key)?,
                    key_algorithm: enc_opt(&cred.key_algorithm, &key)?,
                    key_curve: enc_opt(&cred.key_curve, &key)?,
                    key_value: enc_opt(&cred.key_value, &key)?,
                    rp_id: enc_opt(&cred.rp_id, &key)?,
                    user_handle: enc_opt(&cred.user_handle, &key)?,
                    user_name: enc_opt(&cred.user_name, &key)?,
                    counter: enc_opt(&cred.counter, &key)?,
                    rp_name: enc_opt(&cred.rp_name, &key)?,
                    user_display_name: enc_opt(&cred.user_display_name, &key)?,
                    discoverable: enc_opt(&cred.discoverable, &key)?,
                    creation_date: if cred.creation_date.is_empty() {
                        Some(
                            chrono::Utc::now()
                                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        )
                    } else {
                        Some(cred.creation_date.clone())
                    },
                });
            }
            Ok(Some(enc_list))
        };

        let fido2_credentials = match l {
            Some(login) if login.fido2_credentials_modified => {
                encrypt_fido2_list(&login.fido2_credentials)?
            }
            Some(login) if !login.fido2_credentials.is_empty() => {
                let differs = match existing_fido2.as_ref() {
                    None => true,
                    Some(ex) => {
                        let existing_ids: Vec<String> = ex
                            .iter()
                            .map(|c| {
                                decrypt_string(c.credential_id.as_deref(), &key)
                                    .unwrap_or_default()
                            })
                            .collect();
                        existing_ids.len() != login.fido2_credentials.len()
                            || existing_ids
                                .iter()
                                .zip(login.fido2_credentials.iter())
                                .any(|(ex_id, inc)| ex_id != &inc.credential_id)
                    }
                };
                if differs {
                    encrypt_fido2_list(&login.fido2_credentials)?
                } else {
                    existing_fido2
                }
            }
            _ => existing_fido2,
        };

        // Official Bitwarden client protocol: because the server is zero-knowledge and
        // cannot compare ciphertexts (random IV), the client detects password changes,
        // prepends the previous encrypted password to `passwordHistory` (max 5), and
        // updates `passwordRevisionDate`.
        if let (Some(existing), Some(new_login)) = (existing_raw, l) {
            if let Some(old_enc_pwd) = existing
                .login
                .as_ref()
                .and_then(|rl| rl.password.as_deref())
            {
                if let Ok(old_plain) = decrypt_string(Some(old_enc_pwd), &key) {
                    if !old_plain.is_empty() && old_plain != new_login.password {
                        let now_iso = chrono::Utc::now().to_rfc3339();
                        let archived_enc = encrypt_string(&old_plain, &key)?;
                        password_history_entries.insert(
                            0,
                            serde_json::json!({
                                "password": archived_enc,
                                "lastUsedDate": now_iso,
                            }),
                        );
                        password_history_entries.truncate(5);
                        password_revision_date = Some(now_iso);
                    }
                }
            }
        }

        serde_json::json!({
            "username": l.map(|v| enc_opt(&v.username, &key)).transpose()?.flatten(),
            "password": l.map(|v| enc_opt(&v.password, &key)).transpose()?.flatten(),
            "passwordRevisionDate": password_revision_date,
            "totp": l.map(|v| enc_opt(&v.totp, &key)).transpose()?.flatten(),
            "uris": uris,
            "fido2Credentials": fido2_credentials,
        })
    } else {
        serde_json::Value::Null
    };

    let secure_note_json = if item.cipher_type == CipherType::SecureNote {
        serde_json::json!({ "type": 0 })
    } else {
        serde_json::Value::Null
    };

    let card_json = if item.cipher_type == CipherType::Card {
        let c = item.card.as_ref();
        serde_json::json!({
            "cardholderName": c.map(|v| enc_opt(&v.cardholder_name, &key)).transpose()?.flatten(),
            "brand": c.map(|v| enc_opt(&v.brand, &key)).transpose()?.flatten(),
            "number": c.map(|v| enc_opt(&v.number, &key)).transpose()?.flatten(),
            "expMonth": c.map(|v| enc_opt(&v.exp_month, &key)).transpose()?.flatten(),
            "expYear": c.map(|v| enc_opt(&v.exp_year, &key)).transpose()?.flatten(),
            "code": c.map(|v| enc_opt(&v.code, &key)).transpose()?.flatten(),
        })
    } else {
        serde_json::Value::Null
    };

    let identity_json = if item.cipher_type == CipherType::Identity {
        let id = item.identity.as_ref();
        serde_json::json!({
            "title": id.map(|v| enc_opt(&v.title, &key)).transpose()?.flatten(),
            "firstName": id.map(|v| enc_opt(&v.first_name, &key)).transpose()?.flatten(),
            "middleName": id.map(|v| enc_opt(&v.middle_name, &key)).transpose()?.flatten(),
            "lastName": id.map(|v| enc_opt(&v.last_name, &key)).transpose()?.flatten(),
            "company": id.map(|v| enc_opt(&v.company, &key)).transpose()?.flatten(),
            "email": id.map(|v| enc_opt(&v.email, &key)).transpose()?.flatten(),
            "phone": id.map(|v| enc_opt(&v.phone, &key)).transpose()?.flatten(),
            "address1": id.map(|v| enc_opt(&v.address1, &key)).transpose()?.flatten(),
            "address2": id.map(|v| enc_opt(&v.address2, &key)).transpose()?.flatten(),
            "address3": id.map(|v| enc_opt(&v.address3, &key)).transpose()?.flatten(),
            "city": id.map(|v| enc_opt(&v.city, &key)).transpose()?.flatten(),
            "state": id.map(|v| enc_opt(&v.state, &key)).transpose()?.flatten(),
            "postalCode": id.map(|v| enc_opt(&v.postal_code, &key)).transpose()?.flatten(),
            "country": id.map(|v| enc_opt(&v.country, &key)).transpose()?.flatten(),
            "ssn": id.map(|v| enc_opt(&v.ssn, &key)).transpose()?.flatten(),
            "username": id.map(|v| enc_opt(&v.username, &key)).transpose()?.flatten(),
            "passportNumber": id.map(|v| enc_opt(&v.passport_number, &key)).transpose()?.flatten(),
            "licenseNumber": id.map(|v| enc_opt(&v.license_number, &key)).transpose()?.flatten(),
        })
    } else {
        serde_json::Value::Null
    };

    let ssh_key_json = if item.cipher_type == CipherType::SshKey {
        let s = item.ssh_key.as_ref();
        serde_json::json!({
            "privateKey": s.map(|v| enc_opt(&v.private_key, &key)).transpose()?.flatten(),
            "publicKey": s.map(|v| enc_opt(&v.public_key, &key)).transpose()?.flatten(),
            "keyFingerprint": s.map(|v| enc_opt(&v.key_fingerprint, &key)).transpose()?.flatten(),
        })
    } else {
        serde_json::Value::Null
    };

    let mut out = serde_json::json!({
        "type": item.cipher_type as u8,
        "organizationId": item.organization_id,
        "folderId": item.folder_id,
        "name": enc_name,
        "notes": enc_notes,
        "favorite": item.favorite,
        "archivedDate": item.archived_date,
        "reprompt": if item.reprompt { 1 } else { 0 },
        "key": existing_raw.and_then(|r| r.key.clone()),
        "login": login_json,
        "secureNote": secure_note_json,
        "card": card_json,
        "identity": identity_json,
        "sshKey": ssh_key_json,
        "fields": fields_json,
        "passwordHistory": if password_history_entries.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::Array(password_history_entries)
        },
    });
    if let Some(rev) = item
        .revision_date
        .as_ref()
        .or_else(|| existing_raw.and_then(|r| r.revision_date.as_ref()))
    {
        out["lastKnownRevisionDate"] = serde_json::Value::String(rev.clone());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::RawCipher;

    fn test_ring() -> KeyRing {
        KeyRing {
            user_key: SymmetricKey::from_bytes(&[0x11u8; 64]).unwrap(),
            org_keys: HashMap::new(),
        }
    }

    #[test]
    fn encrypt_cipher_records_and_preserves_password_history() {
        let ring = test_ring();
        let mut item = VaultItem {
            id: "cipher-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: "GitHub".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "alice@example.com".into(),
                password: "OldPassword#1".into(),
                totp: String::new(),
                uris: vec!["https://github.com".into()],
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
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };

        // 1. Initial creation -> no password history
        let mut v1 = encrypt_cipher_request(&item, &ring, None).unwrap();
        v1["id"] = serde_json::Value::String("cipher-1".into());
        let raw1: RawCipher = serde_json::from_value(v1).unwrap();
        assert!(raw1.password_history.is_none());

        // 2. Edit password -> OldPassword#1 archived + passwordRevisionDate set + lastKnownRevisionDate included
        item.revision_date = Some("2026-01-01T00:00:00Z".into());
        item.login.as_mut().unwrap().password = "NewPassword#2".into();
        let mut v2 = encrypt_cipher_request(&item, &ring, Some(&raw1)).unwrap();
        assert_eq!(
            v2["lastKnownRevisionDate"].as_str(),
            Some("2026-01-01T00:00:00Z")
        );
        v2["id"] = serde_json::Value::String("cipher-1".into());
        let raw2: RawCipher = serde_json::from_value(v2).unwrap();
        let dec2 = decrypt_cipher(&raw2, &ring).unwrap().unwrap();
        assert_eq!(dec2.password_history.len(), 1);
        assert_eq!(dec2.password_history[0].password, "OldPassword#1");
        assert!(dec2.login.as_ref().unwrap().password_revision_date.is_some());

        // 3. Edit title only (same password) -> history preserved without duplicates
        item.name = "GitHub Enterprise".into();
        let mut v3 = encrypt_cipher_request(&item, &ring, Some(&raw2)).unwrap();
        v3["id"] = serde_json::Value::String("cipher-1".into());
        let raw3: RawCipher = serde_json::from_value(v3).unwrap();
        let dec3 = decrypt_cipher(&raw3, &ring).unwrap().unwrap();
        assert_eq!(dec3.password_history.len(), 1);
        assert_eq!(dec3.password_history[0].password, "OldPassword#1");

        // 4. Rotate password 6 more times -> capped at 5 entries (Bitwarden standard)
        let mut prev_raw = raw3;
        for i in 3..=8 {
            item.login.as_mut().unwrap().password = format!("RotatedPwd#{i}");
            let mut vn = encrypt_cipher_request(&item, &ring, Some(&prev_raw)).unwrap();
            vn["id"] = serde_json::Value::String("cipher-1".into());
            prev_raw = serde_json::from_value(vn).unwrap();
        }
        let dec_final = decrypt_cipher(&prev_raw, &ring).unwrap().unwrap();
        assert_eq!(dec_final.password_history.len(), 5);
        assert_eq!(dec_final.password_history[0].password, "RotatedPwd#7");
        assert_eq!(dec_final.password_history[4].password, "RotatedPwd#3");
    }

    #[test]
    fn fido2_credentials_encrypt_decrypt_and_preserve_on_normal_edit() {
        let ring = test_ring();
        let cred = DecryptedFido2Credential {
            credential_id: "cred-123".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg".into(),
            rp_id: "example.com".into(),
            user_handle: "dXNlcg==".into(),
            user_name: "alice@example.com".into(),
            counter: "0".into(),
            rp_name: "Example".into(),
            user_display_name: "Alice".into(),
            discoverable: "true".into(),
            creation_date: "2026-01-01T00:00:00.000Z".into(),
        };

        let mut item = VaultItem {
            id: "cipher-fido2".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: "Passkey Site".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "alice@example.com".into(),
                password: String::new(),
                totp: String::new(),
                uris: vec!["https://example.com".into()],
                uri_items: vec![],
                has_passkey: true,
                password_revision_date: None,
                fido2_credentials: vec![cred.clone()],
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
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };

        // Create cipher with new FIDO2 credential -> encrypted into RawFido2Credential
        let mut v1 = encrypt_cipher_request(&item, &ring, None).unwrap();
        v1["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw1: RawCipher = serde_json::from_value(v1).unwrap();
        let raw_fido1 = raw1.login.as_ref().unwrap().fido2_credentials.as_ref().unwrap();
        assert_eq!(raw_fido1.len(), 1);
        assert!(raw_fido1[0].key_value.as_deref().unwrap().starts_with("2."));

        // Decrypt recovers all 13 FIDO2 fields
        let dec1 = decrypt_cipher(&raw1, &ring).unwrap().unwrap();
        let dec_login = dec1.login.as_ref().unwrap();
        assert!(dec_login.has_passkey);
        assert_eq!(dec_login.fido2_credentials, vec![cred.clone()]);

        // Normal edit (without fido2_credentials populated) preserves existing_fido2 untouched
        item.name = "Passkey Site Renamed".into();
        item.login.as_mut().unwrap().fido2_credentials.clear();
        item.login.as_mut().unwrap().fido2_credentials_modified = false;
        let mut v2 = encrypt_cipher_request(&item, &ring, Some(&raw1)).unwrap();
        v2["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw2: RawCipher = serde_json::from_value(v2).unwrap();
        assert_eq!(
            raw2.login.as_ref().unwrap().fido2_credentials.as_ref().unwrap()[0].key_value,
            raw_fido1[0].key_value
        );

        // Append second passkey
        let mut cred_b = cred.clone();
        cred_b.credential_id = "cred-456".into();
        cred_b.key_value = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBBBB".into();
        item.login.as_mut().unwrap().fido2_credentials = vec![cred.clone(), cred_b.clone()];
        item.login.as_mut().unwrap().fido2_credentials_modified = false;
        let mut v3 = encrypt_cipher_request(&item, &ring, Some(&raw2)).unwrap();
        v3["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw3: RawCipher = serde_json::from_value(v3).unwrap();
        let dec3 = decrypt_cipher(&raw3, &ring).unwrap().unwrap();
        let ids3: Vec<&str> = dec3
            .login
            .as_ref()
            .unwrap()
            .fido2_credentials
            .iter()
            .map(|c| c.credential_id.as_str())
            .collect();
        assert_eq!(ids3, vec!["cred-123", "cred-456"]);

        // Same-length replacement (credential A -> credential B, count stays 1!)
        // Works even when fido2_credentials_modified is false (detected via credential_id diff)
        item.login.as_mut().unwrap().fido2_credentials = vec![cred_b.clone()];
        item.login.as_mut().unwrap().fido2_credentials_modified = false;
        let mut v4 = encrypt_cipher_request(&item, &ring, Some(&raw1)).unwrap();
        v4["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw4: RawCipher = serde_json::from_value(v4).unwrap();
        let dec4 = decrypt_cipher(&raw4, &ring).unwrap().unwrap();
        let creds4 = &dec4.login.as_ref().unwrap().fido2_credentials;
        assert_eq!(creds4.len(), 1);
        assert_eq!(creds4[0].credential_id, "cred-456");

        // Same-length replacement with fido2_credentials_modified = true
        let mut cred_c = cred.clone();
        cred_c.credential_id = "cred-789".into();
        item.login.as_mut().unwrap().fido2_credentials = vec![cred_c.clone()];
        item.login.as_mut().unwrap().fido2_credentials_modified = true;
        let mut v5 = encrypt_cipher_request(&item, &ring, Some(&raw4)).unwrap();
        v5["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw5: RawCipher = serde_json::from_value(v5).unwrap();
        let dec5 = decrypt_cipher(&raw5, &ring).unwrap().unwrap();
        let creds5 = &dec5.login.as_ref().unwrap().fido2_credentials;
        assert_eq!(creds5.len(), 1);
        assert_eq!(creds5[0].credential_id, "cred-789");

        // Normal note edit (fido2_credentials_modified = false, empty vec) preserves cred-789
        item.notes = "Updated note only".into();
        item.login.as_mut().unwrap().fido2_credentials.clear();
        item.login.as_mut().unwrap().fido2_credentials_modified = false;
        let mut v6 = encrypt_cipher_request(&item, &ring, Some(&raw5)).unwrap();
        v6["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw6: RawCipher = serde_json::from_value(v6).unwrap();
        let dec6 = decrypt_cipher(&raw6, &ring).unwrap().unwrap();
        assert_eq!(dec6.login.as_ref().unwrap().fido2_credentials.len(), 1);
        assert_eq!(
            dec6.login.as_ref().unwrap().fido2_credentials[0].credential_id,
            "cred-789"
        );

        // Explicit deletion (fido2_credentials_modified = true, empty vec) clears passkeys
        item.login.as_mut().unwrap().fido2_credentials.clear();
        item.login.as_mut().unwrap().fido2_credentials_modified = true;
        let mut v7 = encrypt_cipher_request(&item, &ring, Some(&raw6)).unwrap();
        v7["id"] = serde_json::Value::String("cipher-fido2".into());
        let raw7: RawCipher = serde_json::from_value(v7).unwrap();
        assert!(raw7.login.as_ref().unwrap().fido2_credentials.is_none());
        let dec7 = decrypt_cipher(&raw7, &ring).unwrap().unwrap();
        assert!(dec7.login.as_ref().unwrap().fido2_credentials.is_empty());
        assert!(!dec7.login.as_ref().unwrap().has_passkey);
    }

    #[test]
    fn imported_password_history_preserved_on_v1_create() {
        use crate::portability::{export_bitwarden_json, parse_bitwarden_any_json_import_full};

        let ring = test_ring();
        let make_login = |id: &str, name: &str, hist: Vec<(&str, &str)>| VaultItem {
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
                username: "alice@example.com".into(),
                password: "CurrentPassword!".into(),
                totp: String::new(),
                uris: vec!["https://example.com".into()],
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
            password_history: hist
                .into_iter()
                .map(|(p, d)| DecryptedPasswordHistory {
                    password: p.into(),
                    last_used_date: d.into(),
                })
                .collect(),
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };

        let exported_items = vec![
            make_login("src-0", "Zero History", vec![]),
            make_login(
                "src-1",
                "One History",
                vec![("OldPwd#1", "2025-11-01T08:00:00Z")],
            ),
            make_login(
                "src-3",
                "Three History",
                vec![
                    ("PrevPwd#3", "2026-03-01T12:00:00Z"),
                    ("PrevPwd#2", "2026-02-01T12:00:00Z"),
                    ("PrevPwd#1", "2026-01-01T12:00:00Z"),
                ],
            ),
        ];

        let json_str = export_bitwarden_json(&exported_items, &[]);
        let parsed = parse_bitwarden_any_json_import_full(&json_str, None).unwrap();
        assert_eq!(parsed.items.len(), 3);

        for (idx, imported) in parsed.items.iter().enumerate() {
            let mut req = encrypt_cipher_request(imported, &ring, None).unwrap();
            req["id"] = serde_json::Value::String(format!("created-{idx}"));
            let raw: RawCipher = serde_json::from_value(req).unwrap();
            let dec = decrypt_cipher(&raw, &ring).unwrap().unwrap();
            let expected = &exported_items[idx].password_history;
            assert_eq!(dec.password_history.len(), expected.len());
            for (got, exp) in dec.password_history.iter().zip(expected.iter()) {
                assert_eq!(got.password, exp.password);
                assert_eq!(got.last_used_date, exp.last_used_date);
            }
        }
    }

    #[test]
    fn org_cipher_key_resolution_and_encrypt_cipher_request_fail_closed() {
        use crate::crypto::encrypt_bytes;

        let user_key = SymmetricKey::from_bytes(&[0x11u8; 64]).unwrap();
        let org_key = SymmetricKey::from_bytes(&[0x22u8; 64]).unwrap();
        let item_key = SymmetricKey::from_bytes(&[0x33u8; 64]).unwrap();
        let mut org_keys = HashMap::new();
        org_keys.insert("org-1".to_string(), org_key.clone());
        let ring = KeyRing {
            user_key: user_key.clone(),
            org_keys,
        };

        let enc_item_key = encrypt_bytes(&item_key.to_bytes(), &org_key).unwrap();
        let mut item = VaultItem {
            id: "org-cipher-1".into(),
            organization_id: Some("org-1".into()),
            folder_id: None,
            collection_ids: vec!["col-1".into()],
            cipher_type: CipherType::Login,
            name: "Org Secret".into(),
            notes: "org note".into(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: None,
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

        // Raw org cipher with per-cipher key encrypted under org_key
        let existing_raw = RawCipher {
            id: "org-cipher-1".into(),
            organization_id: Some("org-1".into()),
            folder_id: None,
            collection_ids: Some(vec!["col-1".into()]),
            cipher_type: 1,
            name: encrypt_string("Old Name", &item_key).unwrap(),
            notes: None,
            favorite: false,
            reprompt: 0,
            key: Some(enc_item_key.clone()),
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: None,
            password_history: None,
            attachments: None,
            revision_date: None,
            creation_date: None,
            deleted_date: None,
            archived_date: None,
            edit: Some(true),
            view_password: Some(true),
        };

        let resolved = resolve_cipher_key(&existing_raw, &ring).unwrap();
        assert_eq!(resolved.to_bytes(), item_key.to_bytes());

        // Edit encrypts under per-cipher key (not user_key) and preserves wrapped key
        let mut req = encrypt_cipher_request(&item, &ring, Some(&existing_raw)).unwrap();
        req["id"] = serde_json::json!("org-cipher-1");
        let updated_raw: RawCipher = serde_json::from_value(req).unwrap();
        assert_eq!(updated_raw.key.as_deref(), Some(enc_item_key.as_str()));
        assert!(decrypt_string(Some(&updated_raw.name), &user_key).is_err());
        assert_eq!(
            decrypt_string(Some(&updated_raw.name), &item_key).unwrap(),
            "Org Secret"
        );

        // Corrupted per-cipher key MUST fail closed (never fall back to user_key or org_key)
        let mut bad_key_raw = existing_raw.clone();
        bad_key_raw.key = Some("2.corrupted|key|mac".into());
        assert!(resolve_cipher_key(&bad_key_raw, &ring).is_none());
        assert!(encrypt_cipher_request(&item, &ring, Some(&bad_key_raw)).is_err());

        // Missing org_key MUST fail closed (both with existing_raw and with None)
        let empty_ring = KeyRing {
            user_key,
            org_keys: HashMap::new(),
        };
        assert!(resolve_cipher_key(&existing_raw, &empty_ring).is_none());
        assert!(encrypt_cipher_request(&item, &empty_ring, Some(&existing_raw)).is_err());
        assert!(encrypt_cipher_request(&item, &empty_ring, None).is_err());
        item.organization_id = Some("org-missing".into());
        assert!(encrypt_cipher_request(&item, &ring, None).is_err());
    }
}
