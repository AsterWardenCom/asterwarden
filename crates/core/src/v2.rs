//! V2 personal vault adapter. The SDK owns the keys, signature verification and COSE operations.
//! No V2 keys are converted into the V1 KeyRing or exported over IPC.
use crate::{crypto::MasterKey, types::*, vault::VaultError};
use base64::{Engine, engine::general_purpose::STANDARD};
use bitwarden_core::key_management::{KeySlotIds, SignedSecurityState, SymmetricKeySlotId as Slot};
use bitwarden_crypto::{
    CoseSerializable, Decryptable, EncString, KeyStore, OctetStreamBytes, PrimitiveEncryptable,
    SignedPublicKey, SymmetricKeyAlgorithm, generate_versioned_sealable,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

fn invalid() -> VaultError {
    VaultError::Custom("V2 密钥、签名或项目格式验证失败，已停止同步并保留原缓存。".into())
}

// Keep parser failures and upstream debug data out of the IPC error channel.
trait Checked<T> {
    fn checked(self) -> Result<T, VaultError>;
}
impl<T, E> Checked<T> for Result<T, E> {
    fn checked(self) -> Result<T, VaultError> {
        self.map_err(|_| invalid())
    }
}

pub(crate) fn parse_snapshot(mut value: Value) -> Option<SyncResponse> {
    let account_keys: V2AccountKeys =
        serde_json::from_value(value["profile"]["accountKeys"].take()).ok()?;
    let profile: RawProfile = serde_json::from_value(value["profile"].take()).ok()?;
    let mut ids = HashSet::new();
    let mut ciphers = Vec::new();
    let mut org_ciphers = Vec::new();
    for entry in value["ciphers"].as_array_mut()? {
        if entry["viewPassword"] == false {
            continue;
        }
        if !entry["organizationId"].is_null() {
            if let Ok(raw_org) = serde_json::from_value::<RawCipher>(entry.take()) {
                if !raw_org.id.is_empty() && ids.insert(raw_org.id.clone()) {
                    org_ciphers.push(raw_org);
                }
            }
            continue;
        }
        let cipher: V2Cipher = serde_json::from_value(entry.take()).ok()?;
        if cipher.id.is_empty() || !ids.insert(cipher.id.clone()) {
            return None;
        }
        ciphers.push(cipher);
    }
    let sends: Vec<RawSend> = serde_json::from_value(value["sends"].take()).unwrap_or_default();
    let collections: Vec<RawCollection> =
        serde_json::from_value(value["collections"].take()).unwrap_or_default();
    Some(SyncResponse {
        profile,
        v2: Some(Box::new(V2Snapshot {
            account_keys,
            ciphers,
            user_key_id: None,
        })),
        folders: serde_json::from_value(value["folders"].take()).ok()?,
        ciphers: org_ciphers,
        sends,
        collections,
    })
}

pub(crate) fn bind_login(
    sync: &mut SyncResponse,
    token: &crate::api::TokenSuccess,
    email: &str,
    kdf: &KdfConfig,
) -> Result<(), VaultError> {
    let data = sync.v2.as_mut().ok_or_else(invalid)?;
    let opts = token.decryption_options.as_ref().ok_or_else(invalid)?;
    let unlock = &opts["masterPasswordUnlock"];
    let params = &unlock["kdf"];
    if sync.profile.email.trim().to_lowercase() != email
        || sync.profile.id.is_empty()
        || unlock["salt"]
            .as_str()
            .map(|s| s.trim().to_lowercase())
            .as_deref()
            != Some(email)
        || params["kdfType"] != kdf.kdf
        || params["iterations"] != kdf.kdf_iterations
        || (kdf.kdf == 1
            && (params["memory"] != kdf.kdf_memory.unwrap_or(64)
                || params["parallelism"] != kdf.kdf_parallelism.unwrap_or(4)))
        || kdf.kdf > 1
        || token
            .key
            .as_ref()
            .is_some_and(|key| key != &sync.profile.key)
        || unlock["masterKeyWrappedUserKey"] != sync.profile.key
    {
        return Err(invalid());
    }
    for id in [&opts["userKeyId"], &unlock["containedKeyId"]] {
        if !id.is_null() {
            let id = id.as_str().ok_or_else(invalid)?;
            if data.user_key_id.as_deref().is_some_and(|prev| prev != id) {
                return Err(invalid());
            }
            data.user_key_id = Some(id.to_owned());
        }
    }
    Ok(())
}

fn cose(s: &str) -> Result<EncString, VaultError> {
    if !s.starts_with("7.") {
        return Err(invalid());
    }
    EncString::parse_strict(s).checked()
}

struct CachedCipherEntry {
    revision_date: Option<String>,
    digest: [u8; 32],
    item: Option<VaultItem>,
}

impl Drop for CachedCipherEntry {
    fn drop(&mut self) {
        if let Some(item) = &mut self.item {
            item.zeroize_secrets();
        }
    }
}

#[derive(Default)]
struct CipherCache {
    entries: HashMap<String, CachedCipherEntry>,
    #[cfg(test)]
    hits: usize,
    #[cfg(test)]
    misses: usize,
}

fn cipher_cache_digest(raw: &V2Cipher) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let feed_str = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    let feed_opt = |h: &mut Sha256, opt: Option<&str>| match opt {
        Some(s) => {
            h.update([1u8]);
            feed_str(h, s);
        }
        None => h.update([0u8]),
    };
    feed_str(&mut hasher, &raw.key);
    feed_str(&mut hasher, &raw.data);
    hasher.update([raw.cipher_type, u8::from(raw.favorite), raw.reprompt]);
    feed_opt(&mut hasher, raw.folder_id.as_deref());
    feed_opt(&mut hasher, raw.creation_date.as_deref());
    feed_opt(&mut hasher, raw.revision_date.as_deref());
    feed_opt(&mut hasher, raw.deleted_date.as_deref());
    feed_opt(&mut hasher, raw.archived_date.as_deref());
    match &raw.attachments {
        Some(v) => {
            hasher.update([1u8]);
            let serialized = v.to_string();
            feed_str(&mut hasher, &serialized);
        }
        None => hasher.update([0u8]),
    }
    hasher.finalize().into()
}

pub(crate) struct Session {
    store: KeyStore<KeySlotIds>,
    cipher_cache: Mutex<CipherCache>,
}

fn pad_cose_key_bytes(raw: &[u8]) -> Result<Vec<u8>, VaultError> {
    const MIN_COSE_LEGACY_LEN: usize = 65;
    let pad_len = MIN_COSE_LEGACY_LEN.saturating_sub(raw.len()).max(1);
    if pad_len > 255 {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(raw.len() + pad_len);
    out.extend_from_slice(raw);
    out.resize(raw.len() + pad_len, pad_len as u8);
    Ok(out)
}

fn unpad_cose_key_bytes(padded: &[u8]) -> Result<&[u8], VaultError> {
    let pad_len = *padded.last().ok_or_else(invalid)? as usize;
    if pad_len == 0 || pad_len > padded.len() {
        return Err(invalid());
    }
    let split = padded.len() - pad_len;
    if !padded[split..].iter().all(|&b| b as usize == pad_len) {
        return Err(invalid());
    }
    Ok(&padded[..split])
}

impl Session {
    pub(crate) fn from_cache(
        rec: &crate::db::StoredAccountRecord,
        master: &MasterKey,
    ) -> Result<Self, VaultError> {
        let profile = &rec.encrypted_sync.profile;
        if rec.protected_user_key.is_empty()
            || profile.key != rec.protected_user_key
            || profile.id != rec.account.user_id
            || profile.email.trim().to_lowercase() != rec.account.email
            || crate::db::account_id_for(&rec.account.email, &rec.account.server) != rec.id
        {
            return Err(invalid());
        }
        Self::open(&rec.encrypted_sync, master)
    }

    pub(crate) fn open(sync: &SyncResponse, master: &MasterKey) -> Result<Self, VaultError> {
        let mk = bitwarden_crypto::MasterKey::try_from(master.0.to_vec()).checked()?;
        let wrapped = EncString::parse_strict(&sync.profile.key).checked()?;
        if !sync.profile.key.starts_with("2.") {
            return Err(invalid());
        }
        let user = mk
            .decrypt_user_key(wrapped)
            .map_err(|_| VaultError::WrongMasterPassword)?;
        let store = KeyStore::<KeySlotIds>::default();
        {
            let mut ctx = store.context_mut();
            let local = ctx.add_local_symmetric_key(user);
            ctx.persist_symmetric_key(local, Slot::User).checked()?;
        }
        let session = Self {
            store,
            cipher_cache: Mutex::new(CipherCache::default()),
        };
        session.verify(sync)?;
        Ok(session)
    }

    pub(crate) fn from_cache_cose_key(
        rec: &crate::db::StoredAccountRecord,
        cose_bytes: &[u8],
    ) -> Result<Self, VaultError> {
        let profile = &rec.encrypted_sync.profile;
        if rec.protected_user_key.is_empty()
            || profile.key != rec.protected_user_key
            || profile.id != rec.account.user_id
            || profile.email.trim().to_lowercase() != rec.account.email
            || crate::db::account_id_for(&rec.account.email, &rec.account.server) != rec.id
        {
            return Err(invalid());
        }
        use zeroize::Zeroizing;
        let user = {
            let padded_try = pad_cose_key_bytes(cose_bytes).ok().and_then(|padded| {
                let padded = Zeroizing::new(padded);
                let b64 = Zeroizing::new(STANDARD.encode(&*padded));
                bitwarden_crypto::SymmetricCryptoKey::try_from(b64.as_str().to_owned()).ok()
            });
            match padded_try {
                Some(k) => k,
                None => {
                    let b64 = Zeroizing::new(STANDARD.encode(cose_bytes));
                    bitwarden_crypto::SymmetricCryptoKey::try_from(b64.as_str().to_owned())
                        .map_err(|_| VaultError::Custom("无效的 V2 会话密钥".into()))?
                }
            }
        };
        let store = KeyStore::<KeySlotIds>::default();
        {
            let mut ctx = store.context_mut();
            let local = ctx.add_local_symmetric_key(user);
            ctx.persist_symmetric_key(local, Slot::User).checked()?;
        }
        let session = Self {
            store,
            cipher_cache: Mutex::new(CipherCache::default()),
        };
        session.verify(&rec.encrypted_sync)?;
        Ok(session)
    }

    pub(crate) fn export_user_key_cose(&self) -> Result<Vec<u8>, VaultError> {
        use zeroize::Zeroizing;
        let ctx = self.store.context();
        #[allow(deprecated)]
        let key = ctx.dangerous_get_symmetric_key(Slot::User).checked()?;
        let b64 = Zeroizing::new(key.to_base64().to_string());
        let decoded = Zeroizing::new(STANDARD.decode(b64.as_bytes()).map_err(|_| invalid())?);
        let raw = unpad_cose_key_bytes(&decoded)?.to_vec();
        Ok(raw)
    }

    #[cfg(test)]
    pub(crate) fn cache_stats(&self) -> (usize, usize, usize) {
        let cache = self
            .cipher_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (cache.hits, cache.misses, cache.entries.len())
    }

    pub(crate) fn verify(&self, sync: &SyncResponse) -> Result<(), VaultError> {
        let data = sync.v2.as_ref().ok_or_else(invalid)?;
        let keys = &data.account_keys;
        let pair = &keys.public_key_encryption_key_pair;
        let signature = &keys.signature_key_pair;
        let mut ctx = self.store.context();
        let id = ctx.get_symmetric_key_id(Slot::User).ok_or_else(invalid)?;
        if ctx.get_symmetric_key_algorithm(Slot::User).checked()?
            != SymmetricKeyAlgorithm::XAes256Gcm
            || data
                .user_key_id
                .as_ref()
                .is_some_and(|v| *v != id.to_string())
            || sync
                .profile
                .private_key
                .as_ref()
                .is_some_and(|v| v != &pair.wrapped_private_key)
            || keys.security_state.security_version != 2
        {
            return Err(invalid());
        }
        let private = ctx
            .unwrap_private_key(Slot::User, &cose(&pair.wrapped_private_key)?)
            .checked()?;
        let signing = ctx
            .unwrap_signing_key(Slot::User, &cose(&signature.wrapped_signing_key)?)
            .checked()?;
        let verifier = ctx.get_verifying_key(signing).checked()?;
        let public = ctx.get_public_key(private).checked()?;
        let signed: SignedPublicKey = pair.signed_public_key.parse().checked()?;
        let state: SignedSecurityState = keys.security_state.security_state.parse().checked()?;
        if signed.verify_and_unwrap(&verifier).checked()? != public
            || state.verify_and_unwrap(&verifier).checked()?.version() != 2
            || STANDARD.encode(public.to_der().checked()?.as_ref()) != pair.public_key
            || STANDARD.encode(verifier.to_cose().as_ref()) != signature.verifying_key
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(crate) fn approve_auth_request(&self, public_key_b64: &str) -> Result<String, VaultError> {
        let pub_der = STANDARD
            .decode(public_key_b64.trim())
            .map_err(|_| VaultError::Custom("无效的请求端公钥".into()))?;
        let spki = bitwarden_crypto::SpkiPublicKeyBytes::from(pub_der);
        let public_key = bitwarden_crypto::PublicKey::from_der(&spki)
            .map_err(|_| VaultError::Custom("解析请求端公钥失败".into()))?;
        let ctx = self.store.context();
        #[allow(deprecated)]
        let key = ctx.dangerous_get_symmetric_key(Slot::User).checked()?;
        #[allow(deprecated)]
        let encapsulated =
            bitwarden_crypto::UnsignedSharedKey::encapsulate_key_unsigned(key, &public_key)
                .checked()?;
        Ok(encapsulated.to_string())
    }

    pub(crate) fn wrap_send_seed(&self, seed: &[u8]) -> Result<String, VaultError> {
        let enc: EncString = OctetStreamBytes::from(seed.to_vec())
            .encrypt(&mut self.store.context(), Slot::User)
            .checked()?;
        Ok(enc.to_string())
    }

    pub(crate) fn unwrap_send_seed(&self, enc: &str) -> Result<Vec<u8>, VaultError> {
        cose(enc)?
            .decrypt(&mut self.store.context(), Slot::User)
            .checked()
    }

    pub(crate) fn unwrap_org_keys(
        &self,
        sync: &SyncResponse,
    ) -> std::collections::HashMap<String, crate::crypto::SymmetricKey> {
        use zeroize::Zeroizing;
        let mut org_keys = std::collections::HashMap::new();
        let Some(data) = sync.v2.as_ref() else {
            return org_keys;
        };
        let Some(orgs) = sync.profile.organizations.as_ref() else {
            return org_keys;
        };
        if orgs.is_empty() {
            return org_keys;
        }
        let wrapped_priv = &data
            .account_keys
            .public_key_encryption_key_pair
            .wrapped_private_key;
        let Ok(enc_priv) = cose(wrapped_priv) else {
            return org_keys;
        };
        let Ok(pkcs8_raw): Result<Vec<u8>, _> =
            enc_priv.decrypt(&mut self.store.context(), Slot::User)
        else {
            return org_keys;
        };
        let pkcs8 = Zeroizing::new(pkcs8_raw);
        for org in orgs {
            if !org.enabled {
                continue;
            }
            if let Some(enc_org_key) = &org.key {
                if let Ok(raw_org_vec) = crate::crypto::rsa_decrypt(enc_org_key, &pkcs8) {
                    let raw_org = Zeroizing::new(raw_org_vec);
                    if let Ok(sk) = crate::crypto::SymmetricKey::from_bytes(&raw_org) {
                        org_keys.insert(org.id.clone(), sk);
                    }
                }
            }
        }
        org_keys
    }

    pub(crate) fn decrypt_send(&self, raw: &RawSend, web_base: &str) -> Result<VaultSend, VaultError> {
        use zeroize::Zeroizing;
        let seed = Zeroizing::new(self.unwrap_send_seed(&raw.key)?);
        crate::send::decrypt_send_with_seed(raw, &seed, web_base).map_err(VaultError::from)
    }

    pub(crate) fn encrypt_attachment(
        &self,
        raw: &V2Cipher,
        file_name: &str,
        file_bytes: &[u8],
    ) -> Result<(String, String, Vec<u8>), VaultError> {
        let mut ctx = self.store.context();
        let cipher_slot = ctx
            .unwrap_symmetric_key(Slot::User, &cose(&raw.key)?)
            .checked()?;
        let att_slot = ctx.generate_symmetric_key();
        let enc_att_key = ctx
            .wrap_symmetric_key(cipher_slot, att_slot)
            .checked()?
            .to_string();
        let enc_file_name = file_name
            .encrypt(&mut ctx, cipher_slot)
            .checked()?
            .to_string();
        let enc_contents: EncString = OctetStreamBytes::from(file_bytes.to_vec())
            .encrypt(&mut ctx, att_slot)
            .checked()?;
        let enc_blob = enc_contents.to_buffer().checked()?;
        Ok((enc_file_name, enc_att_key, enc_blob))
    }

    pub(crate) fn decrypt_attachment(
        &self,
        raw: &V2Cipher,
        enc_file_name: Option<&str>,
        enc_att_key: Option<&str>,
        enc_blob: &[u8],
    ) -> Result<(String, Vec<u8>), VaultError> {
        let mut ctx = self.store.context();
        let cipher_slot = ctx
            .unwrap_symmetric_key(Slot::User, &cose(&raw.key)?)
            .checked()?;
        let file_name = enc_file_name
            .filter(|s| !s.is_empty())
            .and_then(|s| EncString::parse_strict(s).ok())
            .and_then(|e| e.decrypt(&mut ctx, cipher_slot).ok())
            .unwrap_or_else(|| "attachment.bin".into());
        let content_slot = match enc_att_key.filter(|k| !k.is_empty()) {
            Some(k) => {
                let wrapped = EncString::parse_strict(k).checked()?;
                ctx.unwrap_symmetric_key(cipher_slot, &wrapped).checked()?
            }
            None => cipher_slot,
        };
        let enc_contents = EncString::from_buffer(enc_blob).checked()?;
        let plain_bytes: Vec<u8> = enc_contents.decrypt(&mut ctx, content_slot).checked()?;
        Ok((file_name, plain_bytes))
    }

    // Each temporary key slot lives for one item only. Publish nothing on partial failure.
    pub(crate) fn read(&self, sync: &SyncResponse, web_base: &str) -> Result<View, VaultError> {
        let data = sync.v2.as_ref().ok_or_else(invalid)?;
        let mut view = View::default();
        for folder in &sync.folders {
            let name: String = cose(&folder.name)?
                .decrypt(&mut self.store.context(), Slot::User)
                .checked()?;
            view.folders.push(VaultFolder {
                id: folder.id.clone(),
                name,
            });
        }
        let mut seen_ids = HashSet::with_capacity(data.ciphers.len());
        let mut newly_decrypted: Vec<(String, CachedCipherEntry)> = Vec::new();
        for raw in &data.ciphers {
            let digest = cipher_cache_digest(raw);
            let cached = {
                #[allow(unused_mut)]
                let mut cache = self
                    .cipher_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = cache.entries.get(&raw.id) {
                    if entry.revision_date == raw.revision_date && entry.digest == digest {
                        let cloned = entry.item.clone();
                        #[cfg(test)]
                        {
                            cache.hits += 1;
                        }
                        Some(cloned)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let item = if let Some(hit) = cached {
                hit
            } else {
                let mut ctx = self.store.context();
                let slot = ctx
                    .unwrap_symmetric_key(Slot::User, &cose(&raw.key)?)
                    .checked()?;
                let content = open_content(raw, slot, &mut ctx)?;
                let item = content.to_item(raw, slot, &mut ctx)?;
                newly_decrypted.push((
                    raw.id.clone(),
                    CachedCipherEntry {
                        revision_date: raw.revision_date.clone(),
                        digest,
                        item: item.clone(),
                    },
                ));
                item
            };
            seen_ids.insert(raw.id.clone());
            let Some(item) = item else {
                continue;
            };
            if item.deleted_date.is_some() {
                view.trash.push(item);
            } else {
                view.items.push(item);
            }
        }
        {
            let mut cache = self
                .cipher_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            #[cfg(test)]
            {
                cache.misses += newly_decrypted.len();
            }
            for (id, entry) in newly_decrypted {
                cache.entries.insert(id, entry);
            }
            cache.entries.retain(|id, _| seen_ids.contains(id));
        }
        for raw_send in &sync.sends {
            match self.decrypt_send(raw_send, web_base) {
                Ok(send) => view.sends.push(send),
                Err(_) => {
                    view.skipped_sends += 1;
                    view.decrypt_warnings
                        .push(format!("Failed to decrypt send (id={})", raw_send.id));
                }
            }
        }
        let org_keys = self.unwrap_org_keys(sync);
        if let Some(orgs) = &sync.profile.organizations {
            for org in orgs {
                if org.enabled && org_keys.contains_key(&org.id) {
                    view.organizations.push(VaultOrganization {
                        id: org.id.clone(),
                        name: org.name.clone(),
                    });
                }
            }
        }
        for col in &sync.collections {
            if let Some(org_key) = org_keys.get(&col.organization_id) {
                match crate::crypto::decrypt_string(Some(&col.name), org_key) {
                    Ok(name) => view.collections.push(VaultCollection {
                        id: col.id.clone(),
                        organization_id: col.organization_id.clone(),
                        name,
                    }),
                    Err(_) => {
                        view.skipped_collections += 1;
                        view.decrypt_warnings
                            .push(format!("Failed to decrypt collection (id={})", col.id));
                    }
                }
            } else {
                view.skipped_collections += 1;
                view.decrypt_warnings.push(format!(
                    "Missing organization key for collection (id={})",
                    col.id
                ));
            }
        }
        if !sync.ciphers.is_empty() {
            let ring = crate::mapper::KeyRing {
                user_key: crate::crypto::SymmetricKey::generate(),
                org_keys,
            };
            for raw_org in &sync.ciphers {
                match crate::mapper::decrypt_cipher(raw_org, &ring) {
                    Ok(Some(item)) => {
                        if item.deleted_date.is_some() {
                            view.trash.push(item);
                        } else {
                            view.items.push(item);
                        }
                    }
                    Ok(None) | Err(_) => {
                        view.skipped_ciphers += 1;
                        view.decrypt_warnings.push(format!(
                            "Failed to decrypt organization cipher (id={})",
                            raw_org.id
                        ));
                    }
                }
            }
        }
        Ok(view)
    }
}

fn open_content(raw:&V2Cipher,slot:Slot,ctx:&mut bitwarden_crypto::KeyStoreContext<KeySlotIds>)->Result<Content,VaultError>{
            let sealed: Sealed = serde_json::from_str(&raw.data).checked()?;
            if sealed.format_version != 1 {
                return Err(invalid());
            }
            // Web 2026.11 uses an AES-CBC-HMAC item key even under a V2 user key.
            // Only the inner CEK wrapper may be type 2. SDK verifies the key/algorithm pair.
            let cek = EncString::parse_strict(&sealed.wrapped_cek).checked()?;
            if !matches!(
                &cek,
                EncString::Aes256Cbc_HmacSha256_B64 { .. } | EncString::Cose_Encrypt0_B64 { .. }
            ) {
                return Err(invalid());
            }
            let Blob::Content(content) = sealed
                .envelope
                .unseal_with_wrapping_key(&slot, &cek, ctx)
                .checked()?;
    Ok(content)
}

#[derive(Default)]
pub(crate) struct View {
    pub items: Vec<VaultItem>,
    pub trash: Vec<VaultItem>,
    pub folders: Vec<VaultFolder>,
    pub sends: Vec<VaultSend>,
    pub organizations: Vec<VaultOrganization>,
    pub collections: Vec<VaultCollection>,
    pub skipped_ciphers: usize,
    pub skipped_collections: usize,
    pub skipped_sends: usize,
    pub decrypt_warnings: Vec<String>,
}

#[derive(Deserialize)]
struct Sealed {
    format_version: u8,
    wrapped_cek: String,
    envelope: DataEnvelope,
}

// Preserve additional members of the authenticated blob on edits, including history.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
struct Content {
    name: String,
    notes: Option<String>,
    type_data: Value,
    #[serde(default)]
    fields: Vec<Value>,
    #[serde(flatten)]
    extra: serde_json::Map<String,Value>,
}
impl SealableData for Content {}
generate_versioned_sealable!(Blob, DataEnvelopeNamespace::VaultItem, [Content => "1"]);

fn details<T: Default+Serialize+serde::de::DeserializeOwned>(value:&Value)->Result<T,VaultError>{
    let mut blank=serde_json::to_value(T::default()).checked()?;
    for (name,v) in blank.as_object_mut().ok_or_else(invalid)? {
        if !value[name].is_null(){*v=value[name].clone();}
    }
    serde_json::from_value(blank).checked()
}

#[cfg(feature="v2-create")]
mod changes;
#[cfg(feature="v2-create")]
pub use changes::ProjectChange;
#[cfg(feature="v2-create")]
pub(crate) use changes::Plan;

impl Content {
    fn to_item(
        self,
        raw: &V2Cipher,
        slot: Slot,
        ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
    ) -> Result<Option<VaultItem>, VaultError> {
        let ty = self.type_data["type"].as_str().ok_or_else(invalid)?;
        let cipher_type = match (ty, raw.cipher_type) {
            ("login", 1) => CipherType::Login,
            ("secureNote", 2) => CipherType::SecureNote,
            ("card", 3) => CipherType::Card,
            ("identity", 4) => CipherType::Identity,
            ("sshKey", 5) => CipherType::SshKey,
            (_, 1..=5) | ("login" | "secureNote" | "card" | "identity" | "sshKey", _) => return Err(invalid()),
            _ => return Ok(None),
        };
        let login = if ty == "login" {
            let data = &self.type_data;
            let uri_items: Vec<_> = data["uris"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|u| {
                    Some(DecryptedUri {
                        uri: u["uri"].as_str()?.to_owned(),
                        match_type: u["match"].as_u64().and_then(|v| v.try_into().ok()),
                    })
                })
                .collect();
            let fido2_credentials: Vec<DecryptedFido2Credential> = data["fido2Credentials"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|c| DecryptedFido2Credential {
                    credential_id: c["credentialId"].as_str().unwrap_or_default().into(),
                    key_type: c["keyType"].as_str().unwrap_or_default().into(),
                    key_algorithm: c["keyAlgorithm"].as_str().unwrap_or_default().into(),
                    key_curve: c["keyCurve"].as_str().unwrap_or_default().into(),
                    key_value: c["keyValue"].as_str().unwrap_or_default().into(),
                    rp_id: c["rpId"].as_str().unwrap_or_default().into(),
                    user_handle: c["userHandle"].as_str().unwrap_or_default().into(),
                    user_name: c["userName"].as_str().unwrap_or_default().into(),
                    counter: c["counter"].as_str().unwrap_or_default().into(),
                    rp_name: c["rpName"].as_str().unwrap_or_default().into(),
                    user_display_name: c["userDisplayName"].as_str().unwrap_or_default().into(),
                    discoverable: c["discoverable"].as_str().unwrap_or_default().into(),
                    creation_date: c["creationDate"].as_str().unwrap_or_default().into(),
                })
                .collect();
            Some(DecryptedLogin {
                username: data["username"].as_str().unwrap_or_default().into(),
                password: data["password"].as_str().unwrap_or_default().into(),
                totp: data["totp"].as_str().unwrap_or_default().into(),
                uris: uri_items.iter().map(|u| u.uri.clone()).collect(),
                uri_items,
                password_revision_date: data["passwordRevisionDate"].as_str().map(String::from),
                has_passkey: !fido2_credentials.is_empty(),
                fido2_credentials,
                fido2_credentials_modified: false,
            })
        } else {
            None
        };
        let fields = self
            .fields
            .iter()
            .map(|f| {
                let field_type = u8::try_from(f["type"].as_u64().ok_or_else(invalid)?).checked()?;
                Ok(DecryptedField {
                    name: f["name"].as_str().unwrap_or_default().into(),
                    value: f["value"].as_str().unwrap_or_default().into(),
                    field_type,
                    hidden: field_type == 1,
                    linked_id: f["linkedId"].as_u64().and_then(|v| v.try_into().ok()),
                })
            })
            .collect::<Result<Vec<_>, VaultError>>()?;
        Ok(Some(VaultItem {
            id: raw.id.clone(),
            name: self.name,
            notes: self.notes.unwrap_or_default(),
            cipher_type,
            favorite: raw.favorite,
            reprompt: raw.reprompt != 0,
            folder_id: raw.folder_id.clone(),
            creation_date: raw.creation_date.clone(),
            revision_date: raw.revision_date.clone(),
            deleted_date: raw.deleted_date.clone(),
            archived_date: raw.archived_date.clone(),
            local_version: None,
            login,
            fields,
            identity: (ty=="identity").then(||details(&self.type_data)).transpose()?,
            card: (ty=="card").then(||details(&self.type_data)).transpose()?,
            ssh_key: (ty=="sshKey").then(|| -> Result<_,VaultError> {
                Ok(DecryptedSshKey {
                    private_key:self.type_data["privateKey"].as_str().ok_or_else(invalid)?.into(),
                    public_key:self.type_data["publicKey"].as_str().ok_or_else(invalid)?.into(),
                    key_fingerprint:self.type_data["fingerprint"].as_str().ok_or_else(invalid)?.into(),
                })
            }).transpose()?,
            organization_id: None,
            collection_ids: vec![],
            attachments: decrypt_v2_attachments(raw, slot, ctx),
            password_history: self.extra.get("passwordHistory").filter(|v|!v.is_null())
                .map(|v|serde_json::from_value(v.clone()).checked()).transpose()?.unwrap_or_default(),
        }))
    }
}

fn decrypt_v2_attachments(
    raw: &V2Cipher,
    slot: Slot,
    ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
) -> Vec<DecryptedAttachment> {
    let Some(arr) = raw.attachments.as_ref().and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(id) = entry.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        let file_name = entry
            .get("fileName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .and_then(|enc_name| EncString::parse_strict(enc_name).ok())
            .and_then(|enc| enc.decrypt(ctx, slot).ok())
            .unwrap_or_else(|| "附件".into());
        let size_name = entry
            .get("sizeName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let size_bytes = entry.get("size").and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        });
        let has_key = entry
            .get("key")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        out.push(DecryptedAttachment {
            id: id.to_owned(),
            file_name,
            size_name,
            size_bytes,
            has_key,
        });
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::api::BitwardenClient;
    use bitwarden_core::key_management::{
        MasterPasswordUnlockData, account_cryptographic_state::WrappedAccountCryptographicState,
    };
    use bitwarden_crypto::Kdf;
    use serde_json::json;

    pub(crate) const EMAIL: &str = "sdk-fixture@example.invalid";
    pub(crate) const PASSWORD: &str = "only-for-synthetic-offline-fixture";

    // Generate all keys, signatures, wrapped item keys and encrypted envelopes with the
    // official SDK. No server, user data, precomputed private keys or fixture files.
    pub(crate) fn fixture() -> (Value, Value) {
        let store = KeyStore::<KeySlotIds>::default();
        let mut ctx = store.context_mut();
        let (user, state) = WrappedAccountCryptographicState::make(&mut ctx).unwrap();
        let keys = state.to_wrapped_request_model(&user, &mut ctx).unwrap();
        let kdf = Kdf::PBKDF2 {
            iterations: 5000.try_into().unwrap(),
        };
        let unlock = MasterPasswordUnlockData::derive(PASSWORD, &kdf, EMAIL, user, &ctx).unwrap();
        let protected = unlock.master_key_wrapped_user_key.to_string();
        let cipher = ctx.generate_symmetric_key();
        let key = ctx.wrap_symmetric_key(user, cipher).unwrap();
        let content = Content {
            name: "synthetic-item".into(),
            notes: None,
            type_data: json!({"type":"login","username":"synthetic-name","password":"synthetic-secret",
                "uris":[{"uri":"https://example.invalid","match":3}]}),
            fields: vec![],
            extra: Default::default(),
        };
        let (envelope, cek) =
            DataEnvelope::seal_with_wrapping_key(Blob::Content(content), &cipher, &mut ctx)
                .unwrap();
        let data = json!({"format_version":1,"wrapped_cek":cek,"envelope":envelope}).to_string();
        let snapshot = json!({
            "profile":{"id":"test-v2","email":EMAIL,"key":protected,
                "privateKey":keys.public_key_encryption_key_pair.wrapped_private_key,"accountKeys":keys},
            "folders":[], "ciphers":[{"id":"test-item","type":1,"key":key,"data":data,
                "favorite":false,"reprompt":0,"name":null}]
        });
        let token = json!({"Key":protected,"access_token":"fake","expires_in":3600,
            "UserDecryptionOptions":{"userKeyId":unlock.contained_key_id,
                "masterPasswordUnlock":{"salt":EMAIL,"kdf":{"kdfType":0,"iterations":5000},
                    "masterKeyWrappedUserKey":protected,"containedKeyId":unlock.contained_key_id}}});
        (token, snapshot)
    }

    #[test]
    fn official_sdk_signed_account_and_envelope_round_trip() {
        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        assert!(BitwardenClient::decode_snapshot(wire.clone(), false).is_err());
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();
        let encoded = serde_json::to_string(&sync).unwrap();
        assert!(!encoded.contains("synthetic-"));
        let sync: SyncResponse = serde_json::from_str(&encoded).unwrap();
        let session = Session::open(&sync, &master).unwrap();
        let view = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert_eq!(
            view.items[0].login.as_ref().unwrap().password,
            "synthetic-secret"
        );
        assert!(Session::open(&sync, &MasterKey([0; 32])).is_err());
        for mutate in [
            (|v: &mut V2Snapshot| v.user_key_id = Some("wrong-id".into())) as fn(&mut V2Snapshot),
            |v| v.account_keys.security_state.security_version = 1,
            |v| v.account_keys.security_state.security_state.truncate(12),
            |v| v.account_keys.signature_key_pair.verifying_key.truncate(12),
            |v| {
                v.account_keys
                    .public_key_encryption_key_pair
                    .signed_public_key
                    .truncate(12)
            },
            |v| {
                v.account_keys
                    .public_key_encryption_key_pair
                    .public_key
                    .truncate(12)
            },
        ] {
            let mut bad = sync.clone();
            mutate(bad.v2.as_mut().unwrap());
            assert!(session.verify(&bad).is_err());
        }
        let mut corrupt = sync;
        corrupt.v2.as_mut().unwrap().ciphers[0].data.truncate(50);
        assert!(session.read(&corrupt, "https://vault.bitwarden.com").is_err());
    }

    #[test]
    fn partial_decrypt_tracks_corrupted_org_cipher_without_leaking_secrets() {
        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();
        sync.ciphers.push(RawCipher {
            id: "org-corrupt-001".into(),
            organization_id: Some("org-missing-key".into()),
            folder_id: None,
            collection_ids: None,
            cipher_type: 1,
            name: "2.corrupt-iv|corrupt-ct|corrupt-mac".into(),
            notes: None,
            favorite: false,
            reprompt: 0,
            key: None,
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
        });
        let session = Session::open(&sync, &master).unwrap();
        let view = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert_eq!(view.skipped_ciphers, 1);
        assert_eq!(view.skipped_collections, 0);
        assert_eq!(view.skipped_sends, 0);
        assert_eq!(view.decrypt_warnings.len(), 1);
        assert!(view.decrypt_warnings[0].contains("org-corrupt-001"));
        assert!(!view.decrypt_warnings[0].contains("corrupt-ct"));
    }

    #[test]
    fn cipher_decrypt_cache_hits_invalidates_and_isolates_sessions() {
        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();

        let session = Session::open(&sync, &master).unwrap();
        assert_eq!(session.cache_stats(), (0, 0, 0));

        // 1. First read populates the cache (1 miss, 0 hits).
        let view1 = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert_eq!(view1.items.len(), 1);
        assert_eq!(view1.items[0].name, "synthetic-item");
        assert_eq!(session.cache_stats(), (0, 1, 1));

        // 2. Second read of the exact same sync hits the cache without re-decrypting.
        let view2 = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert_eq!(view2.items.len(), 1);
        assert_eq!(view2.items[0].name, "synthetic-item");
        assert_eq!(
            view2.items[0].login.as_ref().unwrap().password,
            "synthetic-secret"
        );
        assert_eq!(session.cache_stats(), (1, 1, 1));

        // 3. Modifying revision_date invalidates the cached entry and triggers re-decryption.
        let mut rev_changed = sync.clone();
        rev_changed.v2.as_mut().unwrap().ciphers[0].revision_date =
            Some("2026-12-28T00:00:00Z".into());
        let view3 = session
            .read(&rev_changed, "https://vault.bitwarden.com")
            .unwrap();
        assert_eq!(
            view3.items[0].revision_date.as_deref(),
            Some("2026-12-28T00:00:00Z")
        );
        assert_eq!(session.cache_stats(), (1, 2, 1));

        // 4. Modifying cipher data invalidates the cache (corrupted ciphertext must fail, not return stale cache).
        let mut data_changed = rev_changed.clone();
        data_changed.v2.as_mut().unwrap().ciphers[0]
            .data
            .truncate(40);
        assert!(
            session
                .read(&data_changed, "https://vault.bitwarden.com")
                .is_err()
        );
        // Failed read must not mutate the previously committed cache entry.
        assert_eq!(session.cache_stats(), (1, 2, 1));

        // 5. Removing a cipher prunes stale IDs from the cache.
        let mut empty_sync = rev_changed.clone();
        empty_sync.v2.as_mut().unwrap().ciphers.clear();
        let view_empty = session
            .read(&empty_sync, "https://vault.bitwarden.com")
            .unwrap();
        assert!(view_empty.items.is_empty());
        assert_eq!(session.cache_stats(), (1, 2, 0));

        // 6. Opening a fresh Session starts with a completely empty cache (no cross-session leakage).
        let fresh_session = Session::open(&sync, &master).unwrap();
        assert_eq!(fresh_session.cache_stats(), (0, 0, 0));
        let view_fresh = fresh_session
            .read(&sync, "https://vault.bitwarden.com")
            .unwrap();
        assert_eq!(view_fresh.items.len(), 1);
        assert_eq!(fresh_session.cache_stats(), (0, 1, 1));
    }

    #[test]
    fn v2_attachment_encrypt_decrypt_roundtrip() {
        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();

        let session = Session::open(&sync, &master).unwrap();
        // Prime cipher cache before adding attachment so we also verify digest invalidation.
        let view_before = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert!(view_before.items[0].attachments.is_empty());

        // Realistic Java KeyStore (.jks) binary header + arbitrary binary payload
        let mut jks_payload = vec![0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02];
        jks_payload.extend((0u8..=255).cycle().take(2048));
        let orig_name = "release-signing-keystore.jks";

        let raw_cipher = sync.v2.as_ref().unwrap().ciphers[0].clone();
        let (enc_name, enc_key, enc_blob) = session
            .encrypt_attachment(&raw_cipher, orig_name, &jks_payload)
            .unwrap();
        assert_ne!(enc_name, orig_name);
        assert!(!enc_key.is_empty());
        assert!(!enc_blob.is_empty());

        // Round-trip via EncString::from_buffer / decrypt_attachment
        let (dec_name, dec_bytes) = session
            .decrypt_attachment(&raw_cipher, Some(&enc_name), Some(&enc_key), &enc_blob)
            .unwrap();
        assert_eq!(dec_name, orig_name);
        assert_eq!(dec_bytes, jks_payload);

        // Attach metadata to V2Cipher and verify Session::read invalidates cache and decrypts attachments
        sync.v2.as_mut().unwrap().ciphers[0].attachments = Some(json!([
            {
                "id": "att-jks-001",
                "fileName": enc_name,
                "size": enc_blob.len().to_string(),
                "sizeName": "2.1 KB",
                "key": enc_key,
                "url": null
            }
        ]));
        let view_after = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert_eq!(view_after.items[0].attachments.len(), 1);
        let att = &view_after.items[0].attachments[0];
        assert_eq!(att.id, "att-jks-001");
        assert_eq!(att.file_name, orig_name);
        assert_eq!(att.size_name, "2.1 KB");
        assert_eq!(att.size_bytes, Some(enc_blob.len() as u64));
        assert!(att.has_key);

        // Deleting attachment from V2Cipher also invalidates the cache
        sync.v2.as_mut().unwrap().ciphers[0].attachments = Some(json!([]));
        let view_deleted = session.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert!(view_deleted.items[0].attachments.is_empty());
    }

    #[test]
    fn v2_approve_auth_request_encapsulates_user_key() {
        use bitwarden_crypto::{PrivateKey, PublicKeyEncryptionAlgorithm, UnsignedSharedKey};

        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();
        let session = Session::open(&sync, &master).unwrap();

        let requester_priv = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let spki = requester_priv.to_public_key().to_der().unwrap();
        let pub_b64 = STANDARD.encode(spki.as_ref());

        let encapsulated_str = session.approve_auth_request(&pub_b64).unwrap();
        let shared: UnsignedSharedKey = encapsulated_str.parse().unwrap();
        #[allow(deprecated)]
        let recovered = shared.decapsulate_key_unsigned(&requester_priv).unwrap();

        let ctx = session.store.context();
        #[allow(deprecated)]
        let expected = ctx.dangerous_get_symmetric_key(Slot::User).unwrap();
        assert_eq!(
            recovered.to_encoded().to_vec(),
            expected.to_encoded().to_vec()
        );

        // Reject invalid base64 or malformed SPKI DER
        assert!(session.approve_auth_request("!!!not-base64!!!").is_err());
        assert!(session.approve_auth_request(&STANDARD.encode(b"bad-der")).is_err());
    }

    #[test]
    fn v2_cose_key_export_import_roundtrip() {
        let (token, wire) = fixture();
        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let token = serde_json::from_value(token).unwrap();
        let mut sync = BitwardenClient::decode_snapshot(wire, true).unwrap();
        bind_login(&mut sync, &token, EMAIL, &kdf).unwrap();

        let session = Session::open(&sync, &master).unwrap();
        let raw_cose = session.export_user_key_cose().unwrap();
        // Raw COSE key must NOT end with bitwarden-crypto's trailing padding byte
        let padded_cose = pad_cose_key_bytes(&raw_cose).unwrap();
        assert_eq!(padded_cose.len(), raw_cose.len() + 1);
        assert_eq!(*padded_cose.last().unwrap(), 1u8);
        assert_eq!(unpad_cose_key_bytes(&padded_cose).unwrap(), raw_cose.as_slice());

        let server = ServerConfig::default();
        let rec = crate::db::StoredAccountRecord {
            id: crate::db::account_id_for(EMAIL, &server),
            account: AccountMetadata {
                email: EMAIL.into(),
                user_id: sync.profile.id.clone(),
                name: sync.profile.name.clone().unwrap_or_default(),
                server: server.clone(),
                kdf: kdf.clone(),
                device_id: "test-device".into(),
                last_sync: None,
                server_version: None,
                is_demo: false,
            },
            protected_user_key: sync.profile.key.clone(),
            tokens: None,
            encrypted_sync: sync.clone(),
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            pin_failed_attempts: 0,
            is_active: true,
        };

        // Reopen from clean unpadded COSE bytes (Extension <-> Desktop canonical format)
        let restored_raw = Session::from_cache_cose_key(&rec, &raw_cose).unwrap();
        assert_eq!(restored_raw.export_user_key_cose().unwrap(), raw_cose);
        let view_raw = restored_raw.read(&sync, "https://vault.bitwarden.com").unwrap();
        assert_eq!(view_raw.items.len(), 1);

        // Also accept legacy bitwarden-crypto padded COSE bytes gracefully
        let restored_padded = Session::from_cache_cose_key(&rec, &padded_cose).unwrap();
        assert_eq!(restored_padded.export_user_key_cose().unwrap(), raw_cose);
    }

    #[test]
    fn v2_parse_snapshot_tolerates_unknown_reprompt_value() {
        let (_token, mut wire) = fixture();
        wire["ciphers"][0]["reprompt"] = serde_json::json!(2);
        let parsed = parse_snapshot(wire).expect("unknown reprompt value must not abort snapshot parse");
        assert_eq!(parsed.v2.as_ref().unwrap().ciphers[0].reprompt, 2);

        let kdf = KdfConfig {
            kdf_iterations: 5000,
            ..Default::default()
        };
        let master = crate::crypto::make_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        let session = Session::open(&parsed, &master).unwrap();
        let view = session.read(&parsed, "https://vault.bitwarden.com").unwrap();
        assert_eq!(view.items.len(), 1);
        assert!(view.items[0].reprompt);
    }
}
