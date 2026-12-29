//! Bitwarden Send Zero-Knowledge HKDF-SHA256 Encryption & Decryption
//! Supports Text Send, File Send (upload/download), and Send Editing.

use aes::Aes256;
use base64::{
    engine::general_purpose::STANDARD as B64,
    engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine,
};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use chrono::{Duration, Utc};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::crypto::{
    decrypt_bytes_authenticated, decrypt_string_authenticated, encrypt_bytes, encrypt_string,
    CryptoError, SymmetricKey,
};
use crate::types::{RawSend, VaultSend};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const SEND_SALT: &[u8] = b"bitwarden-send";
const SEND_INFO: &[u8] = b"send";
const SEND_KDF_ITERS: u32 = 100_000;

pub fn derive_send_key(seed: &[u8]) -> Result<SymmetricKey, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(SEND_SALT), seed);
    let mut okm = [0u8; 64];
    hk.expand(SEND_INFO, &mut okm)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let key = SymmetricKey::from_bytes(&okm);
    okm.zeroize();
    key
}

pub fn hash_send_password(password: &str, seed: &[u8]) -> String {
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), seed, SEND_KDF_ITERS, &mut out);
    let b64 = B64.encode(out);
    out.zeroize();
    b64
}

/// Bitwarden binary buffer format (used by File Sends & Cipher Attachments):
/// `[type=2 (1B)] [iv (16B)] [mac (32B)] [ciphertext (...)]`
pub fn encrypt_binary_buffer(plain: &[u8], key: &SymmetricKey) -> Result<Vec<u8>, CryptoError> {
    if !key.has_mac {
        return Err(CryptoError::InvalidFormat("二进制加密需要 64 字节含 MAC 密钥".into()));
    }
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let ct = Aes256CbcEnc::new(&key.enc_key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plain);

    let mut mac_engine = <HmacSha256 as Mac>::new_from_slice(&key.mac_key)
        .map_err(|_| CryptoError::InvalidFormat("HMAC 密钥错误".into()))?;
    mac_engine.update(&iv);
    mac_engine.update(&ct);
    let mac = mac_engine.finalize().into_bytes();

    let mut out = Vec::with_capacity(1 + 16 + 32 + ct.len());
    out.push(2u8);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_binary_buffer(buf: &[u8], key: &SymmetricKey) -> Result<Vec<u8>, CryptoError> {
    if !key.has_mac {
        return Err(CryptoError::InvalidFormat("二进制解密需要 64 字节含 MAC 密钥".into()));
    }
    if buf.len() < 1 + 16 + 32 + 16 {
        return Err(CryptoError::InvalidFormat("二进制密文长度无效".into()));
    }
    if buf[0] != 2 {
        return Err(CryptoError::InvalidFormat(format!(
            "不支持的二进制加密类型: {}",
            buf[0]
        )));
    }
    let iv = &buf[1..17];
    let mac = &buf[17..49];
    let ct = &buf[49..];

    let mut mac_engine = <HmacSha256 as Mac>::new_from_slice(&key.mac_key)
        .map_err(|_| CryptoError::InvalidFormat("HMAC 密钥错误".into()))?;
    mac_engine.update(iv);
    mac_engine.update(ct);
    let expected = mac_engine.finalize().into_bytes();
    if expected.ct_eq(mac).unwrap_u8() != 1 {
        return Err(CryptoError::MacVerificationFailed);
    }

    Aes256CbcDec::new(&key.enc_key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| CryptoError::AesDecrypt)
}

pub fn decrypt_send_with_seed(
    raw: &RawSend,
    seed: &[u8],
    web_vault_base: &str,
) -> Result<VaultSend, CryptoError> {
    let send_key = derive_send_key(seed)?;
    let seed_b64url = B64URL.encode(seed);

    let name = decrypt_string_authenticated(Some(&raw.name), &send_key)?;
    let notes = decrypt_string_authenticated(raw.notes.as_deref(), &send_key)?;
    let text = raw
        .text
        .as_ref()
        .and_then(|t| t.text.as_deref())
        .map(|t| decrypt_string_authenticated(Some(t), &send_key))
        .transpose()?
        .unwrap_or_default();

    let file_name = raw
        .file
        .as_ref()
        .and_then(|f| f.file_name.as_deref())
        .map(|fn_enc| decrypt_string_authenticated(Some(fn_enc), &send_key))
        .transpose()?;
    let file_size = raw.file.as_ref().and_then(|f| f.size_name.clone());

    let clean_base = web_vault_base.trim_end_matches('/');
    let share_url = format!("{clean_base}/#/send/{}/{seed_b64url}", raw.access_id);

    Ok(VaultSend {
        id: raw.id.clone(),
        access_id: raw.access_id.clone(),
        send_type: raw.send_type,
        name,
        notes,
        text,
        hidden: raw.text.as_ref().map(|t| t.hidden).unwrap_or(false),
        file_name,
        file_size,
        disabled: raw.disabled,
        hide_email: raw.hide_email,
        access_count: raw.access_count,
        max_access_count: raw.max_access_count,
        deletion_date: raw.deletion_date.clone(),
        has_password: raw.password.is_some(),
        share_url,
    })
}

pub fn decrypt_send(
    raw: &RawSend,
    user_key: &SymmetricKey,
    web_vault_base: &str,
) -> Result<VaultSend, CryptoError> {
    let mut seed = decrypt_bytes_authenticated(&raw.key, user_key)?;
    let res = decrypt_send_with_seed(raw, &seed, web_vault_base);
    seed.zeroize();
    res
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewTextSendParams {
    pub name: String,
    pub text: String,
    pub notes: Option<String>,
    pub hidden: bool,
    pub deletion_hours: i64,
    pub max_access_count: Option<u32>,
    pub password: Option<String>,
    pub hide_email: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewFileSendParams {
    pub name: String,
    pub file_name: String,
    pub notes: Option<String>,
    pub deletion_hours: i64,
    pub max_access_count: Option<u32>,
    pub password: Option<String>,
    pub hide_email: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSendParams {
    pub id: String,
    pub name: String,
    pub notes: Option<String>,
    pub text: Option<String>,
    pub hidden: bool,
    pub deletion_hours: Option<i64>,
    pub max_access_count: Option<u32>,
    pub new_password: Option<String>,
    pub disabled: bool,
    pub hide_email: bool,
}

pub fn encrypt_new_text_send_with<F>(
    params: &NewTextSendParams,
    wrap_seed: F,
) -> Result<serde_json::Value, CryptoError>
where
    F: FnOnce(&[u8]) -> Result<String, CryptoError>,
{
    let mut seed = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let send_key = derive_send_key(&seed)?;
    let enc_key = wrap_seed(&seed)?;

    let password_hash = params
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| hash_send_password(p, &seed));
    seed.zeroize();

    let auth_type: u8 = if password_hash.is_some() { 1 } else { 2 };
    let deletion_date = (Utc::now() + Duration::hours(params.deletion_hours.max(1))).to_rfc3339();

    let enc_name = encrypt_string(
        if params.name.trim().is_empty() {
            "加密文本分享"
        } else {
            params.name.trim()
        },
        &send_key,
    )?;
    let enc_notes = params
        .notes
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .map(|n| encrypt_string(n.trim(), &send_key))
        .transpose()?;
    let enc_text = encrypt_string(&params.text, &send_key)?;

    Ok(json!({
        "type": 0,
        "authType": auth_type,
        "name": enc_name,
        "notes": enc_notes,
        "key": enc_key,
        "text": {
            "text": enc_text,
            "hidden": params.hidden
        },
        "deletionDate": deletion_date,
        "expirationDate": serde_json::Value::Null,
        "maxAccessCount": params.max_access_count,
        "password": password_hash,
        "emails": serde_json::Value::Null,
        "disabled": false,
        "hideEmail": params.hide_email
    }))
}

pub fn encrypt_new_text_send(
    params: &NewTextSendParams,
    user_key: &SymmetricKey,
) -> Result<serde_json::Value, CryptoError> {
    encrypt_new_text_send_with(params, |seed| encrypt_bytes(seed, user_key))
}

pub fn encrypt_new_file_send_with<F>(
    params: &NewFileSendParams,
    file_bytes: &[u8],
    wrap_seed: F,
) -> Result<(serde_json::Value, Vec<u8>), CryptoError>
where
    F: FnOnce(&[u8]) -> Result<String, CryptoError>,
{
    let mut seed = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let send_key = derive_send_key(&seed)?;
    let enc_key = wrap_seed(&seed)?;

    let password_hash = params
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| hash_send_password(p, &seed));
    seed.zeroize();

    let auth_type: u8 = if password_hash.is_some() { 1 } else { 2 };
    let deletion_date = (Utc::now() + Duration::hours(params.deletion_hours.max(1))).to_rfc3339();

    let enc_name = encrypt_string(
        if params.name.trim().is_empty() {
            &params.file_name
        } else {
            params.name.trim()
        },
        &send_key,
    )?;
    let enc_notes = params
        .notes
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .map(|n| encrypt_string(n.trim(), &send_key))
        .transpose()?;
    let enc_file_name = encrypt_string(&params.file_name, &send_key)?;
    let encrypted_blob = encrypt_binary_buffer(file_bytes, &send_key)?;

    let metadata = json!({
        "type": 1,
        "authType": auth_type,
        "name": enc_name,
        "notes": enc_notes,
        "key": enc_key,
        "file": {
            "fileName": enc_file_name
        },
        "fileLength": encrypted_blob.len(),
        "deletionDate": deletion_date,
        "expirationDate": serde_json::Value::Null,
        "maxAccessCount": params.max_access_count,
        "password": password_hash,
        "emails": serde_json::Value::Null,
        "disabled": false,
        "hideEmail": params.hide_email
    });

    Ok((metadata, encrypted_blob))
}

pub fn encrypt_new_file_send(
    params: &NewFileSendParams,
    file_bytes: &[u8],
    user_key: &SymmetricKey,
) -> Result<(serde_json::Value, Vec<u8>), CryptoError> {
    encrypt_new_file_send_with(params, file_bytes, |seed| encrypt_bytes(seed, user_key))
}

pub fn encrypt_update_send_with_seed(
    existing: &RawSend,
    params: &UpdateSendParams,
    seed: &[u8],
) -> Result<serde_json::Value, CryptoError> {
    let send_key = derive_send_key(seed)?;

    let password_hash = match params.new_password.as_deref() {
        Some(p) if !p.is_empty() => Some(hash_send_password(p, seed)),
        _ => existing.password.clone(),
    };

    let auth_type: u8 = if password_hash.is_some() { 1 } else { 2 };
    let deletion_date = match params.deletion_hours {
        Some(h) if h > 0 => (Utc::now() + Duration::hours(h)).to_rfc3339(),
        _ => existing.deletion_date.clone(),
    };

    let enc_name = encrypt_string(params.name.trim(), &send_key)?;
    let enc_notes = params
        .notes
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .map(|n| encrypt_string(n.trim(), &send_key))
        .transpose()?;

    let text_json = if existing.send_type == 0 {
        let enc_text = match params.text.as_deref() {
            Some(t) => Some(encrypt_string(t, &send_key)?),
            None => existing.text.as_ref().and_then(|t| t.text.clone()),
        };
        json!({
            "text": enc_text,
            "hidden": params.hidden
        })
    } else {
        serde_json::Value::Null
    };

    let file_json = if existing.send_type == 1 {
        json!({
            "fileName": existing.file.as_ref().and_then(|f| f.file_name.clone()),
        })
    } else {
        serde_json::Value::Null
    };

    Ok(json!({
        "type": existing.send_type,
        "authType": auth_type,
        "name": enc_name,
        "notes": enc_notes,
        "key": existing.key,
        "text": text_json,
        "file": file_json,
        "deletionDate": deletion_date,
        "expirationDate": existing.expiration_date,
        "maxAccessCount": params.max_access_count,
        "password": password_hash,
        "emails": serde_json::Value::Null,
        "disabled": params.disabled,
        "hideEmail": params.hide_email
    }))
}

pub fn encrypt_update_send(
    existing: &RawSend,
    params: &UpdateSendParams,
    user_key: &SymmetricKey,
) -> Result<serde_json::Value, CryptoError> {
    let mut seed = decrypt_bytes_authenticated(&existing.key, user_key)?;
    let res = encrypt_update_send_with_seed(existing, params, &seed);
    seed.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_buffer_requires_has_mac() {
        let key_no_mac = SymmetricKey::from_bytes(&[0x11u8; 32]).unwrap();
        assert!(!key_no_mac.has_mac);
        assert!(encrypt_binary_buffer(b"secret", &key_no_mac).is_err());

        let key_with_mac = SymmetricKey::generate();
        let enc = encrypt_binary_buffer(b"secret", &key_with_mac).unwrap();
        assert!(decrypt_binary_buffer(&enc, &key_no_mac).is_err());
        assert_eq!(decrypt_binary_buffer(&enc, &key_with_mac).unwrap(), b"secret");
    }

    #[test]
    fn decrypt_send_rejects_type0_ciphertext() {
        use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        let user_key = SymmetricKey::generate();
        let iv = [3u8; 16];
        let seed = [9u8; 16];
        let ct = Aes256CbcEnc::new(&user_key.enc_key.into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(&seed);
        let type0_key = format!("0.{}|{}", B64.encode(iv), B64.encode(ct));

        let send_key = derive_send_key(&seed).unwrap();
        let raw = RawSend {
            id: "s1".into(),
            access_id: "a1".into(),
            send_type: 0,
            name: encrypt_string("name", &send_key).unwrap(),
            notes: None,
            key: type0_key,
            text: Some(crate::types::RawSendText {
                text: Some(encrypt_string("hello", &send_key).unwrap()),
                hidden: false,
            }),
            file: None,
            access_count: 0,
            max_access_count: None,
            deletion_date: "2027-01-01T00:00:00Z".into(),
            expiration_date: None,
            password: None,
            disabled: false,
            hide_email: false,
        };
        assert!(decrypt_send(&raw, &user_key, "https://vault.bitwarden.com").is_err());
    }
}
