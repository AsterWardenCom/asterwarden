//! Bitwarden Zero-Knowledge Cryptography Engine (Native Rust + ZeroizeOnDrop)
//!
//! Strictly compatible with Bitwarden official clients & Vaultwarden:
//! - PBKDF2-HMAC-SHA256 (KDF 0) & Native Argon2id (KDF 1, ~20x faster than JS!)
//! - HKDF-Expand (SHA-256) key stretching (`"enc"` + `"mac"`)
//! - Master Password Hash (`PBKDF2-SHA256(masterKey, password, 1 iter)`)
//! - Type 2 `AesCbc256_HmacSha256_B64` Encrypt-then-MAC with constant-time MAC check (`subtle`)
//! - Type 0 legacy AES-256-CBC decryption
//! - Type 3 (RSA-OAEP-SHA256) & Type 4 (RSA-OAEP-SHA1) organization key unwrapping

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rsa::{pkcs8::DecodePrivateKey, Oaep, RsaPrivateKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::types::{KdfConfig, KdfType};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("无效的密文格式: {0}")]
    InvalidFormat(String),
    #[error("MAC 完整性校验失败（密钥错误或数据被篡改）")]
    MacVerificationFailed,
    #[error("Base64 解码失败: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("AES 解密失败")]
    AesDecrypt,
    #[error("RSA 解密失败: {0}")]
    RsaDecrypt(String),
    #[error("密钥派生失败: {0}")]
    KdfFailed(String),
    #[error("UTF-8 解码失败")]
    Utf8,
}

/// 64-byte Bitwarden Symmetric Key (`enc_key` 32B + `mac_key` 32B) with automatic memory zeroization on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
    pub has_mac: bool,
}

impl SymmetricKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            64 => {
                let mut enc_key = [0u8; 32];
                let mut mac_key = [0u8; 32];
                enc_key.copy_from_slice(&bytes[0..32]);
                mac_key.copy_from_slice(&bytes[32..64]);
                Ok(Self {
                    enc_key,
                    mac_key,
                    has_mac: true,
                })
            }
            32 => {
                let mut enc_key = [0u8; 32];
                enc_key.copy_from_slice(bytes);
                Ok(Self {
                    enc_key,
                    mac_key: [0u8; 32],
                    has_mac: false,
                })
            }
            n => Err(CryptoError::InvalidFormat(format!("无效密钥长度: {n} 字节"))),
        }
    }

    pub fn generate() -> Self {
        let mut raw = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let key = Self::from_bytes(&raw).expect("64 bytes");
        raw.zeroize();
        key
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        if self.has_mac {
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(&self.enc_key);
            out.extend_from_slice(&self.mac_key);
            out
        } else {
            self.enc_key.to_vec()
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; 32]);

pub fn to_url_safe_base64(input: &str) -> String {
    B64URL.encode(input.as_bytes())
}

pub fn make_master_key(
    password: &str,
    email: &str,
    kdf: &KdfConfig,
) -> Result<MasterKey, CryptoError> {
    let normalized_email = email.trim().to_lowercase();
    let mut out = [0u8; 32];

    match KdfType::from_u8(kdf.kdf) {
        KdfType::Pbkdf2Sha256 => {
            let iters = kdf.kdf_iterations.max(5_000);
            pbkdf2_hmac::<Sha256>(password.as_bytes(), normalized_email.as_bytes(), iters, &mut out);
        }
        KdfType::Argon2id => {
            // Bitwarden spec: salt = SHA-256(lowercase email), m in KiB = kdf_memory * 1024
            let salt = Sha256::digest(normalized_email.as_bytes());
            let m_kib = kdf.kdf_memory.unwrap_or(64) * 1024;
            let t_cost = kdf.kdf_iterations.max(1);
            let p_cost = kdf.kdf_parallelism.unwrap_or(4).max(1);
            let params = Params::new(m_kib, t_cost, p_cost, Some(32))
                .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(password.as_bytes(), &salt, &mut out)
                .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
        }
    }

    Ok(MasterKey(out))
}

/// Bitwarden HKDF-Expand-only stretching: `HMAC-SHA256(master_key, info || 0x01)`
fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC key");
    mac.update(info);
    mac.update(&[0x01]);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn stretch_master_key(master_key: &MasterKey) -> SymmetricKey {
    let enc_key = hkdf_expand_32(&master_key.0, b"enc");
    let mac_key = hkdf_expand_32(&master_key.0, b"mac");
    SymmetricKey {
        enc_key,
        mac_key,
        has_mac: true,
    }
}

pub fn hash_master_password(password: &str, master_key: &MasterKey, iterations: u32) -> String {
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(&master_key.0, password.as_bytes(), iterations.max(1), &mut out);
    let b64 = B64.encode(out);
    out.zeroize();
    b64
}

/// Official Bitwarden Fingerprint Phrase (EFF Long Wordlist — 7,776 words):
/// 1. `key_hash = SHA-256(public_key_spki_der)`
/// 2. `fp_hash  = HKDF-Expand-SHA256(PRK = key_hash, info = fingerprint_material, len = 32)`
/// 3. Interpret `fp_hash` as big-endian unsigned integer; extract 5 words via `mod 7776` / `div 7776`.
pub fn compute_fingerprint_phrase(fingerprint_material: &str, public_key_spki_der: &[u8]) -> String {
    static EFF_WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    let words = EFF_WORDS.get_or_init(|| {
        include_str!("eff_wordlist.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    });
    let base = words.len() as u64;
    if base == 0 {
        return String::new();
    }

    let key_digest = Sha256::digest(public_key_spki_der);
    let mut key_hash = [0u8; 32];
    key_hash.copy_from_slice(&key_digest);

    let mut num = hkdf_expand_32(&key_hash, fingerprint_material.as_bytes());
    let mut phrase = Vec::with_capacity(5);
    for _ in 0..5 {
        let mut rem: u64 = 0;
        for byte in &mut num {
            let cur = (rem << 8) | (*byte as u64);
            *byte = (cur / base) as u8;
            rem = cur % base;
        }
        phrase.push(words[rem as usize]);
    }
    phrase.join("-")
}

pub fn encrypt_bytes(plaintext: &[u8], key: &SymmetricKey) -> Result<String, CryptoError> {
    if !key.has_mac {
        return Err(CryptoError::InvalidFormat("Type 2 加密需要 64 字节密钥".into()));
    }
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let ciphertext = Aes256CbcEnc::new(&key.enc_key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac_key).expect("HMAC");
    mac.update(&iv);
    mac.update(&ciphertext);
    let mac_bytes = mac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(ciphertext),
        B64.encode(mac_bytes)
    ))
}

pub fn encrypt_string(plaintext: &str, key: &SymmetricKey) -> Result<String, CryptoError> {
    encrypt_bytes(plaintext.as_bytes(), key)
}

pub fn decrypt_bytes(enc_string: &str, key: &SymmetricKey) -> Result<Vec<u8>, CryptoError> {
    let (type_str, body) = enc_string
        .split_once('.')
        .ok_or_else(|| CryptoError::InvalidFormat("缺少加密类型前缀".into()))?;
    let enc_type: u8 = type_str
        .parse()
        .map_err(|_| CryptoError::InvalidFormat("无效加密类型".into()))?;
    let parts: Vec<&str> = body.split('|').collect();

    match enc_type {
        2 => {
            if parts.len() != 3 {
                return Err(CryptoError::InvalidFormat("Type 2 密文段数不正确".into()));
            }
            if !key.has_mac {
                return Err(CryptoError::InvalidFormat("缺少 MAC 密钥".into()));
            }
            let iv = B64.decode(parts[0].trim())?;
            let ct = B64.decode(parts[1].trim())?;
            let expected_mac = B64.decode(parts[2].trim())?;
            if iv.len() != 16 {
                return Err(CryptoError::InvalidFormat("IV 长度必须为 16 字节".into()));
            }

            let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac_key).expect("HMAC");
            mac.update(&iv);
            mac.update(&ct);
            let computed = mac.finalize().into_bytes();

            // Constant-time MAC verification BEFORE decrypting (prevents padding oracle attacks)
            if computed.as_slice().ct_eq(expected_mac.as_slice()).unwrap_u8() != 1 {
                return Err(CryptoError::MacVerificationFailed);
            }

            let iv_arr: [u8; 16] = iv.try_into().map_err(|_| CryptoError::InvalidFormat("IV".into()))?;
            Aes256CbcDec::new(&key.enc_key.into(), &iv_arr.into())
                .decrypt_padded_vec_mut::<Pkcs7>(&ct)
                .map_err(|_| CryptoError::AesDecrypt)
        }
        0 => {
            if parts.len() != 2 {
                return Err(CryptoError::InvalidFormat("Type 0 密文段数不正确".into()));
            }
            let iv = B64.decode(parts[0].trim())?;
            let ct = B64.decode(parts[1].trim())?;
            let iv_arr: [u8; 16] = iv.try_into().map_err(|_| CryptoError::InvalidFormat("IV".into()))?;
            Aes256CbcDec::new(&key.enc_key.into(), &iv_arr.into())
                .decrypt_padded_vec_mut::<Pkcs7>(&ct)
                .map_err(|_| CryptoError::AesDecrypt)
        }
        other => Err(CryptoError::InvalidFormat(format!("不支持的对称加密类型: {other}"))),
    }
}

pub fn decrypt_string(enc: Option<&str>, key: &SymmetricKey) -> Result<String, CryptoError> {
    match enc {
        Some(s) if !s.is_empty() => {
            let bytes = decrypt_bytes(s, key)?;
            String::from_utf8(bytes).map_err(|_| CryptoError::Utf8)
        }
        _ => Ok(String::new()),
    }
}

pub fn decrypt_user_key(
    protected_user_key: &str,
    stretched_master_key: &SymmetricKey,
) -> Result<SymmetricKey, CryptoError> {
    let mut raw = decrypt_bytes(protected_user_key, stretched_master_key)?;
    let key = SymmetricKey::from_bytes(&raw);
    raw.zeroize();
    key
}

pub fn rsa_decrypt(enc_string: &str, private_key_pkcs8: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (type_str, body) = enc_string
        .split_once('.')
        .ok_or_else(|| CryptoError::InvalidFormat("缺少 RSA 加密类型前缀".into()))?;
    let enc_type: u8 = type_str
        .parse()
        .map_err(|_| CryptoError::InvalidFormat("无效 RSA 类型".into()))?;
    let ct_b64 = body.split('|').next().unwrap_or("");
    let ct = B64.decode(ct_b64.trim())?;

    let priv_key = RsaPrivateKey::from_pkcs8_der(private_key_pkcs8)
        .map_err(|e| CryptoError::RsaDecrypt(e.to_string()))?;

    match enc_type {
        3 | 5 => priv_key
            .decrypt(Oaep::new::<Sha256>(), &ct)
            .map_err(|e| CryptoError::RsaDecrypt(e.to_string())),
        4 | 6 => priv_key
            .decrypt(Oaep::new::<Sha1>(), &ct)
            .map_err(|e| CryptoError::RsaDecrypt(e.to_string())),
        other => Err(CryptoError::InvalidFormat(format!("不支持的 RSA 加密类型: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbkdf2_and_type2_roundtrip_and_tamper_rejection() {
        let kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk = make_master_key("SuperSecret!", "Alice@Example.com ", &kdf).unwrap();
        let stretched = stretch_master_key(&mk);
        let user_key = SymmetricKey::generate();

        let wrapped = encrypt_bytes(&user_key.to_bytes(), &stretched).unwrap();
        let unwrapped = decrypt_user_key(&wrapped, &stretched).unwrap();
        assert_eq!(unwrapped.to_bytes(), user_key.to_bytes());

        let enc = encrypt_string("AsterWarden 桌面端零知识加密", &user_key).unwrap();
        assert!(enc.starts_with("2."));
        assert_eq!(
            decrypt_string(Some(&enc), &user_key).unwrap(),
            "AsterWarden 桌面端零知识加密"
        );

        // Tamper MAC -> must fail
        let tampered = format!("{}X", &enc[..enc.len() - 1]);
        assert!(decrypt_string(Some(&tampered), &user_key).is_err());
    }

    #[test]
    fn test_argon2id_master_key_deterministic() {
        let kdf = KdfConfig {
            kdf: 1,
            kdf_iterations: 2,
            kdf_memory: Some(16),
            kdf_parallelism: Some(2),
        };
        let mk1 = make_master_key("ArgonPass!", "user@test.dev", &kdf).unwrap();
        let mk2 = make_master_key("ArgonPass!", "USER@test.dev", &kdf).unwrap();
        assert_eq!(mk1.0, mk2.0);
    }

    #[test]
    fn test_official_bitwarden_fingerprint_phrase_vector() {
        let user_id = "a09726a0-9590-49d1-a5f5-afe300b6a515";
        let key: &[u8] = &[
            48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3, 130, 1, 15,
            0, 48, 130, 1, 10, 2, 130, 1, 1, 0, 187, 38, 44, 241, 110, 205, 89, 253, 25, 191, 126,
            84, 121, 202, 61, 223, 189, 244, 118, 212, 74, 139, 130, 97, 115, 164, 167, 106, 191,
            188, 233, 218, 196, 250, 187, 146, 125, 160, 150, 49, 198, 224, 176, 10, 0, 143, 99,
            230, 232, 160, 51, 104, 154, 211, 33, 80, 170, 4, 68, 80, 219, 115, 167, 114, 156, 227,
            125, 193, 128, 123, 39, 254, 191, 124, 63, 129, 44, 63, 18, 56, 161, 48, 158, 0, 27,
            146, 2, 99, 136, 75, 21, 135, 6, 118, 12, 26, 251, 184, 172, 249, 53, 78, 210, 46, 143,
            17, 104, 202, 65, 173, 229, 219, 233, 144, 163, 101, 216, 238, 152, 54, 158, 1, 195,
            50, 203, 21, 226, 12, 82, 170, 175, 170, 160, 21, 247, 248, 80, 97, 123, 0, 152, 116,
            229, 126, 221, 199, 155, 194, 192, 51, 207, 177, 240, 160, 84, 241, 41, 88, 176, 53,
            111, 28, 173, 177, 232, 158, 22, 79, 133, 152, 31, 32, 12, 196, 147, 58, 57, 50, 252,
            208, 131, 150, 179, 132, 178, 150, 234, 251, 143, 125, 163, 144, 20, 46, 71, 168, 252,
            164, 86, 120, 124, 56, 252, 206, 210, 236, 212, 139, 127, 189, 236, 40, 46, 2, 238, 13,
            216, 40, 48, 85, 133, 229, 181, 155, 176, 217, 241, 154, 153, 213, 112, 222, 72, 219,
            197, 3, 219, 56, 77, 109, 47, 72, 251, 131, 36, 240, 96, 169, 31, 82, 93, 166, 242, 3,
            33, 213, 2, 3, 1, 0, 1,
        ];
        assert_eq!(
            compute_fingerprint_phrase(user_id, key),
            "turban-deftly-anime-chatroom-unselfish"
        );
    }
}
