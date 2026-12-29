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
use rsa::pkcs8::DecodePrivateKey;
use rsa::PrivateKey as RsaPrivateKey;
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

pub const MIN_PBKDF2_ITERATIONS: u32 = 5_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const MIN_ARGON2_MEMORY_MIB: u32 = 15;
pub const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
pub const MIN_ARGON2_ITERATIONS: u32 = 2;
pub const MAX_ARGON2_ITERATIONS: u32 = 10;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

pub fn validate_kdf_config(kdf: &KdfConfig) -> Result<KdfType, CryptoError> {
    let kind = KdfType::try_from_u8(kdf.kdf).map_err(CryptoError::KdfFailed)?;
    match kind {
        KdfType::Pbkdf2Sha256 => {
            if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&kdf.kdf_iterations) {
                return Err(CryptoError::KdfFailed(format!(
                    "PBKDF2 迭代次数超出安全范围 ({MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS}): {}",
                    kdf.kdf_iterations
                )));
            }
        }
        KdfType::Argon2id => {
            let mem = kdf.kdf_memory.unwrap_or(64);
            if !(MIN_ARGON2_MEMORY_MIB..=MAX_ARGON2_MEMORY_MIB).contains(&mem) {
                return Err(CryptoError::KdfFailed(format!(
                    "Argon2id 内存超出安全范围 ({MIN_ARGON2_MEMORY_MIB}..={MAX_ARGON2_MEMORY_MIB} MiB): {mem}"
                )));
            }
            let _ = mem
                .checked_mul(1024)
                .ok_or_else(|| CryptoError::KdfFailed("Argon2id 内存参数溢出".into()))?;
            if !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&kdf.kdf_iterations) {
                return Err(CryptoError::KdfFailed(format!(
                    "Argon2id 迭代次数超出安全范围 ({MIN_ARGON2_ITERATIONS}..={MAX_ARGON2_ITERATIONS}): {}",
                    kdf.kdf_iterations
                )));
            }
            let par = kdf.kdf_parallelism.unwrap_or(4);
            if !(MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&par) {
                return Err(CryptoError::KdfFailed(format!(
                    "Argon2id 并行度超出安全范围 ({MIN_ARGON2_PARALLELISM}..={MAX_ARGON2_PARALLELISM}): {par}"
                )));
            }
        }
    }
    Ok(kind)
}

pub fn derive_key_with_raw_salt(
    password: &str,
    raw_salt: &str,
    kdf: &KdfConfig,
) -> Result<MasterKey, CryptoError> {
    let kind = validate_kdf_config(kdf)?;
    let mut out = [0u8; 32];

    match kind {
        KdfType::Pbkdf2Sha256 => {
            pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                raw_salt.as_bytes(),
                kdf.kdf_iterations,
                &mut out,
            );
        }
        KdfType::Argon2id => {
            // Bitwarden spec: salt = SHA-256(salt), m in KiB = kdf_memory * 1024
            let salt = Sha256::digest(raw_salt.as_bytes());
            let m_kib = kdf
                .kdf_memory
                .unwrap_or(64)
                .checked_mul(1024)
                .ok_or_else(|| CryptoError::KdfFailed("Argon2id 内存参数溢出".into()))?;
            let t_cost = kdf.kdf_iterations;
            let p_cost = kdf.kdf_parallelism.unwrap_or(4);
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

pub fn make_master_key(
    password: &str,
    email: &str,
    kdf: &KdfConfig,
) -> Result<MasterKey, CryptoError> {
    let normalized_email = email.trim().to_lowercase();
    derive_key_with_raw_salt(password, &normalized_email, kdf)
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
    decrypt_bytes_inner(enc_string, key, true)
}

/// Authenticated-only symmetric decryption (Type 2 `AesCbc256_HmacSha256_B64` ONLY).
/// Unconditionally rejects unauthenticated Type 0 ciphertexts for key-wrapping, PIN,
/// biometric, Send, and encrypted-JSON paths.
pub fn decrypt_bytes_authenticated(
    enc_string: &str,
    key: &SymmetricKey,
) -> Result<Vec<u8>, CryptoError> {
    decrypt_bytes_inner(enc_string, key, false)
}

fn decrypt_bytes_inner(
    enc_string: &str,
    key: &SymmetricKey,
    allow_legacy_type0: bool,
) -> Result<Vec<u8>, CryptoError> {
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
        0 if allow_legacy_type0 => {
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
        0 => Err(CryptoError::InvalidFormat(
            "密钥与安全关键路径拒绝未认证的 Type 0 密文".into(),
        )),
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

pub fn decrypt_string_authenticated(
    enc: Option<&str>,
    key: &SymmetricKey,
) -> Result<String, CryptoError> {
    match enc {
        Some(s) if !s.is_empty() => {
            let bytes = decrypt_bytes_authenticated(s, key)?;
            String::from_utf8(bytes).map_err(|_| CryptoError::Utf8)
        }
        _ => Ok(String::new()),
    }
}

pub fn decrypt_user_key(
    protected_user_key: &str,
    stretched_master_key: &SymmetricKey,
) -> Result<SymmetricKey, CryptoError> {
    let mut raw = decrypt_bytes_authenticated(protected_user_key, stretched_master_key)?;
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
    if !matches!(enc_type, 3 | 4) {
        return Err(CryptoError::InvalidFormat(format!(
            "不支持的 RSA 加密类型: {enc_type}"
        )));
    }
    if body.contains('|') || body.trim().is_empty() {
        return Err(CryptoError::InvalidFormat(
            "RSA Type 3/4 密文包含意外的 '|' 分段或为空".into(),
        ));
    }
    let ct = B64.decode(body.trim())?;

    let priv_key = RsaPrivateKey::from_pkcs8_der(private_key_pkcs8)
        .map_err(|e| CryptoError::RsaDecrypt(e.to_string()))?;

    match enc_type {
        3 => priv_key
            .oaep_decrypt::<rsa::sha2::Sha256>(&ct)
            .map_err(|e| CryptoError::RsaDecrypt(e.to_string())),
        4 => priv_key
            .oaep_decrypt::<sha1_11::Sha1>(&ct)
            .map_err(|e| CryptoError::RsaDecrypt(e.to_string())),
        _ => unreachable!(),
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

    #[test]
    fn kdf_bounds_validation_rejects_unknown_types_low_high_and_overflow() {
        // Unknown KDF >= 2 rejected
        assert!(validate_kdf_config(&KdfConfig {
            kdf: 2,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
        })
        .is_err());

        // PBKDF2 bounds
        for bad in [0, 1, 4_999, 2_000_001] {
            let cfg = KdfConfig {
                kdf: 0,
                kdf_iterations: bad,
                kdf_memory: None,
                kdf_parallelism: None,
            };
            assert!(validate_kdf_config(&cfg).is_err());
            assert!(make_master_key("pw", "a@b.c", &cfg).is_err());
        }

        // Argon2id overflow and bounds
        for bad_cfg in [
            KdfConfig {
                kdf: 1,
                kdf_iterations: 3,
                kdf_memory: Some(4_194_304),
                kdf_parallelism: Some(4),
            },
            KdfConfig {
                kdf: 1,
                kdf_iterations: 3,
                kdf_memory: Some(14),
                kdf_parallelism: Some(4),
            },
            KdfConfig {
                kdf: 1,
                kdf_iterations: 3,
                kdf_memory: Some(1025),
                kdf_parallelism: Some(4),
            },
            KdfConfig {
                kdf: 1,
                kdf_iterations: 1,
                kdf_memory: Some(64),
                kdf_parallelism: Some(4),
            },
            KdfConfig {
                kdf: 1,
                kdf_iterations: 11,
                kdf_memory: Some(64),
                kdf_parallelism: Some(4),
            },
            KdfConfig {
                kdf: 1,
                kdf_iterations: 3,
                kdf_memory: Some(64),
                kdf_parallelism: Some(0),
            },
            KdfConfig {
                kdf: 1,
                kdf_iterations: 3,
                kdf_memory: Some(64),
                kdf_parallelism: Some(17),
            },
        ] {
            assert!(validate_kdf_config(&bad_cfg).is_err());
            assert!(make_master_key("pw", "a@b.c", &bad_cfg).is_err());
            assert!(derive_key_with_raw_salt("pw", "RawSalt==", &bad_cfg).is_err());
        }
    }

    #[test]
    fn derive_key_with_raw_salt_preserves_case_and_whitespace() {
        let kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk_mixed = derive_key_with_raw_salt("Secret123!", "AbCdEf==", &kdf).unwrap();
        let mk_lower = derive_key_with_raw_salt("Secret123!", "abcdef==", &kdf).unwrap();
        let mk_padded = derive_key_with_raw_salt("Secret123!", " AbCdEf== ", &kdf).unwrap();
        assert_ne!(mk_mixed.0, mk_lower.0);
        assert_ne!(mk_mixed.0, mk_padded.0);
    }

    #[test]
    fn authenticated_decryption_rejects_type0_while_legacy_decrypt_bytes_allows_it() {
        use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        let key = SymmetricKey::generate();
        let iv = [7u8; 16];
        let ct = Aes256CbcEnc::new(&key.enc_key.into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(b"legacy-payload");
        let type0 = format!("0.{}|{}", B64.encode(iv), B64.encode(ct));

        // Legacy cipher field decryption remains compatible
        assert_eq!(decrypt_bytes(&type0, &key).unwrap(), b"legacy-payload");
        // Key-wrapping / security-critical paths MUST reject Type 0
        assert!(decrypt_bytes_authenticated(&type0, &key).is_err());
        assert!(decrypt_string_authenticated(Some(&type0), &key).is_err());
        assert!(decrypt_user_key(&type0, &key).is_err());
    }

    #[test]
    fn rsa_decrypt_rejects_type5_type6_and_unexpected_pipe_segments() {
        use rsa::pkcs8::EncodePrivateKey;
        let priv_key = RsaPrivateKey::new(&mut rand_10::rngs::SysRng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let priv_der = priv_key.to_pkcs8_der().unwrap();
        let ct_sha256 = pub_key.oaep_encrypt::<rsa::sha2::Sha256>(b"org-key-1").unwrap();
        let ct_sha1 = pub_key.oaep_encrypt::<sha1_11::Sha1>(b"org-key-2").unwrap();

        let t3 = format!("3.{}", B64.encode(&ct_sha256));
        let t4 = format!("4.{}", B64.encode(&ct_sha1));
        assert_eq!(rsa_decrypt(&t3, priv_der.as_bytes()).unwrap(), b"org-key-1");
        assert_eq!(rsa_decrypt(&t4, priv_der.as_bytes()).unwrap(), b"org-key-2");

        // Type 5 & 6 MUST be unconditionally rejected
        let t5 = format!("5.{}|extra", B64.encode(&ct_sha256));
        let t6 = format!("6.{}|extra", B64.encode(&ct_sha1));
        assert!(rsa_decrypt(&t5, priv_der.as_bytes()).is_err());
        assert!(rsa_decrypt(&t6, priv_der.as_bytes()).is_err());

        // Unexpected '|' segments on Type 3/4 MUST be rejected
        let t3_pipe = format!("3.{}|unexpected", B64.encode(&ct_sha256));
        let t4_pipe = format!("4.{}|unexpected", B64.encode(&ct_sha1));
        assert!(rsa_decrypt(&t3_pipe, priv_der.as_bytes()).is_err());
        assert!(rsa_decrypt(&t4_pipe, priv_der.as_bytes()).is_err());
    }
}
