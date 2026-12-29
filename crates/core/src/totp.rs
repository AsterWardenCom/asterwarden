//! Local RFC 6238 / Steam / otpauth:// TOTP Generator

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEAM_CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

#[derive(Debug, Clone)]
pub struct TotpCode {
    pub code: String,
    pub formatted: String,
    pub period: u64,
    pub remaining_secs: u64,
    pub progress: f32,
}

fn decode_base32(input: &str) -> Vec<u8> {
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        let upper = ch.to_ascii_uppercase();
        if let Some(pos) = BASE32_ALPHABET.iter().position(|&b| b == upper) {
            value = (value << 5) | (pos as u32);
            bits += 5;
            if bits >= 8 {
                out.push(((value >> (bits - 8)) & 0xff) as u8);
                bits -= 8;
            }
        }
    }
    out
}

pub fn generate_totp(raw_secret_or_uri: &str) -> Option<TotpCode> {
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    generate_totp_at(raw_secret_or_uri, now_secs)
}

pub fn generate_totp_at(raw_secret_or_uri: &str, epoch_secs: u64) -> Option<TotpCode> {
    let trimmed = raw_secret_or_uri.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut secret_str = Zeroizing::new(trimmed.to_string());
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut alg = "SHA1".to_string();
    let mut is_steam = false;

    if trimmed.to_ascii_lowercase().starts_with("steam://") {
        is_steam = true;
        digits = 5;
        secret_str = Zeroizing::new(trimmed[8..].to_string());
    } else if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let url = Url::parse(trimmed).ok()?;
        let mut found_secret = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "secret" => found_secret = Some(Zeroizing::new(v.into_owned())),
                "digits" => {
                    if let Ok(d) = v.parse::<u32>() {
                        if (5..=8).contains(&d) {
                            digits = d;
                        }
                    }
                }
                "period" => {
                    if let Ok(p) = v.parse::<u64>() {
                        if (5..=300).contains(&p) {
                            period = p;
                        }
                    }
                }
                "algorithm" => alg = v.to_ascii_uppercase(),
                "encoder" if v.eq_ignore_ascii_case("steam") => {
                    is_steam = true;
                    digits = 5;
                }
                _ => {}
            }
        }
        secret_str = found_secret?;
    }

    let secret = Zeroizing::new(decode_base32(&secret_str));
    if secret.is_empty() {
        return None;
    }

    let counter = epoch_secs / period;
    let remaining_secs = period - (epoch_secs % period);
    let progress = remaining_secs as f32 / period as f32;
    let counter_bytes = counter.to_be_bytes();

    let digest: Vec<u8> = match alg.as_str() {
        "SHA256" | "SHA-256" => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&secret).ok()?;
            m.update(&counter_bytes);
            m.finalize().into_bytes().to_vec()
        }
        "SHA512" | "SHA-512" => {
            let mut m = <Hmac<Sha512> as Mac>::new_from_slice(&secret).ok()?;
            m.update(&counter_bytes);
            m.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut m = <Hmac<Sha1> as Mac>::new_from_slice(&secret).ok()?;
            m.update(&counter_bytes);
            m.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary: u32 = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);

    let code = if is_steam {
        let mut val = binary;
        let mut s = String::with_capacity(5);
        for _ in 0..5 {
            s.push(STEAM_CHARS[(val as usize) % STEAM_CHARS.len()] as char);
            val /= STEAM_CHARS.len() as u32;
        }
        s
    } else {
        let modulo = 10u32.pow(digits);
        format!("{:0width$}", binary % modulo, width = digits as usize)
    };

    let formatted = if code.len() == 6 {
        format!("{} {}", &code[0..3], &code[3..6])
    } else if code.len() == 8 {
        format!("{} {}", &code[0..4], &code[4..8])
    } else {
        code.clone()
    };

    Some(TotpCode {
        code,
        formatted,
        period,
        remaining_secs,
        progress,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6238_vector() {
        let res = generate_totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(res.code, "287082");
        assert_eq!(res.formatted, "287 082");
    }
}
