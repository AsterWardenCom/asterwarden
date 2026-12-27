//! Standards-Compliant Cryptocurrency Wallet Generator (EVM / Solana / Bitcoin)
//!
//! Pure-Rust zero-knowledge derivation verified against official BIP-39 / BIP-32 / BIP-84 /
//! SLIP-0010 / EIP-55 test vectors:
//! - EVM (Ethereum / L2s): BIP-39 -> BIP-32 `m/44'/60'/0'/0/0` -> Keccak-256 EIP-55 address
//! - Solana (SOL):         BIP-39 -> SLIP-0010 Ed25519 `m/44'/501'/0'/0'` -> Base58 address + 64-byte Base58 keypair
//! - Bitcoin (BTC SegWit): BIP-39 -> BIP-84 `m/84'/0'/0'/0/0` -> Bech32 `bc1q...` address + compressed WIF private key

use bech32::{segwit, Hrp};
use bip39::{Language, Mnemonic};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use hmac::{Hmac, Mac};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{Scalar, SecretKey as SecpSecretKey, U256};
use rand::rngs::OsRng;
use rand::RngCore;
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use tiny_keccak::{Hasher, Keccak};
use zeroize::Zeroize;

type HmacSha512 = Hmac<Sha512>;

const HARDENED: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WalletChain {
    Evm,
    Solana,
    Bitcoin,
}

impl WalletChain {
    pub fn from_str_loose(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().as_str() {
            "evm" | "eth" | "ethereum" | "polygon" | "arbitrum" | "base" | "bsc" | "optimism" => {
                Ok(Self::Evm)
            }
            "sol" | "solana" => Ok(Self::Solana),
            "btc" | "bitcoin" | "segwit" => Ok(Self::Bitcoin),
            other => Err(format!("Unsupported blockchain: {other} (expected evm, sol, or btc)")),
        }
    }

    pub fn display_network(&self) -> &'static str {
        match self {
            Self::Evm => "EVM (Ethereum / L2)",
            Self::Solana => "Solana",
            Self::Bitcoin => "Bitcoin (Native SegWit)",
        }
    }

    pub fn derivation_path(&self) -> &'static str {
        match self {
            Self::Evm => "m/44'/60'/0'/0/0",
            Self::Solana => "m/44'/501'/0'/0'",
            Self::Bitcoin => "m/84'/0'/0'/0/0",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedWallet {
    pub chain: WalletChain,
    pub network: String,
    pub address: String,
    pub public_key: String,
    pub private_key: String,
    pub mnemonic: String,
    pub derivation_path: String,
}

impl Drop for GeneratedWallet {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.mnemonic.zeroize();
    }
}

/// Generate a fresh BIP-39 mnemonic (12 or 24 words) and derive the requested chain wallet.
pub fn generate_wallet(
    chain: WalletChain,
    word_count: usize,
    passphrase: &str,
) -> Result<GeneratedWallet, String> {
    let entropy_len = match word_count {
        12 => 16,
        24 => 32,
        other => return Err(format!("Word count must be 12 or 24 (got {other})")),
    };
    let mut entropy = vec![0u8; entropy_len];
    OsRng.fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| format!("Failed to create BIP-39 mnemonic: {e}"))?;
    entropy.zeroize();
    let phrase = mnemonic.to_string();
    derive_wallet_from_mnemonic(chain, &phrase, passphrase)
}

/// Derive a deterministic wallet for `chain` from an existing English BIP-39 mnemonic.
pub fn derive_wallet_from_mnemonic(
    chain: WalletChain,
    mnemonic_phrase: &str,
    passphrase: &str,
) -> Result<GeneratedWallet, String> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, mnemonic_phrase.trim())
        .map_err(|e| format!("Invalid BIP-39 mnemonic: {e}"))?;
    let mut seed = mnemonic.to_seed(passphrase);

    let result = match chain {
        WalletChain::Evm => derive_evm(&seed, mnemonic.to_string()),
        WalletChain::Solana => derive_solana(&seed, mnemonic.to_string()),
        WalletChain::Bitcoin => derive_bitcoin(&seed, mnemonic.to_string()),
    };
    seed.zeroize();
    result
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC-SHA512 accepts any key size");
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    out
}

fn derive_secp256k1_path(seed: &[u8; 64], path: &[u32]) -> Result<[u8; 32], String> {
    let mut i = hmac_sha512(b"Bitcoin seed", seed);
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);
    i.zeroize();

    for &index in path {
        let mut data = Vec::with_capacity(37);
        if index >= HARDENED {
            data.push(0x00);
            data.extend_from_slice(&key);
        } else {
            let sk = SecpSecretKey::from_slice(&key)
                .map_err(|e| format!("Invalid intermediate secp256k1 key: {e}"))?;
            let pk = sk.public_key().to_encoded_point(true);
            data.extend_from_slice(pk.as_bytes());
        }
        data.extend_from_slice(&index.to_be_bytes());

        let mut next = hmac_sha512(&chain_code, &data);
        data.zeroize();

        let il = Scalar::reduce(U256::from_be_slice(&next[..32]));
        let k_scalar = Scalar::reduce(U256::from_be_slice(&key));
        let child_scalar = il + k_scalar;
        if bool::from(child_scalar.is_zero()) {
            next.zeroize();
            return Err("Derived zero secp256k1 scalar".into());
        }
        let child_bytes = child_scalar.to_bytes();
        key.copy_from_slice(child_bytes.as_slice());
        chain_code.copy_from_slice(&next[32..]);
        next.zeroize();
    }
    chain_code.zeroize();
    Ok(key)
}

fn derive_slip10_ed25519_path(seed: &[u8; 64], path: &[u32]) -> [u8; 32] {
    let mut i = hmac_sha512(b"ed25519 seed", seed);
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);
    i.zeroize();

    for &index in path {
        let mut data = [0u8; 37];
        data[0] = 0x00;
        data[1..33].copy_from_slice(&key);
        data[33..37].copy_from_slice(&(index | HARDENED).to_be_bytes());

        let mut next = hmac_sha512(&chain_code, &data);
        data.zeroize();
        key.copy_from_slice(&next[..32]);
        chain_code.copy_from_slice(&next[32..]);
        next.zeroize();
    }
    chain_code.zeroize();
    key
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn to_eip55_address(addr20: &[u8]) -> String {
    let lower = hex::encode(addr20);
    let hash = hex::encode(keccak256(lower.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (c, h) in lower.chars().zip(hash.chars()) {
        if c.is_ascii_alphabetic() && h >= '8' {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn derive_evm(seed: &[u8; 64], mnemonic: String) -> Result<GeneratedWallet, String> {
    // m/44'/60'/0'/0/0
    let mut priv_bytes =
        derive_secp256k1_path(seed, &[44 | HARDENED, 60 | HARDENED, 0 | HARDENED, 0, 0])?;
    let sk = SecpSecretKey::from_slice(&priv_bytes)
        .map_err(|e| format!("Invalid EVM secret key: {e}"))?;
    let uncompressed = sk.public_key().to_encoded_point(false);
    let pub_uncompressed = uncompressed.as_bytes();
    let hash = keccak256(&pub_uncompressed[1..65]);
    let address = to_eip55_address(&hash[12..32]);
    let compressed = sk.public_key().to_encoded_point(true);
    let public_key = format!("0x{}", hex::encode(compressed.as_bytes()));
    let private_key = format!("0x{}", hex::encode(priv_bytes));
    priv_bytes.zeroize();

    Ok(GeneratedWallet {
        chain: WalletChain::Evm,
        network: WalletChain::Evm.display_network().into(),
        address,
        public_key,
        private_key,
        mnemonic,
        derivation_path: WalletChain::Evm.derivation_path().into(),
    })
}

fn derive_solana(seed: &[u8; 64], mnemonic: String) -> Result<GeneratedWallet, String> {
    // m/44'/501'/0'/0'
    let mut secret = derive_slip10_ed25519_path(seed, &[44, 501, 0, 0]);
    let signing_key = Ed25519SigningKey::from_bytes(&secret);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let address = bs58::encode(&pub_bytes).into_string();

    let mut keypair64 = [0u8; 64];
    keypair64[..32].copy_from_slice(&secret);
    keypair64[32..].copy_from_slice(&pub_bytes);
    let private_key = bs58::encode(&keypair64).into_string();
    secret.zeroize();
    keypair64.zeroize();

    Ok(GeneratedWallet {
        chain: WalletChain::Solana,
        network: WalletChain::Solana.display_network().into(),
        address: address.clone(),
        public_key: address,
        private_key,
        mnemonic,
        derivation_path: WalletChain::Solana.derivation_path().into(),
    })
}

fn derive_bitcoin(seed: &[u8; 64], mnemonic: String) -> Result<GeneratedWallet, String> {
    // BIP-84 Native SegWit: m/84'/0'/0'/0/0
    let mut priv_bytes =
        derive_secp256k1_path(seed, &[84 | HARDENED, 0 | HARDENED, 0 | HARDENED, 0, 0])?;
    let sk = SecpSecretKey::from_slice(&priv_bytes)
        .map_err(|e| format!("Invalid Bitcoin secret key: {e}"))?;
    let compressed = sk.public_key().to_encoded_point(true);
    let pub_bytes = compressed.as_bytes();
    let sha = Sha256::digest(pub_bytes);
    let hash160 = Ripemd160::digest(sha);

    let hrp = Hrp::parse("bc").map_err(|e| format!("Invalid Bech32 HRP: {e}"))?;
    let address = segwit::encode(hrp, segwit::VERSION_0, &hash160)
        .map_err(|e| format!("Bech32 encoding failed: {e}"))?;

    // Mainnet compressed WIF: 0x80 || 32-byte key || 0x01
    let mut wif_payload = [0u8; 34];
    wif_payload[0] = 0x80;
    wif_payload[1..33].copy_from_slice(&priv_bytes);
    wif_payload[33] = 0x01;
    let private_key = bs58::encode(&wif_payload).with_check().into_string();
    priv_bytes.zeroize();
    wif_payload.zeroize();

    Ok(GeneratedWallet {
        chain: WalletChain::Bitcoin,
        network: WalletChain::Bitcoin.display_network().into(),
        address,
        public_key: hex::encode(pub_bytes),
        private_key,
        mnemonic,
        derivation_path: WalletChain::Bitcoin.derivation_path().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn matches_official_evm_bip44_vector() {
        let w = derive_wallet_from_mnemonic(WalletChain::Evm, TEST_MNEMONIC, "").unwrap();
        assert_eq!(w.address, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
        assert_eq!(
            w.private_key,
            "0x1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"
        );
        assert_eq!(w.derivation_path, "m/44'/60'/0'/0/0");
    }

    #[test]
    fn matches_official_bitcoin_bip84_vector() {
        let w = derive_wallet_from_mnemonic(WalletChain::Bitcoin, TEST_MNEMONIC, "").unwrap();
        assert_eq!(w.address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert_eq!(
            w.private_key,
            "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"
        );
        assert_eq!(w.derivation_path, "m/84'/0'/0'/0/0");
    }

    #[test]
    fn matches_official_solana_slip10_vector() {
        let w = derive_wallet_from_mnemonic(WalletChain::Solana, TEST_MNEMONIC, "").unwrap();
        assert_eq!(w.address, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
        assert_eq!(w.derivation_path, "m/44'/501'/0'/0'");
        let decoded = bs58::decode(&w.private_key).into_vec().unwrap();
        assert_eq!(decoded.len(), 64);
    }

    #[test]
    fn generates_random_12_and_24_word_wallets() {
        let w12 = generate_wallet(WalletChain::Evm, 12, "").unwrap();
        assert_eq!(w12.mnemonic.split_whitespace().count(), 12);
        assert!(w12.address.starts_with("0x") && w12.address.len() == 42);

        let w24 = generate_wallet(WalletChain::Solana, 24, "").unwrap();
        assert_eq!(w24.mnemonic.split_whitespace().count(), 24);
        assert!(!w24.address.is_empty());

        let btc = generate_wallet(WalletChain::Bitcoin, 12, "").unwrap();
        assert!(btc.address.starts_with("bc1q"));
    }
}
