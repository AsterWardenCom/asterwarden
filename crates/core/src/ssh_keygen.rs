//! Genuine OpenSSH Keypair Generator (Ed25519 & RSA-4096/RSA-2048)
//!
//! Produces standard OpenSSH PEM private keys (`-----BEGIN OPENSSH PRIVATE KEY-----`),
//! OpenSSH public keys (`ssh-ed25519 ...` / `ssh-rsa ...`), and exact `SHA256:` fingerprints,
//! 100% compatible with Bitwarden Type 5 `sshKey` items and `ssh -i`.

use rand::rngs::OsRng;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::types::DecryptedSshKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeyAlgorithm {
    Ed25519,
    Rsa2048,
    Rsa4096,
}

fn rsa_to_ssh_keypair(rsa_priv: &rsa::PrivateKey) -> Result<ssh_key::private::RsaKeypair, String> {
    if rsa_priv.primes().len() != 2 {
        return Err("不支持多素数 RSA 密钥".into());
    }
    let n = ssh_key::Mpint::from_positive_bytes(&rsa_priv.n_bytes())
        .map_err(|e| format!("RSA n 转换失败: {e}"))?;
    let e = ssh_key::Mpint::from_positive_bytes(&rsa_priv.e_bytes())
        .map_err(|e| format!("RSA e 转换失败: {e}"))?;
    let d_bytes = Zeroizing::new(rsa_priv.d().to_be_bytes_trimmed_vartime());
    let d = ssh_key::Mpint::from_positive_bytes(&d_bytes)
        .map_err(|e| format!("RSA d 转换失败: {e}"))?;
    let p_bytes = Zeroizing::new(rsa_priv.primes()[0].to_be_bytes_trimmed_vartime());
    let p = ssh_key::Mpint::from_positive_bytes(&p_bytes)
        .map_err(|e| format!("RSA p 转换失败: {e}"))?;
    let q_bytes = Zeroizing::new(rsa_priv.primes()[1].to_be_bytes_trimmed_vartime());
    let q = ssh_key::Mpint::from_positive_bytes(&q_bytes)
        .map_err(|e| format!("RSA q 转换失败: {e}"))?;
    let iqmp_uint = Zeroizing::new(
        rsa_priv
            .crt_coefficient()
            .ok_or_else(|| "RSA CRT 系数计算失败".to_string())?,
    );
    let iqmp_bytes = Zeroizing::new(iqmp_uint.to_be_bytes_trimmed_vartime());
    let iqmp = ssh_key::Mpint::from_positive_bytes(&iqmp_bytes)
        .map_err(|e| format!("RSA iqmp 转换失败: {e}"))?;
    Ok(ssh_key::private::RsaKeypair {
        public: ssh_key::public::RsaPublicKey { n, e },
        private: ssh_key::private::RsaPrivateKey { d, iqmp, p, q },
    })
}

pub fn generate_ssh_keypair(
    algo: SshKeyAlgorithm,
    comment: &str,
) -> Result<DecryptedSshKey, String> {
    let mut rng = OsRng;
    let mut rsa_rng = rand_10::rngs::SysRng;
    let label = if comment.trim().is_empty() {
        "asterwarden"
    } else {
        comment.trim()
    };

    let mut priv_key = match algo {
        SshKeyAlgorithm::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|e| format!("Ed25519 密钥生成失败: {e}"))?,
        SshKeyAlgorithm::Rsa2048 => {
            let rsa_priv = rsa::PrivateKey::new(&mut rsa_rng, 2048)
                .map_err(|e| format!("RSA-2048 密钥生成失败: {e}"))?;
            let keypair = rsa_to_ssh_keypair(&rsa_priv)
                .map_err(|e| format!("RSA-2048 OpenSSH 转换失败: {e}"))?;
            PrivateKey::new(ssh_key::private::KeypairData::Rsa(keypair), label)
                .map_err(|e| format!("RSA-2048 封装失败: {e}"))?
        }
        SshKeyAlgorithm::Rsa4096 => {
            let rsa_priv = rsa::PrivateKey::new(&mut rsa_rng, 4096)
                .map_err(|e| format!("RSA-4096 密钥生成失败: {e}"))?;
            let keypair = rsa_to_ssh_keypair(&rsa_priv)
                .map_err(|e| format!("RSA-4096 OpenSSH 转换失败: {e}"))?;
            PrivateKey::new(ssh_key::private::KeypairData::Rsa(keypair), label)
                .map_err(|e| format!("RSA-4096 封装失败: {e}"))?
        }
    };

    priv_key.set_comment(label);

    let private_pem_zero = priv_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("序列化 OpenSSH 私钥失败: {e}"))?;
    let private_pem = private_pem_zero.as_str().to_string();

    let public_key = priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| format!("序列化 OpenSSH 公钥失败: {e}"))?;

    let key_fingerprint = priv_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    Ok(DecryptedSshKey {
        private_key: private_pem,
        public_key,
        key_fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_ed25519_and_rsa2048_openssh_keys() {
        let ed = generate_ssh_keypair(SshKeyAlgorithm::Ed25519, "test@asterwarden").unwrap();
        assert!(ed.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(ed.public_key.starts_with("ssh-ed25519 "));
        assert!(ed.key_fingerprint.starts_with("SHA256:"));

        let rsa = generate_ssh_keypair(SshKeyAlgorithm::Rsa2048, "rsa@asterwarden").unwrap();
        assert!(rsa.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(rsa.public_key.starts_with("ssh-rsa "));
        assert!(rsa.key_fingerprint.starts_with("SHA256:"));
    }
}
