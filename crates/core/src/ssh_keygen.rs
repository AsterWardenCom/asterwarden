//! Genuine OpenSSH Keypair Generator (Ed25519 & RSA-4096/RSA-2048)
//!
//! Produces standard OpenSSH PEM private keys (`-----BEGIN OPENSSH PRIVATE KEY-----`),
//! OpenSSH public keys (`ssh-ed25519 ...` / `ssh-rsa ...`), and exact `SHA256:` fingerprints,
//! 100% compatible with Bitwarden Type 5 `sshKey` items and `ssh -i`.

use rand::rngs::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

use crate::types::DecryptedSshKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeyAlgorithm {
    Ed25519,
    Rsa2048,
    Rsa4096,
}

pub fn generate_ssh_keypair(
    algo: SshKeyAlgorithm,
    comment: &str,
) -> Result<DecryptedSshKey, String> {
    let mut rng = OsRng;
    let label = if comment.trim().is_empty() {
        "asterwarden"
    } else {
        comment.trim()
    };

    let mut priv_key = match algo {
        SshKeyAlgorithm::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|e| format!("Ed25519 密钥生成失败: {e}"))?,
        SshKeyAlgorithm::Rsa2048 => {
            let rsa_priv = rsa::RsaPrivateKey::new(&mut rng, 2048)
                .map_err(|e| format!("RSA-2048 密钥生成失败: {e}"))?;
            let keypair = ssh_key::private::RsaKeypair::try_from(rsa_priv)
                .map_err(|e| format!("RSA-2048 OpenSSH 转换失败: {e}"))?;
            PrivateKey::new(ssh_key::private::KeypairData::Rsa(keypair), label)
                .map_err(|e| format!("RSA-2048 封装失败: {e}"))?
        }
        SshKeyAlgorithm::Rsa4096 => {
            let rsa_priv = rsa::RsaPrivateKey::new(&mut rng, 4096)
                .map_err(|e| format!("RSA-4096 密钥生成失败: {e}"))?;
            let keypair = ssh_key::private::RsaKeypair::try_from(rsa_priv)
                .map_err(|e| format!("RSA-4096 OpenSSH 转换失败: {e}"))?;
            PrivateKey::new(ssh_key::private::KeypairData::Rsa(keypair), label)
                .map_err(|e| format!("RSA-4096 封装失败: {e}"))?
        }
    };

    priv_key.set_comment(label);

    let private_pem = priv_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("序列化 OpenSSH 私钥失败: {e}"))?
        .to_string();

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
