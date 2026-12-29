//! Built-in OpenSSH Agent Protocol Server (`PROTOCOL.agent`)
//!
//! Serves unlocked Bitwarden Type 5 SSH Keys (`Ed25519` & `RSA`) over:
//! - Windows Named Pipe: `\\.\pipe\asterwarden-ssh-agent` (or `\\.\pipe\openssh-ssh-agent`)
//! - macOS / Linux Unix Socket: `<data_dir>/asterwarden-ssh.sock`
//!
//! Security Model (1Password-style):
//! - Private keys stay inside `asterwarden-engine` RAM and NEVER touch disk or clipboard.
//! - Every `SSH_AGENTC_SIGN_REQUEST` sends a live approval prompt to the Desktop UI;
//!   signing only proceeds when the user explicitly clicks "批准签名" (60s timeout).

use asterwarden_core::{CipherType, VaultService, VaultStatus};
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use ssh_key::{PrivateKey, PublicKey};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Mutex};

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSignApprovalRequest {
    pub request_id: String,
    pub key_name: String,
    pub fingerprint: String,
    pub algorithm: String,
}

pub type ApprovalMap = Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>;

pub fn default_agent_endpoint() -> String {
    #[cfg(target_os = "windows")]
    {
        r"\\.\pipe\asterwarden-ssh-agent".into()
    }
    #[cfg(not(target_os = "windows"))]
    {
        asterwarden_core::store::data_dir()
            .join("asterwarden-ssh.sock")
            .display()
            .to_string()
    }
}

pub fn spawn_ssh_agent(
    vault: Arc<Mutex<VaultService>>,
    approvals: ApprovalMap,
    event_tx: mpsc::UnboundedSender<serde_json::Value>,
    mut stop_rx: watch::Receiver<bool>,
) -> String {
    let endpoint = default_agent_endpoint();
    let ep_clone = endpoint.clone();

    tokio::spawn(async move {
        #[cfg(target_os = "windows")]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let mut first = true;
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let server = ServerOptions::new()
                    .first_pipe_instance(first)
                    .create(&ep_clone);
                first = false;
                let Ok(pipe) = server else {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                };
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = pipe.connect() => {
                        if res.is_ok() {
                            let v = Arc::clone(&vault);
                            let a = Arc::clone(&approvals);
                            let tx = event_tx.clone();
                            tokio::spawn(async move {
                                let _ = serve_agent_connection(pipe, v, a, tx).await;
                            });
                        }
                    }
                }
            }
        }

        #[cfg(unix)]
        {
            use tokio::net::UnixListener;
            let _ = std::fs::remove_file(&ep_clone);
            let Ok(listener) = UnixListener::bind(&ep_clone) else {
                return;
            };
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&ep_clone, std::fs::Permissions::from_mode(0o600));
            }
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => {
                        if let Ok((stream, _)) = res {
                            let v = Arc::clone(&vault);
                            let a = Arc::clone(&approvals);
                            let tx = event_tx.clone();
                            tokio::spawn(async move {
                                let _ = serve_agent_connection(stream, v, a, tx).await;
                            });
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&ep_clone);
        }
    });

    endpoint
}

fn write_ssh_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn read_ssh_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos + 4 > buf.len() {
        return None;
    }
    let len = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
    *pos += 4;
    if *pos + len > buf.len() {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some(slice)
}

async fn send_packet<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> std::io::Result<()> {
    w.write_all(&(payload.len() as u32).to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

async fn serve_agent_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    vault: Arc<Mutex<VaultService>>,
    approvals: ApprovalMap,
    event_tx: mpsc::UnboundedSender<serde_json::Value>,
) -> std::io::Result<()> {
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 256 * 1024 {
            break;
        }
        let mut msg = vec![0u8; msg_len];
        if stream.read_exact(&mut msg).await.is_err() {
            break;
        }

        let msg_type = msg[0];
        let body = &msg[1..];

        if matches!(
            msg_type,
            SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST
        ) && vault.lock().await.status() == VaultStatus::Locked
        {
            let _ = event_tx.send(serde_json::json!({"event":"ssh_unlock_request","data":null}));
            // Wait without retaining a vault lock. Signing still needs explicit approval.
            for _ in 0..120 {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                if vault.lock().await.status() != VaultStatus::Locked {
                    break;
                }
            }
        }
        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let identities = collect_ssh_identities(&vault).await;
                let mut reply = Vec::new();
                reply.push(SSH_AGENT_IDENTITIES_ANSWER);
                reply.extend_from_slice(&(identities.len() as u32).to_be_bytes());
                for (blob, comment) in identities {
                    write_ssh_bytes(&mut reply, &blob);
                    write_ssh_bytes(&mut reply, comment.as_bytes());
                }
                send_packet(&mut stream, &reply).await?;
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let mut pos = 0usize;
                let Some(key_blob) = read_ssh_bytes(body, &mut pos) else {
                    send_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
                    continue;
                };
                let Some(data) = read_ssh_bytes(body, &mut pos) else {
                    send_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
                    continue;
                };
                let flags = if pos + 4 <= body.len() {
                    u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap_or([0; 4]))
                } else {
                    0
                };

                match handle_sign_request(key_blob, data, flags, &vault, &approvals, &event_tx).await
                {
                    Some(sig_blob) => {
                        let mut reply = Vec::new();
                        reply.push(SSH_AGENT_SIGN_RESPONSE);
                        write_ssh_bytes(&mut reply, &sig_blob);
                        send_packet(&mut stream, &reply).await?;
                    }
                    None => {
                        send_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
                    }
                }
            }
            _ => {
                send_packet(&mut stream, &[SSH_AGENT_FAILURE]).await?;
            }
        }
    }
    Ok(())
}

fn is_ssh_agent_allowed(item: &asterwarden_core::VaultItem) -> bool {
    if item.cipher_type != CipherType::SshKey || item.archived_date.is_some() {
        return false;
    }
    !item.fields.iter().any(|f| {
        f.name.eq_ignore_ascii_case("aw:ssh_agent")
            && matches!(
                f.value.trim().to_ascii_lowercase().as_str(),
                "false" | "0" | "off" | "no"
            )
    })
}

async fn collect_ssh_identities(vault: &Arc<Mutex<VaultService>>) -> Vec<(Vec<u8>, String)> {
    let svc = vault.lock().await;
    if svc.status() != VaultStatus::Unlocked {
        return Vec::new();
    }
    let mut out = Vec::new();
    for item in &svc.items {
        if !is_ssh_agent_allowed(item) {
            continue;
        }
        let Some(ssh) = &item.ssh_key else { continue };
        let pub_key = if !ssh.public_key.trim().is_empty() {
            PublicKey::from_openssh(ssh.public_key.trim()).ok()
        } else {
            PrivateKey::from_openssh(ssh.private_key.trim())
                .ok()
                .map(|pk| pk.public_key().clone())
        };
        if let Some(pk) = pub_key {
            if let Ok(blob) = pk.to_bytes() {
                out.push((blob, item.name.clone()));
            }
        }
    }
    out
}

async fn handle_sign_request(
    requested_blob: &[u8],
    data: &[u8],
    flags: u32,
    vault: &Arc<Mutex<VaultService>>,
    approvals: &ApprovalMap,
    event_tx: &mpsc::UnboundedSender<serde_json::Value>,
) -> Option<Vec<u8>> {
    // Find matching SSH PrivateKey in unlocked vault
    let found = {
        let svc = vault.lock().await;
        if svc.status() != VaultStatus::Unlocked {
            return None;
        }
        let mut matched = None;
        for item in &svc.items {
            if !is_ssh_agent_allowed(item) {
                continue;
            }
            let Some(ssh) = &item.ssh_key else { continue };
            let Ok(priv_key) = PrivateKey::from_openssh(ssh.private_key.trim()) else {
                continue;
            };
            if let Ok(blob) = priv_key.public_key().to_bytes() {
                if blob.as_slice() == requested_blob {
                    matched = Some((
                        svc.lock_generation(),
                        svc.active_account_id().map(str::to_string),
                        item.name.clone(),
                        priv_key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
                        priv_key.algorithm().to_string(),
                        priv_key,
                    ));
                    break;
                }
            }
        }
        matched
    };

    let (lock_gen, account_id, key_name, fingerprint, algorithm, priv_key) = found?;

    // Prompt Desktop UI for explicit user approval before signing!
    let request_id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = oneshot::channel::<bool>();
    approvals.lock().await.insert(request_id.clone(), tx);

    let req_evt = SshSignApprovalRequest {
        request_id: request_id.clone(),
        key_name,
        fingerprint,
        algorithm,
    };
    let _ = event_tx.send(serde_json::json!({
        "event": "ssh_sign_request",
        "data": req_evt,
    }));

    let approved = tokio::time::timeout(std::time::Duration::from_secs(60), rx)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(false);
    approvals.lock().await.remove(&request_id);

    if !approved {
        return None;
    }

    // Re-verify the vault stayed unlocked on the same account (without locking) and the key still exists.
    // Background syncs of the same unlocked session do not bump `lock_generation()`.
    {
        let svc = vault.lock().await;
        if svc.status() != VaultStatus::Unlocked
            || svc.lock_generation() != lock_gen
            || svc.active_account_id() != account_id.as_deref()
        {
            return None;
        }
        let key_still_active = svc.items.iter().any(|item| {
            if !is_ssh_agent_allowed(item) {
                return false;
            }
            let Some(ssh) = &item.ssh_key else { return false };
            PrivateKey::from_openssh(ssh.private_key.trim())
                .ok()
                .and_then(|pk| pk.public_key().to_bytes().ok())
                .is_some_and(|blob| blob.as_slice() == requested_blob)
        });
        if !key_still_active {
            return None;
        }
    }

    // Perform cryptographic SSH signature in memory
    match priv_key.key_data() {
        ssh_key::private::KeypairData::Ed25519(kp) => {
            use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
            let sk = EdSigningKey::from_bytes(&kp.private.to_bytes());
            let sig = sk.sign(data);
            let mut out = Vec::new();
            write_ssh_bytes(&mut out, b"ssh-ed25519");
            write_ssh_bytes(&mut out, &sig.to_bytes());
            Some(out)
        }
        ssh_key::private::KeypairData::Rsa(kp) => {
            let rsa_priv = rsa::RsaPrivateKey::try_from(kp).ok()?;
            let mut rng = rand::rngs::OsRng;
            let mut out = Vec::new();
            if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                let sk = SigningKey::<Sha512>::new(rsa_priv);
                let sig = sk.sign_with_rng(&mut rng, data);
                write_ssh_bytes(&mut out, b"rsa-sha2-512");
                write_ssh_bytes(&mut out, &sig.to_bytes());
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                let sk = SigningKey::<Sha256>::new(rsa_priv);
                let sig = sk.sign_with_rng(&mut rng, data);
                write_ssh_bytes(&mut out, b"rsa-sha2-256");
                write_ssh_bytes(&mut out, &sig.to_bytes());
            } else {
                let sk = SigningKey::<Sha1>::new(rsa_priv);
                let sig = sk.sign_with_rng(&mut rng, data);
                write_ssh_bytes(&mut out, b"ssh-rsa");
                write_ssh_bytes(&mut out, &sig.to_bytes());
            }
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::is_ssh_agent_allowed;
    use asterwarden_core::{CipherType, DecryptedField, VaultItem};

    fn make_ssh_item(fields: Vec<DecryptedField>, archived: bool) -> VaultItem {
        VaultItem {
            id: "ssh-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::SshKey,
            name: "GitHub Key".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields,
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: archived.then(|| "2026-01-01T00:00:00Z".into()),
            local_version: None,
        }
    }

    #[test]
    fn ssh_agent_respects_per_key_field_and_archive() {
        assert!(is_ssh_agent_allowed(&make_ssh_item(vec![], false)));
        assert!(is_ssh_agent_allowed(&make_ssh_item(
            vec![DecryptedField {
                name: "aw:ssh_agent".into(),
                value: "true".into(),
                hidden: false,
                field_type: 0,
                linked_id: None,
            }],
            false
        )));
        assert!(!is_ssh_agent_allowed(&make_ssh_item(
            vec![DecryptedField {
                name: "aw:ssh_agent".into(),
                value: "false".into(),
                hidden: false,
                field_type: 0,
                linked_id: None,
            }],
            false
        )));
        assert!(!is_ssh_agent_allowed(&make_ssh_item(vec![], true)));
    }
}
