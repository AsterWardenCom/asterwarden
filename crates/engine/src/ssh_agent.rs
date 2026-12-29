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
use rsa::sha2::{Sha256, Sha512};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use ssh_key::{PrivateKey, PublicKey};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use zeroize::Zeroizing;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;
const MAX_PENDING_SSH_APPROVALS: usize = 8;

#[derive(Debug, Clone, Default)]
struct PeerInfo {
    pid: Option<u32>,
    process: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSignApprovalRequest {
    pub request_id: String,
    pub key_name: String,
    pub fingerprint: String,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_process: Option<String>,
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

#[cfg(target_os = "windows")]
mod win_pipe_security {
    use std::ffi::c_void;
    use std::ptr;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    pub struct SecurityAttributes {
        pub n_length: u32,
        pub lp_security_descriptor: *mut c_void,
        pub b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    pub struct OwnedSecurityDescriptor {
        sd: *mut c_void,
    }

    // Security descriptor buffer is self-relative and immutable after creation.
    unsafe impl Send for OwnedSecurityDescriptor {}
    unsafe impl Sync for OwnedSecurityDescriptor {}

    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                unsafe {
                    LocalFree(self.sd);
                }
            }
        }
    }

    impl OwnedSecurityDescriptor {
        pub fn as_security_attributes(&self) -> SecurityAttributes {
            SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: self.sd,
                b_inherit_handle: 0,
            }
        }

        pub fn for_current_user() -> Result<Self, String> {
            let sddl = build_current_user_pipe_sddl()?;
            let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: *mut c_void = ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { sd })
        }
    }

    pub fn build_current_user_pipe_sddl() -> Result<String, String> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(format!(
                "GetTokenInformation size query failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        if (buf.len()) < std::mem::size_of::<TokenUser>() {
            return Err("TokenUser buffer too small".into());
        }
        let token_user = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        if token_user.user.sid.is_null() {
            return Err("TokenUser SID is null".into());
        }

        let mut sid_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut sid_ptr) };
        if ok == 0 || sid_ptr.is_null() {
            return Err(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _sid_guard = LocalAllocGuard(sid_ptr.cast());

        let mut len = 0usize;
        while len < 1024 && unsafe { *sid_ptr.add(len) } != 0 {
            len += 1;
        }
        let sid_slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
        let sid_str =
            String::from_utf16(sid_slice).map_err(|e| format!("Invalid SID UTF-16: {e}"))?;
        if !sid_str.starts_with("S-1-")
            || !sid_str
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
        {
            return Err("Unexpected SID string format".into());
        }
        Ok(format!("D:(A;;GA;;;{sid_str})"))
    }
}

#[cfg(target_os = "windows")]
fn create_pipe_with_anti_squat(
    endpoint: &str,
    first: &mut bool,
    sd: &win_pipe_security::OwnedSecurityDescriptor,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(*first).reject_remote_clients(true);
    let mut sa = sd.as_security_attributes();
    let pipe = unsafe {
        opts.create_with_security_attributes_raw(
            endpoint,
            (&mut sa as *mut win_pipe_security::SecurityAttributes).cast(),
        )
    }?;
    // Only clear `first` AFTER `create*()` succeeds so an attacker squatting the pipe
    // cannot force us to retry with `first_pipe_instance(false)`.
    *first = false;
    Ok(pipe)
}

#[cfg(unix)]
fn bind_hardened_unix_socket(path: &std::path::Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use tokio::net::UnixListener;

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SSH socket path has no parent directory",
        )
    })?;
    if !parent.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing SSH socket parent symlink or non-directory",
        ));
    }
    // Enforce 0o700 on parent BEFORE bind() to prevent bind->chmod race window.
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing to remove symlink at SSH socket path",
            ));
        }
        if ft.is_socket() || ft.is_file() {
            std::fs::remove_file(path)?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Unexpected non-socket entry at SSH socket path",
            ));
        }
    }

    let listener = UnixListener::bind(path)?;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(listener)
}

#[cfg(target_os = "windows")]
fn peer_info_from_windows_pipe(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> PeerInfo {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            process: *mut c_void,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) };
    if ok == 0 || pid == 0 {
        return PeerInfo::default();
    }

    let mut process = None;
    let h_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !h_proc.is_null() {
        let mut buf = vec![0u16; 512];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(h_proc, 0, buf.as_mut_ptr(), &mut len) } != 0
            && len > 0
        {
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            process = std::path::Path::new(&full)
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string);
        }
        unsafe {
            CloseHandle(h_proc);
        }
    }

    PeerInfo {
        pid: Some(pid),
        process,
    }
}

#[cfg(unix)]
fn peer_info_from_unix_stream(stream: &tokio::net::UnixStream) -> PeerInfo {
    let pid = stream
        .peer_cred()
        .ok()
        .and_then(|cred| cred.pid())
        .and_then(|p| u32::try_from(p).ok());
    let process = pid.and_then(|p| {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string(format!("/proc/{p}/comm"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = p;
            None
        }
    });
    PeerInfo { pid, process }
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
            let Ok(sec_desc) = win_pipe_security::OwnedSecurityDescriptor::for_current_user()
            else {
                return;
            };
            let mut first = true;
            let mut consecutive_first_failures = 0u32;
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let server = create_pipe_with_anti_squat(&ep_clone, &mut first, &sec_desc);
                let Ok(pipe) = server else {
                    if first {
                        consecutive_first_failures += 1;
                        if consecutive_first_failures >= 10 {
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                };
                consecutive_first_failures = 0;
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = pipe.connect() => {
                        if res.is_ok() {
                            let peer = peer_info_from_windows_pipe(&pipe);
                            let v = Arc::clone(&vault);
                            let a = Arc::clone(&approvals);
                            let tx = event_tx.clone();
                            tokio::spawn(async move {
                                let _ = serve_agent_connection(pipe, peer, v, a, tx).await;
                            });
                        }
                    }
                }
            }
        }

        #[cfg(unix)]
        {
            let sock_path = std::path::PathBuf::from(&ep_clone);
            let Ok(listener) = bind_hardened_unix_socket(&sock_path) else {
                return;
            };
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => {
                        if let Ok((stream, _)) = res {
                            let peer = peer_info_from_unix_stream(&stream);
                            let v = Arc::clone(&vault);
                            let a = Arc::clone(&approvals);
                            let tx = event_tx.clone();
                            tokio::spawn(async move {
                                let _ = serve_agent_connection(stream, peer, v, a, tx).await;
                            });
                        }
                    }
                }
            }
            if std::fs::symlink_metadata(&sock_path).is_ok_and(|m| !m.file_type().is_symlink()) {
                let _ = std::fs::remove_file(&sock_path);
            }
        }
    });

    endpoint
}

fn write_ssh_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn read_ssh_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let header_end = pos.checked_add(4)?;
    if header_end > buf.len() {
        return None;
    }
    let len = u32::from_be_bytes(buf[*pos..header_end].try_into().ok()?) as usize;
    *pos = header_end;
    let data_end = pos.checked_add(len)?;
    if data_end > buf.len() {
        return None;
    }
    let slice = &buf[*pos..data_end];
    *pos = data_end;
    Some(slice)
}

async fn send_packet<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> std::io::Result<()> {
    w.write_all(&(payload.len() as u32).to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

async fn serve_agent_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: PeerInfo,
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

                match handle_sign_request(key_blob, data, flags, &peer, &vault, &approvals, &event_tx)
                    .await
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
    if item.cipher_type != CipherType::SshKey
        || item.reprompt
        || item.deleted_date.is_some()
        || item.archived_date.is_some()
    {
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

fn requested_signature_algorithm(priv_key: &PrivateKey, flags: u32) -> Option<&'static str> {
    match priv_key.key_data() {
        ssh_key::private::KeypairData::Ed25519(_) => Some("ssh-ed25519"),
        ssh_key::private::KeypairData::Rsa(_) => {
            if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                Some("rsa-sha2-512")
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                Some("rsa-sha2-256")
            } else {
                // Reject legacy SHA-1 (`ssh-rsa`, flags == 0) by default.
                None
            }
        }
        _ => None,
    }
}

fn rsa_private_key_from_ssh(kp: &ssh_key::private::RsaKeypair) -> Option<rsa::PrivateKey> {
    let n = rsa::BoxedUint::from_be_slice_vartime(kp.public.n.as_positive_bytes()?);
    let e = rsa::BoxedUint::from_be_slice_vartime(kp.public.e.as_positive_bytes()?);
    let d_bytes = Zeroizing::new(kp.private.d.as_positive_bytes()?.to_vec());
    let p_bytes = Zeroizing::new(kp.private.p.as_positive_bytes()?.to_vec());
    let q_bytes = Zeroizing::new(kp.private.q.as_positive_bytes()?.to_vec());
    let d = rsa::BoxedUint::from_be_slice_vartime(&d_bytes);
    let p = rsa::BoxedUint::from_be_slice_vartime(&p_bytes);
    let q = rsa::BoxedUint::from_be_slice_vartime(&q_bytes);
    let key = rsa::PrivateKey::from_components(n, e, d, vec![p, q]).ok()?;
    if key.size().saturating_mul(8) >= 2048 {
        Some(key)
    } else {
        None
    }
}

fn sign_ssh_key_data(priv_key: &PrivateKey, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    match priv_key.key_data() {
        ssh_key::private::KeypairData::Ed25519(kp) => {
            use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
            let sk_bytes = Zeroizing::new(kp.private.to_bytes());
            let sk = EdSigningKey::from_bytes(&sk_bytes);
            let sig = sk.sign(data);
            let mut out = Vec::new();
            write_ssh_bytes(&mut out, b"ssh-ed25519");
            write_ssh_bytes(&mut out, &sig.to_bytes());
            Some(out)
        }
        ssh_key::private::KeypairData::Rsa(kp) => {
            let rsa_priv = rsa_private_key_from_ssh(kp)?;
            let mut out = Vec::new();
            if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                let sk = SigningKey::<Sha512>::new(rsa_priv);
                let sig = sk.try_sign(data).ok()?;
                write_ssh_bytes(&mut out, b"rsa-sha2-512");
                write_ssh_bytes(&mut out, &sig.to_bytes());
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                let sk = SigningKey::<Sha256>::new(rsa_priv);
                let sig = sk.try_sign(data).ok()?;
                write_ssh_bytes(&mut out, b"rsa-sha2-256");
                write_ssh_bytes(&mut out, &sig.to_bytes());
            } else {
                return None;
            }
            Some(out)
        }
        _ => None,
    }
}

async fn try_insert_pending_approval(
    approvals: &ApprovalMap,
    request_id: String,
    tx: oneshot::Sender<bool>,
) -> bool {
    let mut map = approvals.lock().await;
    if map.len() >= MAX_PENDING_SSH_APPROVALS {
        return false;
    }
    map.insert(request_id, tx);
    true
}

async fn handle_sign_request(
    requested_blob: &[u8],
    data: &[u8],
    flags: u32,
    peer: &PeerInfo,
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
                    let sig_alg = requested_signature_algorithm(&priv_key, flags)?;
                    matched = Some((
                        svc.lock_generation(),
                        svc.active_account_id().map(str::to_string),
                        item.name.clone(),
                        priv_key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
                        sig_alg.to_string(),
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
    if !try_insert_pending_approval(approvals, request_id.clone(), tx).await {
        return None;
    }

    let req_evt = SshSignApprovalRequest {
        request_id: request_id.clone(),
        key_name,
        fingerprint,
        algorithm,
        peer_pid: peer.pid,
        peer_process: peer.process.clone(),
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
    sign_ssh_key_data(&priv_key, data, flags)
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

        let mut reprompt_item = make_ssh_item(vec![], false);
        reprompt_item.reprompt = true;
        assert!(!is_ssh_agent_allowed(&reprompt_item));

        let mut trashed_item = make_ssh_item(vec![], false);
        trashed_item.deleted_date = Some("2026-01-02T00:00:00Z".into());
        assert!(!is_ssh_agent_allowed(&trashed_item));
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_pipe_dacl_and_anti_squat_never_downgrade_first_flag() {
        use super::win_pipe_security::{build_current_user_pipe_sddl, OwnedSecurityDescriptor};
        use super::create_pipe_with_anti_squat;
        use tokio::net::windows::named_pipe::ServerOptions;

        let sddl = build_current_user_pipe_sddl().expect("current user SID SDDL");
        assert!(
            sddl.starts_with("D:(A;;GA;;;S-1-"),
            "unexpected SDDL: {sddl}"
        );
        let sd = OwnedSecurityDescriptor::for_current_user().expect("security descriptor");

        let pipe_name = format!(
            r"\\.\pipe\asterwarden-test-antisquat-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );

        // Simulate an attacker pre-creating (squatting) the pipe name before our engine starts.
        let squatter = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .expect("squatter pipe");

        let mut first = true;
        let err = create_pipe_with_anti_squat(&pipe_name, &mut first, &sd)
            .expect_err("occupied pipe must fail when first=true");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            first,
            "first flag MUST remain true on create failure so we never attach to a squatted pipe"
        );

        drop(squatter);

        // Once clear, creating the genuine first instance succeeds and flips first -> false.
        let genuine_first = create_pipe_with_anti_squat(&pipe_name, &mut first, &sd)
            .expect("clean pipe creation succeeds");
        assert!(!first);

        // Subsequent instances can now be created with first == false while first is open.
        let second = create_pipe_with_anti_squat(&pipe_name, &mut first, &sd)
            .expect("second instance while genuine first is active");
        drop(second);
        drop(genuine_first);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_enforces_0700_dir_and_0600_socket_and_rejects_symlinks() {
        use super::bind_hardened_unix_socket;
        use std::os::unix::fs::PermissionsExt;

        // Use a short `/tmp` directory so the socket path stays well below macOS's 104-byte SUN_LEN
        // limit (macOS `std::env::temp_dir()` under `/var/folders/.../T/` already consumes ~50 bytes).
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let base = std::path::PathBuf::from("/tmp").join(format!(
            "aw-s-{}-{}",
            std::process::id(),
            short_id
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sock_path = base.join("a.sock");
        let listener = bind_hardened_unix_socket(&sock_path).expect("bind hardened unix socket");
        let dir_mode = std::fs::symlink_metadata(&base).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
        drop(listener);
        let _ = std::fs::remove_file(&sock_path);

        let target = base.join("real");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, &sock_path).unwrap();
        assert!(bind_hardened_unix_socket(&sock_path).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn read_ssh_bytes_prevents_integer_overflow() {
        let buf = [0u8, 0, 0, 4, b't', b'e', b's', b't'];
        let mut pos = 0usize;
        assert_eq!(super::read_ssh_bytes(&buf, &mut pos), Some(&b"test"[..]));
        assert_eq!(pos, 8);

        let mut overflow_pos = usize::MAX - 2;
        assert_eq!(super::read_ssh_bytes(&buf, &mut overflow_pos), None);

        let huge_len = [0xFFu8, 0xFF, 0xFF, 0xFF, 0x01];
        let mut pos2 = 0usize;
        assert_eq!(super::read_ssh_bytes(&huge_len, &mut pos2), None);
    }

    #[tokio::test]
    async fn pending_approvals_enforces_concurrency_cap() {
        let approvals: super::ApprovalMap = Default::default();
        let mut rxs = Vec::new();
        for i in 0..super::MAX_PENDING_SSH_APPROVALS {
            let (tx, rx) = tokio::sync::oneshot::channel();
            assert!(
                super::try_insert_pending_approval(&approvals, format!("req-{i}"), tx).await,
                "approval {i} within cap should succeed"
            );
            rxs.push(rx);
        }
        let (tx_extra, _rx_extra) = tokio::sync::oneshot::channel();
        assert!(
            !super::try_insert_pending_approval(&approvals, "req-extra".into(), tx_extra).await,
            "approval beyond MAX_PENDING_SSH_APPROVALS must be rejected"
        );
    }

    #[test]
    fn rsa_ssh_signing_rejects_flags_zero_sha1_and_signs_sha2_with_rsa_0_10() {
        use asterwarden_core::ssh_keygen::{generate_ssh_keypair, SshKeyAlgorithm};
        let kp = generate_ssh_keypair(SshKeyAlgorithm::Rsa2048, "test").expect("rsa2048");
        let priv_key = super::PrivateKey::from_openssh(&kp.private_key).expect("parse openssh");

        // flags == 0 (legacy ssh-rsa SHA-1) MUST be rejected by default
        assert_eq!(super::requested_signature_algorithm(&priv_key, 0), None);
        assert!(super::sign_ssh_key_data(&priv_key, b"payload", 0).is_none());

        // SHA2-256 and SHA2-512 succeed using rsa 0.10.0
        assert_eq!(
            super::requested_signature_algorithm(&priv_key, super::SSH_AGENT_RSA_SHA2_256),
            Some("rsa-sha2-256")
        );
        let sig256 = super::sign_ssh_key_data(&priv_key, b"payload", super::SSH_AGENT_RSA_SHA2_256)
            .expect("rsa-sha2-256 signature");
        let mut pos = 0usize;
        assert_eq!(
            super::read_ssh_bytes(&sig256, &mut pos),
            Some(&b"rsa-sha2-256"[..])
        );
        assert!(super::read_ssh_bytes(&sig256, &mut pos).is_some_and(|s| s.len() == 256));

        assert_eq!(
            super::requested_signature_algorithm(&priv_key, super::SSH_AGENT_RSA_SHA2_512),
            Some("rsa-sha2-512")
        );
        let sig512 = super::sign_ssh_key_data(&priv_key, b"payload", super::SSH_AGENT_RSA_SHA2_512)
            .expect("rsa-sha2-512 signature");
        let mut pos2 = 0usize;
        assert_eq!(
            super::read_ssh_bytes(&sig512, &mut pos2),
            Some(&b"rsa-sha2-512"[..])
        );
        assert!(super::read_ssh_bytes(&sig512, &mut pos2).is_some_and(|s| s.len() == 256));
    }
}
