//! Native & Browser Top-Level HTTPS WebAuthn / Passkey 2FA Bridge (`TwoFactorProviderType = 7`)
//!
//! Features:
//! 1. **Browser Top-Level HTTPS Passkey Channel** (Windows / macOS / Linux):
//!    Opens `{webVault}/webauthn-connector.html#aw_desktop=<base64url>` directly at top-level HTTPS
//!    (zero `http://` iframe TLS errors; uses Chrome's built-in caBLEv2 Phone QR Passkey stack!)
//!    paired with a one-shot authenticated `127.0.0.1:<port>` loopback listener.
//! 2. **Windows Native `webauthn.dll` Channel** (Windows Hello / USB Security Keys) with
//!    `WebAuthNGetCancellationId` + `WebAuthNCancelCurrentOperation` support.
//! 3. **Strict Cancellation & Timeout Discipline**:
//!    Cancelling or timing out immediately shuts down the loopback socket (or cancels the native
//!    Win32 WebAuthN operation), rejecting any late callback at both the network and UI layers.

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
pub struct ParsedWebAuthnChallenge {
    pub challenge_b64url: String,
    pub rp_id: String,
    pub origin: String,
    pub allow_credential_ids: Vec<Vec<u8>>,
    pub timeout_ms: u32,
}

fn decode_b64_any(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| format!("无效的 Base64 凭据编码: {e}"))
}

pub fn validate_browser_url(raw_url: &str) -> Result<url::Url, String> {
    if raw_url.is_empty()
        || raw_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
    {
        return Err("浏览器 URL 包含非法控制字符、空白或引号".into());
    }
    let parsed = url::Url::parse(raw_url).map_err(|e| format!("无效浏览器 URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("浏览器 URL 不允许包含用户信息".into());
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "浏览器 URL 缺少主机名".to_string())?;
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || matches!(host, "127.0.0.1" | "[::1]" | "::1");
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        other => {
            return Err(format!("不允许使用 `{other}` 协议打开外部浏览器"));
        }
    }
    let canonical = parsed.as_str();
    if canonical
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
    {
        return Err("规范化后的浏览器 URL 包含非法字符".into());
    }
    Ok(parsed)
}

pub fn parse_bitwarden_webauthn_challenge(
    provider_data: &Value,
    web_vault_origin: &str,
) -> Result<ParsedWebAuthnChallenge, String> {
    let payload: Value = if let Some(s) = provider_data.as_str() {
        serde_json::from_str(s).map_err(|e| format!("解析 WebAuthn 挑战 JSON 失败: {e}"))?
    } else if let Some(s) = provider_data.get("data").and_then(|v| v.as_str()) {
        serde_json::from_str(s).map_err(|e| format!("解析 WebAuthn data JSON 失败: {e}"))?
    } else if let Some(pk) = provider_data.get("publicKey").filter(|v| v.is_object()) {
        pk.clone()
    } else {
        provider_data.clone()
    };

    let raw_challenge = payload
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "服务器返回的 WebAuthn 挑战缺少 challenge 字段".to_string())?;

    let challenge_bytes = decode_b64_any(raw_challenge)?;
    let challenge_b64url = URL_SAFE_NO_PAD.encode(&challenge_bytes);

    let parsed_url = validate_browser_url(web_vault_origin)?;
    let default_rp_id = parsed_url
        .host_str()
        .ok_or_else(|| "无法从服务器地址解析域名".to_string())?
        .to_string();
    let origin = parsed_url.origin().ascii_serialization();

    let rp_id = match payload.get("rpId").and_then(|v| v.as_str()) {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("服务器返回的 WebAuthn rpId 不能为空".into());
            }
            trimmed.to_string()
        }
        None => default_rp_id.clone(),
    };
    if !asterwarden_core::psl::is_valid_rp_id_for_host(&rp_id, &default_rp_id) {
        return Err(format!(
            "无效或跨站点的 WebAuthn rpId `{rp_id}`（源域名 `{default_rp_id}`）"
        ));
    }

    let mut allow_credential_ids = Vec::new();
    if let Some(arr) = payload.get("allowCredentials").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id_str) = item.get("id").and_then(|v| v.as_str()) {
                if let Ok(bytes) = decode_b64_any(id_str) {
                    if !bytes.is_empty() {
                        allow_credential_ids.push(bytes);
                    }
                }
            }
        }
    }

    let timeout_ms = payload
        .get("timeout")
        .and_then(|v| v.as_u64())
        .map(|t| t.clamp(60_000, 180_000) as u32)
        .unwrap_or(180_000);

    Ok(ParsedWebAuthnChallenge {
        challenge_b64url,
        rp_id,
        origin,
        allow_credential_ids,
        timeout_ms,
    })
}

fn open_system_browser(url: &str) -> Result<(), String> {
    let validated = validate_browser_url(url)?;
    let safe_url = validated.as_str();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", safe_url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("无法打开系统浏览器: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(safe_url)
            .spawn()
            .map_err(|e| format!("无法打开系统浏览器: {e}"))?;
        Ok(())
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(safe_url)
            .spawn()
            .map_err(|e| format!("无法打开系统浏览器: {e}"))?;
        Ok(())
    }
}

/// Cross-platform Top-Level HTTPS Browser Passkey 2FA with strict Cancel & Timeout support.
///
/// Opens `{webVault}/webauthn-connector.html#aw_desktop=<base64url>` directly at top-level HTTPS
/// (so Chrome executes `navigator.credentials.get` on the genuine HTTPS origin with zero iframe
/// TLS errors, unlocking Chrome's native caBLEv2 Phone QR Passkey flow).
///
/// The moment `cancel_rx` fires or `timeout_secs` elapses, the loopback TCP listener is dropped
/// immediately so any late callback is refused at the socket level.
pub async fn perform_browser_webauthn_2fa(
    provider_data: &Value,
    web_vault_base: &str,
    mut cancel_rx: oneshot::Receiver<()>,
    timeout_secs: u64,
) -> Result<String, String> {
    let challenge = parse_bitwarden_webauthn_challenge(provider_data, web_vault_base)?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("无法启动本地 Passkey 回调监听: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();

    let nonce = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );

    let allow_creds: Vec<Value> = challenge
        .allow_credential_ids
        .iter()
        .map(|id| {
            serde_json::json!({
                "type": "public-key",
                "id": URL_SAFE_NO_PAD.encode(id),
            })
        })
        .collect();

    let hash_payload = serde_json::json!({
        "port": port,
        "nonce": nonce,
        "data": {
            "challenge": challenge.challenge_b64url,
            "rpId": challenge.rp_id,
            "timeout": challenge.timeout_ms,
            "userVerification": "preferred",
            "allowCredentials": allow_creds,
        }
    })
    .to_string();

    let encoded_hash = URL_SAFE_NO_PAD.encode(hash_payload.as_bytes());
    let connector_base = web_vault_base.trim_end_matches('/');
    let browser_url = format!("{connector_base}/webauthn-connector.html#aw_desktop={encoded_hash}");

    open_system_browser(&browser_url)?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let expected_origin = challenge.origin.clone();

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("Passkey 验证已超时，已关闭回调监听并拒绝后续响应".into());
        }
        let remain = deadline - now;

        let mut stream = tokio::select! {
            _ = &mut cancel_rx => {
                return Err("已取消本次 Passkey 验证".into());
            }
            res = tokio::time::timeout(remain, listener.accept()) => {
                match res {
                    Ok(Ok((stream, _))) => stream,
                    Ok(Err(e)) => return Err(format!("本地回调监听异常: {e}")),
                    Err(_) => return Err("Passkey 验证已超时，已关闭回调监听并拒绝后续响应".into()),
                }
            }
        };

        let read_limit = remain.min(Duration::from_secs(10));
        let (method, path, origin_hdr, body_bytes) = tokio::select! {
            _ = &mut cancel_rx => {
                return Err("已取消本次 Passkey 验证".into());
            }
            res = tokio::time::timeout(read_limit, read_http_callback_request(&mut stream)) => {
                match res {
                    Ok(Some(req)) => req,
                    _ => continue,
                }
            }
        };

        // Handle CORS / Private Network Access preflight cleanly
        if method == "OPTIONS" {
            if origin_hdr.as_deref().is_some_and(|o| o != expected_origin) {
                let forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(forbidden.as_bytes()).await;
                let _ = stream.shutdown().await;
                continue;
            }
            let preflight = format!(
                "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {expected_origin}\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Private-Network: true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(preflight.as_bytes()).await;
            let _ = stream.shutdown().await;
            continue;
        }

        let cors_headers = format!(
            "Access-Control-Allow-Origin: {expected_origin}\r\nAccess-Control-Allow-Private-Network: true"
        );

        match validate_callback_request(
            &method,
            &path,
            origin_hdr.as_deref(),
            &expected_origin,
            &nonce,
        ) {
            CallbackRoute::Complete => {
                let body = String::from_utf8_lossy(&body_bytes).trim().to_string();
                let ok_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{cors_headers}\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{{\"ok\":true}}"
                );
                let _ = stream.write_all(ok_resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                if !body.is_empty() {
                    return Ok(body);
                }
            }
            CallbackRoute::Cancel => {
                let reason = serde_json::from_slice::<Value>(&body_bytes)
                    .ok()
                    .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_string))
                    .unwrap_or_else(|| "用户已取消本次 Passkey 验证".into());
                let ok_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{cors_headers}\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{{\"ok\":true}}"
                );
                let _ = stream.write_all(ok_resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                return Err(reason);
            }
            CallbackRoute::Forbidden => {
                let forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(forbidden.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
            CallbackRoute::NotFound => {
                let not_found = format!(
                    "HTTP/1.1 404 Not Found\r\n{cors_headers}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(not_found.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CallbackRoute {
    Complete,
    Cancel,
    Forbidden,
    NotFound,
}

fn extract_nonce_query_param(target: &str) -> Option<&str> {
    let (_, query) = target.split_once('?')?;
    let mut found: Option<&str> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "nonce" {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
    }
    found
}

fn validate_callback_request(
    method: &str,
    target: &str,
    origin_hdr: Option<&str>,
    expected_origin: &str,
    expected_nonce: &str,
) -> CallbackRoute {
    if method != "POST" {
        return CallbackRoute::NotFound;
    }
    let route = target.split('?').next().unwrap_or("");
    let is_complete = route == "/complete";
    let is_cancel = route == "/cancel";
    if !is_complete && !is_cancel {
        return CallbackRoute::NotFound;
    }
    if origin_hdr != Some(expected_origin) {
        return CallbackRoute::Forbidden;
    }
    let Some(provided_nonce) = extract_nonce_query_param(target) else {
        return CallbackRoute::Forbidden;
    };
    if !asterwarden_ipc::constant_time_eq(provided_nonce.as_bytes(), expected_nonce.as_bytes()) {
        return CallbackRoute::Forbidden;
    }
    if is_complete {
        CallbackRoute::Complete
    } else {
        CallbackRoute::Cancel
    }
}

async fn read_http_callback_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Option<String>, Vec<u8>)> {
    const MAX_HTTP_BYTES: usize = 128 * 1024;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    while buf.len() < MAX_HTTP_BYTES {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        let take_n = n.min(MAX_HTTP_BYTES - buf.len());
        buf.extend_from_slice(&tmp[..take_n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head_str = String::from_utf8_lossy(&buf[..pos]);
                for line in head_str.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse::<usize>().ok()?.min(MAX_HTTP_BYTES);
                        }
                    }
                }
            }
        }
        if let Some(hend) = header_end {
            if buf.len() >= hend.saturating_add(content_length) {
                break;
            }
        }
    }

    let hend = header_end?;
    let head = String::from_utf8_lossy(&buf[..hend]);
    let mut lines = head.lines();
    let first_line = lines.next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut origin_hdr: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("origin") {
                if origin_hdr.is_some() {
                    // Reject ambiguous duplicate Origin headers
                    return None;
                }
                origin_hdr = Some(v.trim().to_string());
            }
        }
    }

    let body_end = buf.len().min(hend.saturating_add(content_length));
    let body_bytes = buf[hend..body_end].to_vec();
    Some((method, path, origin_hdr, body_bytes))
}

/// Perform native OS Passkey / Security Key assertion (Windows Hello / USB FIDO2) with cancellation.
pub async fn perform_native_webauthn_2fa(
    provider_data: &Value,
    web_vault_origin: &str,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<String, String> {
    let challenge = parse_bitwarden_webauthn_challenge(provider_data, web_vault_origin)?;
    perform_platform_assertion(challenge, cancel_rx).await
}

#[cfg(target_os = "windows")]
async fn perform_platform_assertion(
    challenge: ParsedWebAuthnChallenge,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<String, String> {
    use std::ffi::c_void;
    use std::ptr;

    type HModule = *mut c_void;
    type HWnd = *mut c_void;
    type FarProc = *const c_void;
    type HResult = i32;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lpLibFileName: *const u16,
            hFile: *mut c_void,
            dwFlags: u32,
        ) -> HModule;
        fn GetProcAddress(hModule: HModule, lpProcName: *const u8) -> FarProc;
        fn FreeLibrary(hLibModule: HModule) -> i32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> HWnd;
    }

    #[repr(C)]
    struct WebAuthnClientData {
        dw_version: u32,
        cb_client_data_json: u32,
        pb_client_data_json: *mut u8,
        pwsz_hash_alg_id: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCredential {
        dw_version: u32,
        cb_id: u32,
        pb_id: *mut u8,
        pwsz_credential_type: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCredentials {
        c_credentials: u32,
        p_credentials: *mut WebAuthnCredential,
    }

    #[repr(C)]
    struct WebAuthnCredentialEx {
        dw_version: u32,
        cb_id: u32,
        pb_id: *mut u8,
        pwsz_credential_type: *const u16,
        dw_transports: u32,
    }

    #[repr(C)]
    struct WebAuthnCredentialList {
        c_credentials: u32,
        pp_credentials: *mut *mut WebAuthnCredentialEx,
    }

    #[repr(C)]
    struct WebAuthnExtensions {
        c_extensions: u32,
        p_extensions: *mut c_void,
    }

    #[repr(C)]
    struct WebAuthnGetAssertionOptionsV4 {
        dw_version: u32,
        dw_timeout_milliseconds: u32,
        credential_list: WebAuthnCredentials,
        extensions: WebAuthnExtensions,
        dw_authenticator_attachment: u32,
        dw_user_verification_requirement: u32,
        dw_flags: u32,
        pwsz_u2f_app_id: *const u16,
        pb_u2f_app_id: *mut i32,
        p_cancellation_id: *mut Guid,
        p_allow_credential_list: *mut WebAuthnCredentialList,
    }

    #[repr(C)]
    struct WebAuthnAssertionV1 {
        dw_version: u32,
        cb_authenticator_data: u32,
        pb_authenticator_data: *const u8,
        cb_signature: u32,
        pb_signature: *const u8,
        credential: WebAuthnCredential,
        cb_user_id: u32,
        pb_user_id: *const u8,
    }

    type GetAssertionFn = unsafe extern "system" fn(
        hwnd: HWnd,
        pwsz_rp_id: *const u16,
        p_client_data: *const WebAuthnClientData,
        p_options: *const WebAuthnGetAssertionOptionsV4,
        pp_assertion: *mut *mut WebAuthnAssertionV1,
    ) -> HResult;

    type FreeAssertionFn = unsafe extern "system" fn(p_assertion: *mut WebAuthnAssertionV1);
    type GetCancellationIdFn = unsafe extern "system" fn(p_id: *mut Guid) -> HResult;
    type CancelCurrentOpFn = unsafe extern "system" fn(p_id: *const Guid) -> HResult;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // Create cancellation GUID up front so clicking Cancel immediately dismisses Windows Security!
    let (guid_tx, guid_rx) = oneshot::channel::<Guid>();
    let cancel_watcher = tokio::spawn(async move {
        if let Ok(guid) = guid_rx.await {
            if cancel_rx.await.is_ok() {
                let dll_name = to_wide("webauthn.dll");
                let hmod = unsafe {
                    LoadLibraryExW(
                        dll_name.as_ptr(),
                        ptr::null_mut(),
                        LOAD_LIBRARY_SEARCH_SYSTEM32,
                    )
                };
                if !hmod.is_null() {
                    let cancel_ptr = unsafe {
                        GetProcAddress(hmod, b"WebAuthNCancelCurrentOperation\0".as_ptr())
                    };
                    if !cancel_ptr.is_null() {
                        let cancel_fn: CancelCurrentOpFn =
                            unsafe { std::mem::transmute(cancel_ptr) };
                        let _ = unsafe { cancel_fn(&guid) };
                    }
                    unsafe {
                        FreeLibrary(hmod);
                    }
                }
            }
        }
    });

    let blocking = tokio::task::spawn_blocking(move || {
        let dll_name = to_wide("webauthn.dll");
        let hmod = unsafe {
            LoadLibraryExW(
                dll_name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if hmod.is_null() {
            return Err("当前 Windows 系统未安装 webauthn.dll，请升级 Windows 10/11".into());
        }

        struct LibGuard(HModule);
        impl Drop for LibGuard {
            fn drop(&mut self) {
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
        let _guard = LibGuard(hmod);

        let get_assertion_ptr =
            unsafe { GetProcAddress(hmod, b"WebAuthNAuthenticatorGetAssertion\0".as_ptr()) };
        let free_assertion_ptr =
            unsafe { GetProcAddress(hmod, b"WebAuthNFreeAssertion\0".as_ptr()) };
        let get_cancel_id_ptr =
            unsafe { GetProcAddress(hmod, b"WebAuthNGetCancellationId\0".as_ptr()) };

        if get_assertion_ptr.is_null() || free_assertion_ptr.is_null() {
            return Err("无法加载 Windows WebAuthN API 接口".into());
        }

        let get_assertion: GetAssertionFn = unsafe { std::mem::transmute(get_assertion_ptr) };
        let free_assertion: FreeAssertionFn = unsafe { std::mem::transmute(free_assertion_ptr) };

        let mut cancel_guid = Guid::default();
        let has_guid = if !get_cancel_id_ptr.is_null() {
            let get_cancel_id: GetCancellationIdFn =
                unsafe { std::mem::transmute(get_cancel_id_ptr) };
            let ok = unsafe { get_cancel_id(&mut cancel_guid) == 0 };
            if ok {
                let _ = guid_tx.send(cancel_guid);
            }
            ok
        } else {
            false
        };

        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge.challenge_b64url,
            "origin": challenge.origin,
            "crossOrigin": false,
        })
        .to_string();
        let mut client_data_bytes = client_data_json.into_bytes();

        let hash_alg_w = to_wide("SHA-256");
        let rp_id_w = to_wide(&challenge.rp_id);
        let cred_type_w = to_wide("public-key");

        let client_data = WebAuthnClientData {
            dw_version: 1,
            cb_client_data_json: client_data_bytes.len() as u32,
            pb_client_data_json: client_data_bytes.as_mut_ptr(),
            pwsz_hash_alg_id: hash_alg_w.as_ptr(),
        };

        let mut owned_ids: Vec<Vec<u8>> = challenge.allow_credential_ids.clone();
        let mut cred_ex_vec: Vec<WebAuthnCredentialEx> = owned_ids
            .iter_mut()
            .map(|id| WebAuthnCredentialEx {
                dw_version: 1,
                cb_id: id.len() as u32,
                pb_id: id.as_mut_ptr(),
                pwsz_credential_type: cred_type_w.as_ptr(),
                dw_transports: 0,
            })
            .collect();
        let mut cred_ex_ptrs: Vec<*mut WebAuthnCredentialEx> = cred_ex_vec
            .iter_mut()
            .map(|c| c as *mut WebAuthnCredentialEx)
            .collect();

        let mut allow_list = WebAuthnCredentialList {
            c_credentials: cred_ex_ptrs.len() as u32,
            pp_credentials: if cred_ex_ptrs.is_empty() {
                ptr::null_mut()
            } else {
                cred_ex_ptrs.as_mut_ptr()
            },
        };

        let options = WebAuthnGetAssertionOptionsV4 {
            dw_version: 4,
            dw_timeout_milliseconds: challenge.timeout_ms,
            credential_list: WebAuthnCredentials {
                c_credentials: 0,
                p_credentials: ptr::null_mut(),
            },
            extensions: WebAuthnExtensions {
                c_extensions: 0,
                p_extensions: ptr::null_mut(),
            },
            dw_authenticator_attachment: 0,
            dw_user_verification_requirement: 2,
            dw_flags: 0,
            pwsz_u2f_app_id: ptr::null(),
            pb_u2f_app_id: ptr::null_mut(),
            p_cancellation_id: if has_guid {
                &mut cancel_guid
            } else {
                ptr::null_mut()
            },
            p_allow_credential_list: if cred_ex_ptrs.is_empty() {
                ptr::null_mut()
            } else {
                &mut allow_list
            },
        };

        let hwnd = unsafe { GetForegroundWindow() };
        let mut p_assertion: *mut WebAuthnAssertionV1 = ptr::null_mut();

        let hr = unsafe {
            get_assertion(
                hwnd,
                rp_id_w.as_ptr(),
                &client_data,
                &options,
                &mut p_assertion,
            )
        };

        if hr != 0 || p_assertion.is_null() {
            let code = hr as u32;
            let hint = match code {
                0x800704C7 => "已取消 Windows Passkey 验证".to_string(),
                0x80090036 | 0x8009002E => "验证超时或安全密钥未响应，请重试".to_string(),
                _ => format!("Windows Passkey 验证未完成 (HRESULT 0x{code:08X})"),
            };
            return Err(hint);
        }

        let result = unsafe {
            let a = &*p_assertion;
            let auth_data = if a.pb_authenticator_data.is_null() || a.cb_authenticator_data == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(a.pb_authenticator_data, a.cb_authenticator_data as usize)
            };
            let sig = if a.pb_signature.is_null() || a.cb_signature == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(a.pb_signature, a.cb_signature as usize)
            };
            let cred_id = if a.credential.pb_id.is_null() || a.credential.cb_id == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(a.credential.pb_id, a.credential.cb_id as usize)
            };
            let user_id = if a.pb_user_id.is_null() || a.cb_user_id == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(a.pb_user_id, a.cb_user_id as usize)
            };

            let id_b64 = URL_SAFE_NO_PAD.encode(cred_id);
            let mut resp_obj = serde_json::json!({
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJson": URL_SAFE_NO_PAD.encode(&client_data_bytes),
                "signature": URL_SAFE_NO_PAD.encode(sig),
            });
            if !user_id.is_empty() {
                resp_obj["userHandle"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode(user_id));
            }

            serde_json::json!({
                "id": id_b64,
                "rawId": id_b64,
                "type": "public-key",
                "extensions": {},
                "response": resp_obj,
            })
            .to_string()
        };

        unsafe {
            free_assertion(p_assertion);
        }
        Ok(result)
    })
    .await
    .map_err(|e| format!("Passkey 线程异常: {e}"))?;

    cancel_watcher.abort();
    blocking
}

#[cfg(not(target_os = "windows"))]
async fn perform_platform_assertion(
    _challenge: ParsedWebAuthnChallenge,
    _cancel_rx: oneshot::Receiver<()>,
) -> Result<String, String> {
    Err("当前平台请使用上方「浏览器 Passkey 通道」完成验证".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_browser_url_enforces_https_and_loopback_only() {
        assert!(validate_browser_url("https://vault.example.com/webauthn-connector.html#aw_desktop=abc").is_ok());
        assert!(validate_browser_url("http://127.0.0.1:8080/connector").is_ok());
        assert!(validate_browser_url("http://localhost:8080/connector").is_ok());
        assert!(validate_browser_url("http://[::1]:8080/connector").is_ok());

        for bad in [
            "",
            "file:///C:/Windows/win.ini",
            "smb://attacker.example/share",
            "search-ms:query=passwords",
            "javascript:alert(1)",
            "http://evil.com/phish",
            "https://user:pass@vault.example.com/",
            "https://user@vault.example.com/",
            "https://vault.example.com/a\"b",
            "https://vault.example.com/a\nb",
            "https://vault.example.com/a b",
        ] {
            assert!(
                validate_browser_url(bad).is_err(),
                "expected URL `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn parse_webauthn_challenge_validates_rp_id_against_origin() {
        let valid = parse_bitwarden_webauthn_challenge(
            &serde_json::json!({
                "challenge": "AQIDBA",
                "rpId": "example.com"
            }),
            "https://vault.example.com",
        )
        .expect("parent domain rpId should be accepted");
        assert_eq!(valid.rp_id, "example.com");

        for bad_rp in ["co.uk", "github.io", "evil.com", "127.0.0.1", ""] {
            let err = parse_bitwarden_webauthn_challenge(
                &serde_json::json!({
                    "challenge": "AQIDBA",
                    "rpId": bad_rp
                }),
                "https://vault.example.com",
            );
            assert!(err.is_err(), "expected rpId `{bad_rp}` to be rejected");
        }

        // Also reject non-HTTPS non-loopback origin
        assert!(parse_bitwarden_webauthn_challenge(
            &serde_json::json!({ "challenge": "AQIDBA" }),
            "http://vault.example.com",
        )
        .is_err());
    }

    #[test]
    fn callback_request_enforces_exact_origin_and_strict_nonce_param() {
        let expected_origin = "https://vault.example.com";
        let expected_nonce = "abc123def456";

        assert_eq!(
            validate_callback_request(
                "POST",
                "/complete?nonce=abc123def456",
                Some(expected_origin),
                expected_origin,
                expected_nonce,
            ),
            CallbackRoute::Complete
        );
        assert_eq!(
            validate_callback_request(
                "POST",
                "/cancel?foo=bar&nonce=abc123def456",
                Some(expected_origin),
                expected_origin,
                expected_nonce,
            ),
            CallbackRoute::Cancel
        );

        // Substring / prefix tricks and duplicate nonce rejected
        for bad_target in [
            "/complete?other=abc123def456",
            "/complete?nonce=abc123def456_extra",
            "/complete?nonce=abc123def456&nonce=abc123def456",
            "/complete/extra?nonce=abc123def456",
            "/complete",
        ] {
            let route = validate_callback_request(
                "POST",
                bad_target,
                Some(expected_origin),
                expected_origin,
                expected_nonce,
            );
            assert_ne!(route, CallbackRoute::Complete, "must reject {bad_target}");
        }

        // Missing or mismatched Origin rejected
        for bad_origin in [
            None,
            Some("http://vault.example.com"),
            Some("https://vault.example.com.evil.com"),
            Some("https://evil.com"),
        ] {
            assert_eq!(
                validate_callback_request(
                    "POST",
                    "/complete?nonce=abc123def456",
                    bad_origin,
                    expected_origin,
                    expected_nonce,
                ),
                CallbackRoute::Forbidden,
                "must reject origin {bad_origin:?}"
            );
        }
    }
}
