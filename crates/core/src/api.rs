//! Official Bitwarden Cloud (US/EU) & Self-Hosted / Vaultwarden Async REST Client

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use std::collections::HashMap;
use thiserror::Error;
use url::Url;

use crate::crypto::to_url_safe_base64;
use crate::types::{
    AuthChallenge, KdfConfig, RawCipher, RawFolder, RawSend, ResolvedEndpoints, ServerConfig,
    ServerPreset, SyncResponse,
};

#[cfg(any(target_os = "android", target_os = "ios"))]
const CLIENT_NAME: &str = "mobile";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const CLIENT_NAME: &str = "desktop";
// Protocol capabilities are independent of CARGO_PKG_VERSION.
const CLIENT_VERSION: &str = "2025.2.0";
#[cfg(feature = "v2-preview")]
const V2_READ_VERSION: &str = "2026.10.2";

#[cfg(target_os = "android")]
const DEVICE_TYPE: &str = "0"; // Android
#[cfg(target_os = "android")]
const DEVICE_NAME: &str = "android";
#[cfg(target_os = "ios")]
const DEVICE_TYPE: &str = "1"; // iOS
#[cfg(target_os = "ios")]
const DEVICE_NAME: &str = "ios";
#[cfg(target_os = "windows")]
const DEVICE_TYPE: &str = "6"; // WindowsDesktop
#[cfg(target_os = "windows")]
const DEVICE_NAME: &str = "windows";
#[cfg(target_os = "macos")]
const DEVICE_TYPE: &str = "7"; // macOSDesktop
#[cfg(target_os = "macos")]
const DEVICE_NAME: &str = "macos";
#[cfg(all(
    not(target_os = "windows"),
    not(target_os = "macos"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
const DEVICE_TYPE: &str = "8"; // LinuxDesktop
#[cfg(all(
    not(target_os = "windows"),
    not(target_os = "macos"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
const DEVICE_NAME: &str = "linux";

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("无效服务器地址: {0}")]
    InvalidServer(String),
    #[error("网络请求失败: {0}")]
    Network(#[from] reqwest::Error),
    #[error("登录会话已过期 (401)")]
    Unauthorized,
    #[error("资源不存在 (404)")]
    NotFound,
    #[error("服务器返回错误: HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("服务器返回错误: {0}")]
    Server(String),
    #[error("JSON 解析失败: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn resolve_endpoints(server: &ServerConfig) -> Result<ResolvedEndpoints, ApiError> {
    match server.preset {
        ServerPreset::Us => Ok(ResolvedEndpoints {
            web_vault: "https://vault.bitwarden.com".into(),
            api: "https://api.bitwarden.com".into(),
            identity: "https://identity.bitwarden.com".into(),
            icons: "https://icons.bitwarden.net".into(),
            notifications: "https://notifications.bitwarden.com".into(),
        }),
        ServerPreset::Eu => Ok(ResolvedEndpoints {
            web_vault: "https://vault.bitwarden.eu".into(),
            api: "https://api.bitwarden.eu".into(),
            identity: "https://identity.bitwarden.eu".into(),
            icons: "https://icons.bitwarden.eu".into(),
            notifications: "https://notifications.bitwarden.eu".into(),
        }),
        ServerPreset::Custom => {
            let raw = server
                .base_url
                .as_deref()
                .unwrap_or("")
                .trim()
                .trim_end_matches('/');
            if raw.is_empty() {
                return Err(ApiError::InvalidServer("请输入自托管服务器地址".into()));
            }
            let normalized = if raw.starts_with("http://") || raw.starts_with("https://") {
                raw.to_string()
            } else {
                format!("https://{raw}")
            };
            let parsed = Url::parse(&normalized)
                .map_err(|e| ApiError::InvalidServer(e.to_string()))?;
            let host = parsed.host_str().unwrap_or("");
            let is_local = host == "localhost" || host == "127.0.0.1" || host == "::1";
            if parsed.scheme() != "https" && !is_local {
                return Err(ApiError::InvalidServer(
                    "出于安全考虑，自托管服务器必须使用 HTTPS".into(),
                ));
            }
            let base = format!(
                "{}{}",
                parsed.origin().ascii_serialization(),
                parsed.path().trim_end_matches('/')
            );
            Ok(ResolvedEndpoints {
                web_vault: base.clone(),
                api: format!("{base}/api"),
                identity: format!("{base}/identity"),
                icons: format!("{base}/icons"),
                notifications: format!("{base}/notifications"),
            })
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenSuccess {
    pub access_token: String,
    pub expires_in: i64,
    pub refresh_token: Option<String>,
    #[cfg(feature = "v2-preview")]
    #[serde(rename = "UserDecryptionOptions", alias = "userDecryptionOptions")]
    pub decryption_options: Option<serde_json::Value>,
    #[serde(rename = "Key", alias = "key")]
    pub key: Option<String>,
    #[serde(alias = "TwoFactorToken", alias = "twoFactorToken")]
    pub two_factor_token: Option<String>,
}

pub enum LoginOutcome {
    Success(TokenSuccess),
    Challenge(AuthChallenge),
}

pub const MAX_BINARY_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;

fn is_loopback_host(host: &str) -> bool {
    let norm = host.trim().trim_start_matches('[').trim_end_matches(']');
    norm.eq_ignore_ascii_case("localhost") || norm == "127.0.0.1" || norm == "::1"
}

fn validate_direct_upload_url(upload_url: &str, api_base: &str) -> Result<String, ApiError> {
    let trimmed = upload_url.trim();
    if trimmed.is_empty() {
        return Err(ApiError::InvalidServer("上传地址为空".into()));
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.starts_with("/\\") {
            return Err(ApiError::InvalidServer("拒绝相对协议或非法上传路径".into()));
        }
        return Ok(format!("{}{}", api_base.trim_end_matches('/'), trimmed));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| ApiError::InvalidServer(format!("无效上传地址: {e}")))?;
    let api_url = Url::parse(api_base)
        .map_err(|e| ApiError::InvalidServer(format!("无效 API 地址: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::InvalidServer("上传地址不得包含内嵌凭据".into()));
    }
    let same_scheme = parsed.scheme().eq_ignore_ascii_case(api_url.scheme());
    let same_host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        == api_url.host_str().map(|h| h.to_ascii_lowercase());
    let same_port = parsed.port_or_known_default() == api_url.port_or_known_default();
    if !same_scheme || !same_host || !same_port {
        return Err(ApiError::InvalidServer(
            "拒绝向非同源直传 upload_url 发送 Bearer 认证令牌".into(),
        ));
    }
    Ok(parsed.to_string())
}

fn validate_external_upload_url(upload_url: &str, api_base: &str) -> Result<String, ApiError> {
    let trimmed = upload_url.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| ApiError::InvalidServer(format!("无效外链上传地址: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::InvalidServer("上传地址不得包含内嵌凭据".into()));
    }
    if parsed.scheme() == "https" {
        return Ok(parsed.to_string());
    }
    let api_is_loopback = Url::parse(api_base)
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    let target_is_loopback = parsed.host_str().is_some_and(is_loopback_host);
    if parsed.scheme() == "http" && api_is_loopback && target_is_loopback {
        return Ok(parsed.to_string());
    }
    Err(ApiError::InvalidServer("外链上传必须使用 HTTPS".into()))
}

fn validate_binary_download_url(raw_url: &str) -> Result<String, ApiError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| ApiError::InvalidServer(format!("无效下载地址: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::InvalidServer("下载地址不得包含内嵌凭据".into()));
    }
    if parsed.scheme() == "https"
        || (parsed.scheme() == "http" && parsed.host_str().is_some_and(is_loopback_host))
    {
        return Ok(parsed.to_string());
    }
    Err(ApiError::InvalidServer("二进制附件下载必须使用 HTTPS".into()))
}

#[derive(Clone)]
pub struct BitwardenClient {
    http: reqwest::Client,
}

impl BitwardenClient {
    pub fn new() -> Self {
        let mut headers = HeaderMap::new();
        headers.insert("Bitwarden-Client-Name", HeaderValue::from_static(CLIENT_NAME));
        headers.insert("Bitwarden-Client-Version", HeaderValue::from_static(CLIENT_VERSION));
        headers.insert("Device-Type", HeaderValue::from_static(DEVICE_TYPE));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let http = reqwest::Client::builder()
            .user_agent(concat!("AsterWarden/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("reqwest client");
        Self { http }
    }

    pub async fn fetch_server_version(&self, server: &ServerConfig) -> Option<String> {
        let ep = resolve_endpoints(server).ok()?;
        let resp = self
            .http
            .get(format!("{}/config", ep.api))
            .timeout(std::time::Duration::from_secs(6))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: serde_json::Value = resp.json().await.ok()?;
        let api_ver = val
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let srv_name = val
            .pointer("/server/name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let srv_ver = val
            .pointer("/server/version")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (srv_name, srv_ver, api_ver) {
            (Some(name), Some(sv), Some(av)) if sv != av => Some(format!("{name} {sv} (API {av})")),
            (Some(name), Some(sv), _) => Some(format!("{name} {sv}")),
            (Some(name), None, Some(av)) => Some(format!("{name} (API {av})")),
            (Some(name), None, None) => Some(name.to_string()),
            (None, _, Some(av)) => Some(match server.preset {
                ServerPreset::Us | ServerPreset::Eu => format!("Bitwarden {av}"),
                ServerPreset::Custom => av.to_string(),
            }),
            _ => None,
        }
    }

pub(crate) fn parse_prelogin_kdf(val: &serde_json::Value) -> Result<KdfConfig, String> {
    let kdf = match val.get("kdf").or_else(|| val.get("Kdf")) {
        None | Some(serde_json::Value::Null) => 0u8,
        Some(v) => v
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or_else(|| "Prelogin 返回无效的 kdf 参数".to_string())?,
    };
    let kdf_iterations = match val.get("kdfIterations").or_else(|| val.get("KdfIterations")) {
        None | Some(serde_json::Value::Null) => 600_000u32,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| "Prelogin 返回无效的 kdfIterations 参数".to_string())?,
    };
    let kdf_memory = match val.get("kdfMemory").or_else(|| val.get("KdfMemory")) {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "Prelogin 返回无效的 kdfMemory 参数".to_string())?,
        ),
    };
    let kdf_parallelism = match val.get("kdfParallelism").or_else(|| val.get("KdfParallelism")) {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "Prelogin 返回无效的 kdfParallelism 参数".to_string())?,
        ),
    };
    let cfg = KdfConfig {
        kdf,
        kdf_iterations,
        kdf_memory,
        kdf_parallelism,
    };
    crate::crypto::validate_kdf_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg)
}

    pub async fn prelogin(
        &self,
        server: &ServerConfig,
        email: &str,
    ) -> Result<KdfConfig, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/accounts/prelogin", ep.identity))
            .json(&serde_json::json!({ "email": email.trim().to_lowercase() }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(ApiError::Server(format!("Prelogin 失败 ({})", resp.status())));
        }

        let val: serde_json::Value = resp.json().await?;
        Self::parse_prelogin_kdf(&val).map_err(ApiError::Server)
    }

    fn password_version() -> &'static str {
        #[cfg(feature = "v2-preview")]
        { V2_READ_VERSION }
        #[cfg(not(feature = "v2-preview"))]
        { CLIENT_VERSION }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn login_password(
        &self,
        server: &ServerConfig,
        email: &str,
        master_password_hash: &str,
        device_id: &str,
        two_factor: Option<(u8, &str, bool)>,
        new_device_otp: Option<&str>,
    ) -> Result<LoginOutcome, ApiError> {
        let ep = resolve_endpoints(server)?;
        let normalized_email = email.trim().to_lowercase();

        let mut form: Vec<(&str, String)> = vec![
            ("scope", "api offline_access".into()),
            ("client_id", CLIENT_NAME.into()),
            ("deviceType", DEVICE_TYPE.into()),
            ("deviceIdentifier", device_id.into()),
            ("deviceName", DEVICE_NAME.into()),
            ("grant_type", "password".into()),
            ("username", normalized_email.clone()),
            ("password", master_password_hash.into()),
        ];

        if let Some((provider, token, remember)) = two_factor {
            form.push(("twoFactorToken", token.trim().into()));
            form.push(("twoFactorProvider", provider.to_string()));
            form.push(("twoFactorRemember", if remember { "1" } else { "0" }.into()));
        }

        if let Some(otp) = new_device_otp {
            form.push(("newDeviceOtp", otp.trim().into()));
        }

        let resp = self
            .http
            .post(format!("{}/connect/token", ep.identity))
            .header("Auth-Email", to_url_safe_base64(&normalized_email))
            .header("Bitwarden-Client-Version", Self::password_version())
            .form(&form)
            .send()
            .await?;

        let status = resp.status();
        let raw_text = resp.text().await.unwrap_or_default();
        let data: serde_json::Value = serde_json::from_str(&raw_text).unwrap_or_default();

        if status.is_success() && data.get("access_token").is_some() {
            let tok: TokenSuccess = serde_json::from_value(data)?;
            return Ok(LoginOutcome::Success(tok));
        }

        if data["error"] == "invalid_client_version" {
            return Err(ApiError::Server("invalid_client_version".into()));
        }
        // Check 2FA challenge (supports both PascalCase & camelCase, and providers2-only payloads)
        let raw_providers = data
            .get("TwoFactorProviders")
            .or_else(|| data.get("twoFactorProviders"));
        let raw_providers2 = data
            .get("TwoFactorProviders2")
            .or_else(|| data.get("twoFactorProviders2"));

        if raw_providers.is_some() || raw_providers2.is_some() {
            let mut providers = Vec::new();
            if let Some(arr) = raw_providers.and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if let Ok(n) = s.parse::<u8>() {
                            providers.push(n);
                        }
                    } else if let Some(n) = item.as_u64() {
                        providers.push(n as u8);
                    }
                }
            }
            let providers2: HashMap<String, serde_json::Value> = raw_providers2
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();

            if providers.is_empty() {
                for k in providers2.keys() {
                    if let Ok(n) = k.parse::<u8>() {
                        providers.push(n);
                    }
                }
                providers.sort_unstable();
            }

            let desc = data
                .get("error_description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("需要两步验证 (2FA)");

            return Ok(LoginOutcome::Challenge(AuthChallenge {
                kind: "two_factor".into(),
                providers,
                providers2,
                message: desc.into(),
            }));
        }

        // Check New Device Verification (Bitwarden 2025+ & Vaultwarden)
        let err_code = data.get("error").and_then(|v| v.as_str()).unwrap_or("");
        let err_desc = data
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if err_code == "device_error" || err_desc.to_lowercase().contains("new device") {
            let msg = data
                .get("ErrorModel")
                .and_then(|m| m.get("Message"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    let t = err_desc.trim();
                    (!t.is_empty()).then_some(t)
                })
                .unwrap_or("服务器检测到新设备登录，请查收邮箱一次性验证码。");

            return Ok(LoginOutcome::Challenge(AuthChallenge {
                kind: "new_device".into(),
                providers: vec![],
                providers2: HashMap::new(),
                message: msg.into(),
            }));
        }

        fn non_empty<'a>(opt: Option<&'a serde_json::Value>) -> Option<&'a str> {
            opt.and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        }

        let msg = non_empty(data.get("ErrorModel").and_then(|m| m.get("Message")))
            .or_else(|| non_empty(data.get("errorModel").and_then(|m| m.get("message"))))
            .or_else(|| non_empty(data.get("Message")))
            .or_else(|| non_empty(data.get("message")))
            .or_else(|| non_empty(data.get("error_description")))
            .or_else(|| non_empty(data.get("error")))
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                let snippet: String = raw_text.trim().chars().take(160).collect();
                if snippet.is_empty() {
                    format!("HTTP {status} 登录被拒绝，请检查账号、主密码或服务器地址")
                } else {
                    format!("HTTP {status}: {snippet}")
                }
            });

        Err(ApiError::Server(msg))
    }

    pub async fn refresh_token(
        &self,
        server: &ServerConfig,
        refresh_token: &str,
    ) -> Result<TokenSuccess, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/connect/token", ep.identity))
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", CLIENT_NAME),
                ("refresh_token", refresh_token),
            ])
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
            if status.as_u16() == 401
                || (status.as_u16() == 400 && body["error"] == "invalid_grant")
            {
                return Err(ApiError::Unauthorized);
            }
            return Err(ApiError::Server(format!(
                "Token refresh failed (HTTP {status})"
            )));
        }
        Ok(resp.json().await?)
    }

    pub async fn sync(
        &self,
        server: &ServerConfig,
        access_token: &str,
    ) -> Result<SyncResponse, ApiError> {
        self.read_snapshot(server, access_token, false).await
    }

    pub(crate) async fn read_snapshot(
        &self,
        server: &ServerConfig,
        access_token: &str,
        allow_v2: bool,
    ) -> Result<SyncResponse, ApiError> {
        let ep = resolve_endpoints(server)?;
        let version = if allow_v2 { Self::password_version() } else { CLIENT_VERSION };
        let resp = self.http
            .get(format!("{}/sync?excludeDomains=true", ep.api))
            .header("Bitwarden-Client-Version", version)
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send().await?;
        if resp.status().as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            return Err(ApiError::Server(format!("Sync HTTP {}", resp.status())));
        }
        let payload = resp.json::<serde_json::Value>().await?;
        Self::decode_snapshot(payload, allow_v2)
    }

    /// Lightweight ~13-byte check of the server's account revision timestamp (ms since epoch).
    /// Bitwarden and Vaultwarden bump this for EVERY vault change including organization/collection
    /// deletions that do not emit SignalR WebSocket push frames.
    pub async fn get_account_revision_date(
        &self,
        server: &ServerConfig,
        access_token: &str,
    ) -> Result<Option<i64>, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .get(format!("{}/accounts/revision-date", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .timeout(std::time::Duration::from_secs(8))
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(ApiError::Unauthorized);
        }
        if !resp.status().is_success() {
            return Err(ApiError::Server(format!("Revision HTTP {}", resp.status())));
        }
        let raw = resp.text().await?.trim().to_string();
        if raw.is_empty() || raw == "null" {
            return Ok(None);
        }
        if let Ok(n) = raw.parse::<i64>() {
            return Ok(Some(n));
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            return Ok(v.as_i64());
        }
        Ok(None)
    }

    pub(crate) fn decode_snapshot(
        payload: serde_json::Value,
        allow_v2: bool,
    ) -> Result<SyncResponse, ApiError> {
        let unsupported = || ApiError::Server("invalid_client_version".into());
        let profile = &payload["profile"];
        let keys = &profile["accountKeys"];
        let wrapped = keys["publicKeyEncryptionKeyPair"]["wrappedPrivateKey"].as_str();
        let private = profile["privateKey"].as_str();
        if payload.get("_asterV2").is_some()
            || matches!((private, wrapped), (Some(a), Some(b)) if a != b)
        {
            return Err(unsupported());
        }
        let modern = private.or(wrapped).is_some_and(|s| !s.is_empty() && !s.starts_with("2.") && !s.starts_with("0."))
            || !keys["securityState"].is_null() || !keys["signatureKeyPair"].is_null();
        if modern {
            if !allow_v2 { return Err(unsupported()); }
            #[cfg(feature = "v2-preview")]
            return crate::v2::parse_snapshot(payload).ok_or_else(unsupported);
            #[cfg(not(feature = "v2-preview"))]
            return Err(unsupported());
        }
        // A missing account state must never route an opaque payload through V1.
        if payload["ciphers"].as_array().is_some_and(|xs| xs.iter().any(|c|
            c["data"].as_str().is_some_and(|s| s.contains("format_version"))
                || c["key"].as_str().is_some_and(|s| s.starts_with("7."))
        )) { return Err(unsupported()); }
        Ok(serde_json::from_value(payload)?)
    }

    pub async fn list_sends(
        &self,
        server: &ServerConfig,
        access_token: &str,
    ) -> Result<Vec<RawSend>, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .get(format!("{}/sends", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;

        let val: serde_json::Value = Self::parse_json_response(resp).await?;
        let arr = val
            .get("data")
            .or_else(|| val.get("Data"))
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        Ok(serde_json::from_value(arr)?)
    }

    pub async fn create_send(
        &self,
        server: &ServerConfig,
        access_token: &str,
        payload: &serde_json::Value,
    ) -> Result<RawSend, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/sends", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    pub async fn send_email_2fa_login(
        &self,
        server: &ServerConfig,
        email: &str,
        master_password_hash: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/two-factor/send-email-login", ep.api))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "email": email.trim().to_lowercase(),
                "masterPasswordHash": master_password_hash,
            }))
            .send()
            .await?;

        Self::check_empty_response(resp).await
    }

    #[cfg(feature = "v2-create")]
    pub(crate) async fn send_project_change(
        &self, server: &ServerConfig, token: &str, plan:&crate::v2::Plan,
    ) -> Result<Option<String>, ApiError> {
        let ep = resolve_endpoints(server)?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(std::time::Duration::from_secs(30))
            .user_agent(concat!("AsterWarden/",env!("CARGO_PKG_VERSION")))
            .build()?;
        let mut request = client.request(plan.method.clone(),format!("{}/{}",ep.api,plan.path))
            .header("Bitwarden-Client-Name",CLIENT_NAME)
            .header("Bitwarden-Client-Version",V2_READ_VERSION)
            .header("Device-Type",DEVICE_TYPE)
            .bearer_auth(token);
        if let Some(body)=&plan.body {request=request.json(body);}
        let response = request.send().await?;
        let status = response.status();
        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        if plan.method!=reqwest::Method::POST {return Ok(None);}
        let value=response.json::<serde_json::Value>().await?;
        if !value["organizationId"].is_null(){return Err(ApiError::Server("Unexpected owner".into()));}
        Ok(value["id"].as_str().map(String::from))
    }

    pub async fn create_org_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_payload: &serde_json::Value,
        collection_ids: &[String],
    ) -> Result<RawCipher, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/ciphers/create", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "cipher": cipher_payload,
                "collectionIds": collection_ids,
            }))
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    pub async fn update_cipher_partial(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
        favorite: bool,
        folder_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/{id}/partial", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "favorite": favorite,
                "folderId": folder_id,
            }))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn set_cipher_archive(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
        archived: bool,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let action = if archived { "archive" } else { "unarchive" };
        let resp = self
            .http
            .put(format!("{}/ciphers/{id}/{action}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn create_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        payload: &serde_json::Value,
    ) -> Result<RawCipher, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/ciphers", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    pub async fn update_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<RawCipher, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/{id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    pub async fn soft_delete_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/{id}/delete", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;

        Self::check_empty_response(resp).await
    }

    pub async fn set_archive(
        &self,
        server: &ServerConfig,
        token: &str,
        id: &str,
        archived: bool,
    ) -> Result<(), ApiError> {
        let endpoint = resolve_endpoints(server)?;
        let action = if archived { "archive" } else { "unarchive" };
        let resp = self
            .http
            .put(format!("{}/ciphers/{id}/{action}", endpoint.api))
            .bearer_auth(token)
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn restore_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/{id}/restore", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;

        Self::check_empty_response(resp).await
    }

    pub async fn permanent_delete_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .delete(format!("{}/ciphers/{id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;

        Self::check_empty_response(resp).await
    }

    pub async fn update_folder(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
        encrypted_name: &str,
    ) -> Result<RawFolder, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/folders/{id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({ "name": encrypted_name }))
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    pub async fn create_folder(
        &self,
        server: &ServerConfig,
        access_token: &str,
        encrypted_name: &str,
    ) -> Result<RawFolder, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/folders", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({ "name": encrypted_name }))
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    pub async fn delete_folder(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .delete(format!("{}/folders/{id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;

        Self::check_empty_response(resp).await
    }

    pub async fn delete_send(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .delete(format!("{}/sends/{id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;

        Self::check_empty_response(resp).await
    }

    pub async fn update_send(
        &self,
        server: &ServerConfig,
        access_token: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<RawSend, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/sends/{id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    /// Create an encrypted File Send (supports Bitwarden Cloud v2 + Vaultwarden direct upload).
    pub async fn create_file_send(
        &self,
        server: &ServerConfig,
        access_token: &str,
        metadata: &serde_json::Value,
        encrypted_blob: Vec<u8>,
        encrypted_file_name: &str,
    ) -> Result<RawSend, ApiError> {
        let ep = resolve_endpoints(server)?;
        let init_resp = self
            .http
            .post(format!("{}/sends/file/v2", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(metadata)
            .send()
            .await?;

        let init_val: serde_json::Value = Self::parse_json_response(init_resp).await?;
        let send_obj = init_val
            .get("sendResponse")
            .cloned()
            .unwrap_or_else(|| init_val.clone());
        let upload_url = init_val
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let file_upload_type = init_val
            .get("fileUploadType")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        if !upload_url.is_empty() {
            if file_upload_type == 1 {
                // Azure Blob direct PUT
                let target_url = validate_external_upload_url(&upload_url, &ep.api)?;
                let put_resp = self
                    .http
                    .put(&target_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .body(encrypted_blob)
                    .send()
                    .await?;
                Self::check_empty_response(put_resp).await?;
            } else {
                // Direct multipart POST (Vaultwarden / self-hosted)
                let target_url = validate_direct_upload_url(&upload_url, &ep.api)?;
                let part = reqwest::multipart::Part::bytes(encrypted_blob)
                    .file_name(encrypted_file_name.to_string());
                let form = reqwest::multipart::Form::new().part("data", part);
                let up_resp = self
                    .http
                    .post(target_url)
                    .header(AUTHORIZATION, format!("Bearer {access_token}"))
                    .multipart(form)
                    .send()
                    .await?;
                Self::check_empty_response(up_resp).await?;
            }
        }

        Ok(serde_json::from_value(send_obj)?)
    }

    pub async fn move_ciphers_folder(
        &self,
        server: &ServerConfig,
        access_token: &str,
        ids: &[String],
        folder_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/move", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "ids": ids,
                "folderId": folder_id,
            }))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn soft_delete_ciphers_batch(
        &self,
        server: &ServerConfig,
        access_token: &str,
        ids: &[String],
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/delete", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({ "ids": ids }))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn permanent_delete_ciphers_batch(
        &self,
        server: &ServerConfig,
        access_token: &str,
        ids: &[String],
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .delete(format!("{}/ciphers", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({ "ids": ids }))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn share_cipher(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_id: &str,
        cipher_payload: &serde_json::Value,
        collection_ids: &[String],
    ) -> Result<RawCipher, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/{cipher_id}/share", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "cipher": cipher_payload,
                "collectionIds": collection_ids,
            }))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn update_cipher_collections(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_id: &str,
        collection_ids: &[String],
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/ciphers/{cipher_id}/collections", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({ "collectionIds": collection_ids }))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    pub async fn get_attachment_download_info(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .get(format!("{}/ciphers/{cipher_id}/attachment/{attachment_id}", ep.api))
            .header("Bitwarden-Client-Version", Self::password_version())
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn download_binary_url(&self, url: &str) -> Result<Vec<u8>, ApiError> {
        self.download_binary_url_with_limit(url, MAX_BINARY_DOWNLOAD_BYTES)
            .await
    }

    async fn download_binary_url_with_limit(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ApiError> {
        let validated = validate_binary_download_url(url)?;
        let mut resp = self.http.get(&validated).send().await?;
        if !resp.status().is_success() {
            return Err(ApiError::Server(format!(
                "附件下载失败 (HTTP {})",
                resp.status()
            )));
        }
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(ApiError::Server(format!(
                    "二进制下载体积超过上限 ({} bytes)",
                    max_bytes
                )));
            }
        }
        let mut out = Vec::with_capacity(
            resp.content_length()
                .map(|n| (n as usize).min(max_bytes))
                .unwrap_or(0),
        );
        while let Some(chunk) = resp.chunk().await? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ApiError::Server(format!(
                    "二进制下载体积超过上限 ({} bytes)",
                    max_bytes
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub async fn upload_attachment_raw(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_id: &str,
        encrypted_file_name: &str,
        encrypted_key: &str,
        encrypted_blob: Vec<u8>,
    ) -> Result<serde_json::Value, ApiError> {
        let ep = resolve_endpoints(server)?;
        // Try Bitwarden v2 attachment protocol first
        let init_resp = self
            .http
            .post(format!("{}/ciphers/{cipher_id}/attachment/v2", ep.api))
            .header("Bitwarden-Client-Version", Self::password_version())
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "key": encrypted_key,
                "fileName": encrypted_file_name,
                "fileSize": encrypted_blob.len(),
            }))
            .send()
            .await?;

        let init_status = init_resp.status();
        if init_status.is_success() {
            let init_val: serde_json::Value = Self::parse_json_response(init_resp).await?;
            let att_id = init_val
                .get("attachmentId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let upload_url = init_val
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let file_upload_type = init_val
                .get("fileUploadType")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);

            if !upload_url.is_empty() {
                if file_upload_type == 1 {
                    let target = validate_external_upload_url(upload_url, &ep.api)?;
                    let put_resp = self
                        .http
                        .put(&target)
                        .header("x-ms-blob-type", "BlockBlob")
                        .body(encrypted_blob)
                        .send()
                        .await?;
                    Self::check_empty_response(put_resp).await?;
                } else {
                    let target = if upload_url.starts_with('/') {
                        validate_direct_upload_url(upload_url, &ep.api)?
                    } else if upload_url.contains("://") {
                        validate_direct_upload_url(upload_url, &ep.api)?
                    } else if !att_id.is_empty() {
                        format!("{}/ciphers/{cipher_id}/attachment/{att_id}", ep.api)
                    } else {
                        validate_direct_upload_url(upload_url, &ep.api)?
                    };
                    let part = reqwest::multipart::Part::bytes(encrypted_blob)
                        .file_name(encrypted_file_name.to_string());
                    let form = reqwest::multipart::Form::new()
                        .text("key", encrypted_key.to_string())
                        .part("data", part);
                    let up_resp = self
                        .http
                        .post(target)
                        .header("Bitwarden-Client-Version", Self::password_version())
                        .header(AUTHORIZATION, format!("Bearer {access_token}"))
                        .multipart(form)
                        .send()
                        .await?;
                    Self::check_empty_response(up_resp).await?;
                }
            }

            if let Some(cipher_val) = init_val.get("cipherResponse").cloned() {
                if !cipher_val.is_null() {
                    return Ok(cipher_val);
                }
            }
            return Ok(init_val);
        }

        if init_status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if matches!(init_status.as_u16(), 400 | 403) {
            let body = init_resp.text().await.unwrap_or_default();
            if body.contains("Premium") || body.to_lowercase().contains("premium") {
                return Err(ApiError::Http {
                    status: init_status.as_u16(),
                    body,
                });
            }
        }

        // Legacy multipart fallback
        let part = reqwest::multipart::Part::bytes(encrypted_blob)
            .file_name(encrypted_file_name.to_string());
        let form = reqwest::multipart::Form::new()
            .text("key", encrypted_key.to_string())
            .part("data", part);
        let resp = self
            .http
            .post(format!("{}/ciphers/{cipher_id}/attachment", ep.api))
            .header("Bitwarden-Client-Version", Self::password_version())
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .multipart(form)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn upload_attachment(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_id: &str,
        encrypted_file_name: &str,
        encrypted_key: &str,
        encrypted_blob: Vec<u8>,
    ) -> Result<RawCipher, ApiError> {
        let val = self
            .upload_attachment_raw(
                server,
                access_token,
                cipher_id,
                encrypted_file_name,
                encrypted_key,
                encrypted_blob,
            )
            .await?;
        if let Ok(c) = serde_json::from_value::<RawCipher>(val) {
            return Ok(c);
        }
        let ep = resolve_endpoints(server)?;
        let get_resp = self
            .http
            .get(format!("{}/ciphers/{cipher_id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;
        Self::parse_json_response(get_resp).await
    }

    pub async fn delete_attachment(
        &self,
        server: &ServerConfig,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .delete(format!(
                "{}/ciphers/{cipher_id}/attachment/{attachment_id}",
                ep.api
            ))
            .header("Bitwarden-Client-Version", Self::password_version())
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    /// Official Bitwarden API Key login (`grant_type=client_credentials`)
    pub async fn login_api_key(
        &self,
        server: &ServerConfig,
        client_id: &str,
        client_secret: &str,
        device_id: &str,
    ) -> Result<TokenSuccess, ApiError> {
        let ep = resolve_endpoints(server)?;
        let form: Vec<(&str, String)> = vec![
            ("scope", "api".into()),
            ("client_id", client_id.trim().to_string()),
            ("client_secret", client_secret.trim().to_string()),
            ("grant_type", "client_credentials".into()),
            ("deviceType", DEVICE_TYPE.into()),
            ("deviceIdentifier", device_id.to_string()),
            ("deviceName", DEVICE_NAME.into()),
        ];

        let resp = self
            .http
            .post(format!("{}/connect/token", ep.identity))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&form)
            .send()
            .await?;

        Self::parse_json_response(resp).await
    }

    /// Login with Device (passwordless approval from mobile/another Bitwarden client)
    pub async fn create_auth_request(
        &self,
        server: &ServerConfig,
        email: &str,
        public_key_b64: &str,
        device_id: &str,
        access_code: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/auth-requests", ep.api))
            .header(CONTENT_TYPE, "application/json")
            .header("Device-Identifier", device_id)
            .header("Device-Type", DEVICE_TYPE)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .json(&serde_json::json!({
                "email": email.trim().to_lowercase(),
                "publicKey": public_key_b64,
                "deviceIdentifier": device_id,
                "accessCode": access_code,
                "type": 0, // AuthenticateAndUnlock
            }))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn poll_auth_request(
        &self,
        server: &ServerConfig,
        request_id: &str,
        access_code: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .get(format!(
                "{}/auth-requests/{request_id}/response?code={}",
                ep.api,
                url::form_urlencoded::byte_serialize(access_code.as_bytes()).collect::<String>()
            ))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Exchange an approved Login-with-Device `authRequest` for OAuth tokens using the SAME
    /// pooled HTTP/2 client (`self.http`) that created the auth request so Cloudflare/CDN proxies
    /// keep the same edge IP across `POST /api/auth-requests` and `POST /identity/connect/token`.
    /// Supports attaching either a saved Remember-2FA token (Provider 5) or interactive 2FA token!
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_auth_request_token(
        &self,
        server: &ServerConfig,
        email: &str,
        device_id: &str,
        access_code: &str,
        request_id: &str,
        master_password_hash: &str,
        two_factor: Option<(u8, &str, bool)>,
    ) -> Result<LoginOutcome, ApiError> {
        let ep = resolve_endpoints(server)?;
        let normalized = email.trim().to_lowercase();
        let mut form = vec![
            ("scope", "api offline_access".to_string()),
            ("client_id", CLIENT_NAME.to_string()),
            ("deviceType", DEVICE_TYPE.to_string()),
            ("deviceIdentifier", device_id.to_string()),
            ("deviceName", DEVICE_NAME.to_string()),
            ("grant_type", "password".to_string()),
            ("username", normalized.clone()),
            ("password", access_code.to_string()),
            ("authRequest", request_id.to_string()),
        ];
        if !master_password_hash.is_empty() {
            form.push(("masterPasswordHash", master_password_hash.to_string()));
        }
        if let Some((provider, token, remember)) = two_factor {
            form.push(("twoFactorToken", token.trim().to_string()));
            form.push(("twoFactorProvider", provider.to_string()));
            form.push(("twoFactorRemember", if remember { "1" } else { "0" }.to_string()));
        }
        let resp = self
            .http
            .post(format!("{}/connect/token", ep.identity))
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("Device-Type", DEVICE_TYPE)
            .header("Auth-Email", to_url_safe_base64(&normalized))
            .form(&form)
            .send()
            .await?;
        let status = resp.status();
        let raw_text = resp.text().await.unwrap_or_default();
        let data: serde_json::Value = serde_json::from_str(&raw_text).unwrap_or_default();

        if status.is_success() && data.get("access_token").is_some() {
            let tok: TokenSuccess = serde_json::from_value(data)?;
            return Ok(LoginOutcome::Success(tok));
        }

        let raw_providers = data
            .get("TwoFactorProviders")
            .or_else(|| data.get("twoFactorProviders"));
        let raw_providers2 = data
            .get("TwoFactorProviders2")
            .or_else(|| data.get("twoFactorProviders2"));
        if raw_providers.is_some() || raw_providers2.is_some() {
            let mut providers = Vec::new();
            if let Some(arr) = raw_providers.and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if let Ok(n) = s.parse::<u8>() {
                            providers.push(n);
                        }
                    } else if let Some(n) = item.as_u64() {
                        providers.push(n as u8);
                    }
                }
            }
            let providers2: HashMap<String, serde_json::Value> = raw_providers2
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            if providers.is_empty() {
                for k in providers2.keys() {
                    if let Ok(n) = k.parse::<u8>() {
                        providers.push(n);
                    }
                }
                providers.sort_unstable();
            }
            let desc = data
                .get("error_description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("需要两步验证 (2FA)");
            return Ok(LoginOutcome::Challenge(AuthChallenge {
                kind: "two_factor".into(),
                providers,
                providers2,
                message: desc.into(),
            }));
        }

        if status.as_u16() == 429 {
            return Err(ApiError::Server("HTTP 429 Too Many Requests".into()));
        }
        Err(ApiError::Server(format!("HTTP {status}: {raw_text}")))
    }

    /// List pending Login-with-Device requests sent to this account (`GET /api/auth-requests/pending`, fallback `/auth-requests`)
    pub async fn list_pending_auth_requests(
        &self,
        server: &ServerConfig,
        access_token: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .get(format!("{}/auth-requests/pending", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;
        if resp.status().is_success() {
            return Self::parse_json_response(resp).await;
        }
        let fallback = self
            .http
            .get(format!("{}/auth-requests", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await?;
        Self::parse_json_response(fallback).await
    }

    /// Approve or deny a Login-with-Device request (`PUT /api/auth-requests/{id}`)
    pub async fn respond_auth_request(
        &self,
        server: &ServerConfig,
        access_token: &str,
        device_id: &str,
        request_id: &str,
        encrypted_key: &str,
        approved: bool,
    ) -> Result<serde_json::Value, ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .put(format!("{}/auth-requests/{request_id}", ep.api))
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(CONTENT_TYPE, "application/json")
            .header("Device-Identifier", device_id)
            .json(&serde_json::json!({
                "key": encrypted_key,
                "masterPasswordHash": serde_json::Value::Null,
                "deviceIdentifier": device_id,
                "requestApproved": approved,
            }))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    /// Account Registration (`/identity/accounts/register`)
    pub async fn register_account(
        &self,
        server: &ServerConfig,
        payload: &serde_json::Value,
    ) -> Result<(), ApiError> {
        let ep = resolve_endpoints(server)?;
        let resp = self
            .http
            .post(format!("{}/accounts/register", ep.identity))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await?;
        Self::check_empty_response(resp).await
    }

    async fn parse_json_response<T: for<'de> Deserialize<'de>>(
        resp: reqwest::Response,
    ) -> Result<T, ApiError> {
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if status.as_u16() == 404 {
            return Err(ApiError::NotFound);
        }
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(ApiError::Http {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    async fn check_empty_response(resp: reqwest::Response) -> Result<(), ApiError> {
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if status.as_u16() == 404 {
            return Err(ApiError::NotFound);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(())
    }
}

impl Default for BitwardenClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_snapshot_and_downgrade_guards() {
        let v1 = json!({
            "profile":{"id":"fixture","email":"local@example.invalid","key":"2.wrapped","privateKey":"2.rsa",
                "accountKeys":{"publicKeyEncryptionKeyPair":{"wrappedPrivateKey":"2.rsa"},
                  "securityState":null,"signatureKeyPair":null}},
            "ciphers":[],"folders":[]
        });
        for allow_v2 in [true, false] {
            let read = |data| BitwardenClient::decode_snapshot(data, allow_v2);
            assert!(read(v1.clone()).unwrap().v2.is_none());
            let mut spoofed = v1.clone();
            spoofed["_asterV2"] = json!({});
            assert!(read(spoofed).is_err());
            let mut mixed = v1.clone();
            mixed["profile"]["accountKeys"]["securityState"] = json!({"securityVersion":2});
            assert!(read(mixed).is_err());
            let mut opaque = v1.clone();
            opaque["ciphers"] = json!([{"id":"1","name":"2.name","type":1,"key":"7.cose"}]);
            assert!(read(opaque).is_err());
        }
    }

    #[test]
    fn upload_and_download_url_guards_enforce_same_origin_and_https() {
        let ep_api = "https://api.bitwarden.com";
        assert_eq!(
            validate_direct_upload_url("/ciphers/1/attachment/2", ep_api).unwrap(),
            "https://api.bitwarden.com/ciphers/1/attachment/2"
        );
        assert_eq!(
            validate_direct_upload_url("https://api.bitwarden.com/sends/file/1", ep_api).unwrap(),
            "https://api.bitwarden.com/sends/file/1"
        );
        assert!(validate_direct_upload_url("//evil.com/steal", ep_api).is_err());
        assert!(validate_direct_upload_url("https://evil.com/steal", ep_api).is_err());
        assert!(validate_direct_upload_url("http://api.bitwarden.com/steal", ep_api).is_err());
        assert!(validate_direct_upload_url("https://api.bitwarden.com:8443/steal", ep_api).is_err());
        assert!(validate_direct_upload_url("https://user@api.bitwarden.com/steal", ep_api).is_err());

        // External upload (fileUploadType == 1)
        assert!(validate_external_upload_url("https://blob.core.windows.net/c/1", ep_api).is_ok());
        assert!(validate_external_upload_url("http://127.0.0.1:9000/blob", ep_api).is_err());
        assert!(
            validate_external_upload_url("http://127.0.0.1:9000/blob", "http://127.0.0.1:8000/api")
                .is_ok()
        );
        assert!(validate_external_upload_url("http://evil.com/blob", ep_api).is_err());

        // Binary download URL
        assert!(validate_binary_download_url("https://cdn.example.com/att").is_ok());
        assert!(validate_binary_download_url("http://127.0.0.1:8080/att").is_ok());
        assert!(validate_binary_download_url("http://evil.example.com/att").is_err());
        assert!(validate_binary_download_url("file:///etc/passwd").is_err());
    }

    #[tokio::test]
    async fn client_disables_redirects_and_caps_streaming_downloads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /redirect") {
                    let resp = "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let body = vec![b'A'; 4096];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                }
            }
        });

        let client = BitwardenClient::new();
        // Redirect must NOT be followed
        let redir_url = format!("http://{addr}/redirect");
        let redir_err = client.download_binary_url(&redir_url).await.unwrap_err();
        assert!(redir_err.to_string().contains("307"));

        // Oversized download must be rejected at cap
        let big_url = format!("http://{addr}/big");
        let cap_err = client
            .download_binary_url_with_limit(&big_url, 1024)
            .await
            .unwrap_err();
        assert!(cap_err.to_string().contains("超过上限"));

        let _ = server_task.await;
    }

    #[test]
    fn parse_prelogin_kdf_enforces_strict_bounds_and_integer_overflow() {
        assert!(BitwardenClient::parse_prelogin_kdf(&json!({
            "kdf": 0,
            "kdfIterations": 600_000
        }))
        .is_ok());
        assert!(BitwardenClient::parse_prelogin_kdf(&json!({
            "kdf": 1,
            "kdfIterations": 3,
            "kdfMemory": 64,
            "kdfParallelism": 4
        }))
        .is_ok());

        // Unknown KDF, low iterations, Argon2id u32*1024 overflow, and u32::MAX+1 truncation
        assert!(BitwardenClient::parse_prelogin_kdf(&json!({
            "kdf": 2,
            "kdfIterations": 600_000
        }))
        .is_err());
        assert!(BitwardenClient::parse_prelogin_kdf(&json!({
            "kdf": 0,
            "kdfIterations": 100
        }))
        .is_err());
        assert!(BitwardenClient::parse_prelogin_kdf(&json!({
            "kdf": 1,
            "kdfIterations": 3,
            "kdfMemory": 4_194_304,
            "kdfParallelism": 4
        }))
        .is_err());
        assert!(BitwardenClient::parse_prelogin_kdf(&json!({
            "kdf": 0,
            "kdfIterations": 5_000_000_000u64
        }))
        .is_err());
    }
}
