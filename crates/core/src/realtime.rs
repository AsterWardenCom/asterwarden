//! Bitwarden / Vaultwarden Real-Time SignalR WebSocket Push Client
//!
//! Connects to `{notifications_url}/hub?access_token=...`, performs the SignalR Core JSON
//! handshake (`{"protocol":"json","version":1}\x1e`), responds to heartbeat pings, and emits
//! a lightweight trigger whenever the server pushes a vault/cipher/folder/send update so the
//! desktop app stays in sync within ~1 second across all devices.

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::future::Future;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::header::AUTHORIZATION, Message},
};

use crate::api::resolve_endpoints;
use crate::types::ServerConfig;

const RECORD_SEP: char = '\x1e';

pub(crate) fn sanitize_ws_error(raw: &str) -> String {
    // First strip any query parameters from ws/http URLs (e.g. ?access_token=...&foo=bar)
    let mut no_query = String::with_capacity(raw.len());
    let mut slice = raw;
    while let Some(qpos) = slice.find('?') {
        let prefix = &slice[..qpos];
        let looks_like_url = prefix.contains("ws://")
            || prefix.contains("wss://")
            || prefix.contains("http://")
            || prefix.contains("https://")
            || prefix.ends_with("/hub");
        if looks_like_url {
            no_query.push_str(prefix);
            no_query.push_str("?[REDACTED]");
            let after = &slice[qpos + 1..];
            let end = after
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']'))
                .unwrap_or(after.len());
            slice = &after[end..];
        } else {
            no_query.push_str(&slice[..qpos + 1]);
            slice = &slice[qpos + 1..];
        }
    }
    no_query.push_str(slice);

    let mut out = String::with_capacity(no_query.len());
    let mut rest = no_query.as_str();
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let tok_pos = lower.find("access_token=");
        let bearer_pos = lower.find("bearer ");
        match (tok_pos, bearer_pos) {
            (Some(tp), bp) if bp.is_none_or(|b| tp <= b) => {
                out.push_str(&rest[..tp]);
                out.push_str("access_token=[REDACTED]");
                let after = &rest[tp + "access_token=".len()..];
                let end = after
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ')' | ']'))
                    .unwrap_or(after.len());
                rest = &after[end..];
            }
            (_, Some(bp)) => {
                out.push_str(&rest[..bp]);
                out.push_str("Bearer [REDACTED]");
                let after = &rest[bp + "bearer ".len()..];
                let end = after
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | ','))
                    .unwrap_or(after.len());
                rest = &after[end..];
            }
            _ => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

pub(crate) fn build_ws_request(
    ws_base: &str,
    access_token: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, String> {
    let url = format!("{}/hub", ws_base.trim_end_matches('/'));
    let mut req = url
        .into_client_request()
        .map_err(|e| sanitize_ws_error(&e.to_string()))?;
    let auth_val = format!("Bearer {access_token}")
        .parse()
        .map_err(|_| "无效的 WebSocket 认证头".to_string())?;
    req.headers_mut().insert(AUTHORIZATION, auth_val);
    Ok(req)
}

pub(crate) fn is_msgpack_auth_request(bin: &[u8]) -> bool {
    if bin.len() <= 4 {
        return false;
    }
    let is_receive_msg = bin.windows(14).any(|w| w == b"ReceiveMessage");
    if !is_receive_msg {
        return false;
    }
    // MessagePack `"Type": 15` or `"type": 15` (UpdateType::AuthRequest)
    bin.windows(6)
        .any(|w| w == [0xa4, b'T', b'y', b'p', b'e', 0x0f] || w == [0xa4, b't', b'y', b'p', b'e', 0x0f])
}

#[derive(Debug, Clone)]
pub enum RealtimeEvent {
    Connected,
    Disconnected(String),
    SyncRequired { reason: String },
    AuthRequestPush { request_id: Option<String> },
}

/// Spawn a resilient background SignalR push task with a static token.
/// Prefer `spawn_realtime_listener_with_provider` so reconnects automatically use refreshed JWTs.
pub fn spawn_realtime_listener(
    server: ServerConfig,
    access_token: String,
    event_tx: mpsc::UnboundedSender<RealtimeEvent>,
    stop_rx: watch::Receiver<bool>,
) {
    spawn_realtime_listener_with_provider(
        server,
        move || {
            let tok = access_token.clone();
            async move { Some(tok) }
        },
        event_tx,
        stop_rx,
    );
}

/// Spawn a resilient background SignalR push task that calls `token_provider` before every
/// connect/reconnect attempt so expired access tokens are transparently refreshed.
pub fn spawn_realtime_listener_with_provider<F, Fut>(
    server: ServerConfig,
    token_provider: F,
    event_tx: mpsc::UnboundedSender<RealtimeEvent>,
    mut stop_rx: watch::Receiver<bool>,
) where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Option<String>> + Send,
{
    tokio::spawn(async move {
        let Ok(ep) = resolve_endpoints(&server) else {
            return;
        };
        let ws_base = ep
            .notifications
            .replace("https://", "wss://")
            .replace("http://", "ws://");

        let mut backoff_secs = 2u64;

        loop {
            if *stop_rx.borrow() {
                break;
            }

            let maybe_token = tokio::select! {
                _ = stop_rx.changed() => break,
                t = token_provider() => t,
            };
            let Some(access_token) = maybe_token else {
                let _ = event_tx.send(RealtimeEvent::Disconnected("未获取到有效访问令牌".into()));
                let wait = Duration::from_secs(backoff_secs);
                backoff_secs = (backoff_secs * 2).min(60);
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            };

            let req = match build_ws_request(&ws_base, &access_token) {
                Ok(r) => r,
                Err(msg) => {
                    let _ = event_tx.send(RealtimeEvent::Disconnected(msg));
                    let wait = Duration::from_secs(backoff_secs);
                    backoff_secs = (backoff_secs * 2).min(60);
                    tokio::select! {
                        _ = stop_rx.changed() => break,
                        _ = tokio::time::sleep(wait) => {}
                    }
                    continue;
                }
            };

            let connect_res = tokio::select! {
                _ = stop_rx.changed() => break,
                res = connect_async(req) => res,
            };

            match connect_res {
                Ok((mut ws, _)) => {
                    // Vaultwarden & official Bitwarden Cloud SignalR both speak `messagepack` v1!
                    // (Vaultwarden ONLY replies `{}\x1e` to `{"protocol":"messagepack","version":1}`.)
                    let handshake = format!("{{\"protocol\":\"messagepack\",\"version\":1}}{RECORD_SEP}");
                    if ws.send(Message::Text(handshake.into())).await.is_err() {
                        let _ = event_tx.send(RealtimeEvent::Disconnected("握手发送失败".into()));
                    } else {
                        backoff_secs = 2;
                        let _ = event_tx.send(RealtimeEvent::Connected);

                        // Vaultwarden drops silent clients after 30s; send MessagePack Ping ([0x02, 0x91, 0x06]) every 15s
                        let mut ping_interval = tokio::time::interval(Duration::from_secs(15));
                        const MSGPACK_PING: &[u8] = &[0x02, 0x91, 0x06];
                        loop {
                            tokio::select! {
                                _ = stop_rx.changed() => {
                                    let _ = ws.close(None).await;
                                    return;
                                }
                                _ = ping_interval.tick() => {
                                    if ws.send(Message::Binary(MSGPACK_PING.to_vec().into())).await.is_err() {
                                        break;
                                    }
                                }
                                maybe_msg = ws.next() => {
                                    match maybe_msg {
                                        Some(Ok(Message::Text(txt))) => {
                                            for frame in txt.split(RECORD_SEP).filter(|s| !s.trim().is_empty()) {
                                                if let Ok(val) = serde_json::from_str::<Value>(frame) {
                                                    let mtype = val.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
                                                    // SignalR invocation = 1
                                                    if mtype == 1 {
                                                        let target = val
                                                            .get("target")
                                                            .and_then(|v| v.as_str())
                                                            .unwrap_or("ReceiveMessage");
                                                        let push_type = val
                                                            .get("arguments")
                                                            .and_then(|a| a.get(0))
                                                            .and_then(|arg| arg.get("type").or_else(|| arg.get("Type")))
                                                            .and_then(|t| t.as_u64());
                                                        if push_type == Some(15) {
                                                            let req_id = val
                                                                .get("arguments")
                                                                .and_then(|a| a.get(0))
                                                                .and_then(|arg| arg.get("payload").or_else(|| arg.get("Payload")))
                                                                .and_then(|p| p.get("id").or_else(|| p.get("Id")))
                                                                .and_then(|id| id.as_str())
                                                                .map(str::to_string);
                                                            let _ = event_tx.send(RealtimeEvent::AuthRequestPush {
                                                                request_id: req_id,
                                                            });
                                                        } else {
                                                            let _ = event_tx.send(RealtimeEvent::SyncRequired {
                                                                reason: format!("实时推送 ({target})"),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Some(Ok(Message::Binary(bin))) => {
                                            // Ignore handshake reply `{}\x1e` (3 bytes) and MessagePack Ping `[0x02, 0x91, 0x06]` (3 bytes)
                                            if bin.len() <= 4 {
                                                continue;
                                            }
                                            // Vaultwarden/Bitwarden MessagePack `ReceiveMessage` invocation
                                            if !bin.windows(14).any(|w| w == b"ReceiveMessage") {
                                                continue;
                                            }
                                            if is_msgpack_auth_request(&bin) {
                                                let _ = event_tx.send(RealtimeEvent::AuthRequestPush {
                                                    request_id: None,
                                                });
                                            } else {
                                                let _ = event_tx.send(RealtimeEvent::SyncRequired {
                                                    reason: "实时推送 (MessagePack)".into(),
                                                });
                                            }
                                        }
                                        Some(Ok(Message::Ping(p))) => {
                                            let _ = ws.send(Message::Pong(p)).await;
                                        }
                                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        let _ = event_tx.send(RealtimeEvent::Disconnected("连接已断开，重连中".into()));
                    }
                }
                Err(e) => {
                    let _ = event_tx.send(RealtimeEvent::Disconnected(sanitize_ws_error(&e.to_string())));
                }
            }

            let wait = Duration::from_secs(backoff_secs);
            backoff_secs = (backoff_secs * 2).min(60);
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_request_uses_bearer_header_without_query_token() {
        let req = build_ws_request("wss://vault.example.com/notifications", "secret-jwt-123").unwrap();
        assert_eq!(req.uri().to_string(), "wss://vault.example.com/notifications/hub");
        assert!(req.uri().query().is_none());
        assert_eq!(
            req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
            Some("Bearer secret-jwt-123")
        );
    }

    #[test]
    fn sanitize_ws_error_strips_tokens_and_query_secrets() {
        let raw = "HTTP error connecting to wss://vault.example.com/hub?access_token=super-secret-jwt&foo=bar with Authorization: Bearer top-secret-bearer";
        let sanitized = sanitize_ws_error(raw);
        assert!(!sanitized.contains("super-secret-jwt"));
        assert!(!sanitized.contains("top-secret-bearer"));
        assert!(!sanitized.contains("foo=bar"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[test]
    fn msgpack_detects_both_uppercase_and_lowercase_type_15() {
        let mut upper = b"ReceiveMessage".to_vec();
        upper.extend_from_slice(&[0xa4, b'T', b'y', b'p', b'e', 0x0f]);
        assert!(is_msgpack_auth_request(&upper));

        let mut lower = b"ReceiveMessage".to_vec();
        lower.extend_from_slice(&[0xa4, b't', b'y', b'p', b'e', 0x0f]);
        assert!(is_msgpack_auth_request(&lower));

        let mut sync_push = b"ReceiveMessage".to_vec();
        sync_push.extend_from_slice(&[0xa4, b't', b'y', b'p', b'e', 0x02]);
        assert!(!is_msgpack_auth_request(&sync_push));
    }
}
