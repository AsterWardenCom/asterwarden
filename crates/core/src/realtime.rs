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
use tokio_tungstenite::{connect_async, tungstenite::Message};

use crate::api::resolve_endpoints;
use crate::types::ServerConfig;

const RECORD_SEP: char = '\x1e';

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

            let url = format!(
                "{}/hub?access_token={}",
                ws_base.trim_end_matches('/'),
                url::form_urlencoded::byte_serialize(access_token.as_bytes()).collect::<String>()
            );

            let connect_res = tokio::select! {
                _ = stop_rx.changed() => break,
                res = connect_async(&url) => res,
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
                                            let is_receive_msg = bin
                                                .windows(14)
                                                .any(|w| w == b"ReceiveMessage");
                                            if !is_receive_msg {
                                                continue;
                                            }
                                            // In MessagePack, `"Type": 15` (UpdateType::AuthRequest) encodes as `[0xa4, 'T', 'y', 'p', 'e', 0x0f]`
                                            let is_auth_request = bin
                                                .windows(6)
                                                .any(|w| w == [0xa4, b'T', b'y', b'p', b'e', 0x0f]);
                                            if is_auth_request {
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
                    let _ = event_tx.send(RealtimeEvent::Disconnected(e.to_string()));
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
