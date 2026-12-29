//! Chrome / Edge Native Messaging Host (`com.asterwarden.desktop`)
//!
//! Enables 1Password-style Desktop ↔ Browser Extension biometric unlock integration:
//! - Chrome Extension opens `chrome.runtime.connectNative("com.asterwarden.desktop")`
//! - Chrome launches `asterwarden-engine --native-messaging`
//! - Messages use standard 4-byte LE length prefix + JSON payload
//! - Bridges directly to the running Desktop Engine via authenticated `asterwarden-ipc`!

use asterwarden_core::store::data_dir;
use asterwarden_ipc::{try_send_ipc, IpcCommand, IpcResponse};
use serde_json::{json, Value};
use std::io::{self, Read, Write};

pub const NATIVE_HOST_NAME: &str = "com.asterwarden.desktop";

/// Run the Chrome Native Messaging stdin/stdout loop (invoked with `--native-messaging`).
pub async fn run_native_messaging_host() -> anyhow::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    loop {
        let mut len_buf = [0u8; 4];
        if stdin.read_exact(&mut len_buf).is_err() {
            break;
        }
        let msg_len = u32::from_le_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 8 * 1024 * 1024 {
            break;
        }
        let mut buf = vec![0u8; msg_len];
        if stdin.read_exact(&mut buf).is_err() {
            break;
        }

        let req: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
        let req_id = req.get("id").cloned().unwrap_or(Value::Null);
        let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");

        let resp_body = match action {
            "ping" | "status" => forward_ipc(IpcCommand::Status).await,
            "unlock_biometric" => {
                let email = req
                    .get("email")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let server = req
                    .get("server")
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                let require_biometric = req.get("requireBiometric").and_then(|v| v.as_bool());
                forward_ipc(IpcCommand::UnlockBiometric {
                    email,
                    server,
                    require_biometric,
                })
                .await
            }
            "get_snapshot" => forward_ipc(IpcCommand::ExtensionSnapshot).await,
            "sync" => forward_ipc(IpcCommand::Sync).await,
            "lock" => forward_ipc(IpcCommand::Lock).await,
            "switch_account" => {
                let account_id = req
                    .get("accountId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let email = req
                    .get("email")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let server = req
                    .get("server")
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                let user_key_b64 = req
                    .get("userKeyB64")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let v2_key_b64 = req
                    .get("v2KeyB64")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                forward_ipc(IpcCommand::SwitchAccount {
                    account_id,
                    email,
                    server,
                    user_key_b64,
                    v2_key_b64,
                })
                .await
            }
            "totp" => {
                let q = req
                    .get("query")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                forward_ipc(IpcCommand::Totp { query: q }).await
            }
            _ => json!({ "ok": false, "error": format!("未知 Native Messaging 指令: {action}") }),
        };

        let mut out_val = resp_body;
        if let Some(obj) = out_val.as_object_mut() {
            obj.insert("id".into(), req_id);
        }
        let bytes = serde_json::to_vec(&out_val)?;
        stdout.write_all(&(bytes.len() as u32).to_le_bytes())?;
        stdout.write_all(&bytes)?;
        stdout.flush()?;
    }

    Ok(())
}

async fn forward_ipc(cmd: IpcCommand) -> Value {
    match try_send_ipc(cmd).await {
        Ok(Some(IpcResponse::Ok { data })) => json!({ "ok": true, "data": data }),
        Ok(Some(IpcResponse::Err { message })) => json!({ "ok": false, "error": message }),
        Ok(None) => json!({ "ok": false, "error": "Aster Warden 桌面端未运行" }),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    }
}

/// One-click Native Messaging Host registration for Chrome & Edge!
pub fn install_native_messaging_manifest(extension_id: &str) -> Result<String, String> {
    let ext_id = extension_id.trim();
    if ext_id.len() != 32 || !ext_id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(
            "请填写 Aster Warden Chrome 插件 ID（在 chrome://extensions 页面可复制）".into(),
        );
    }

    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let host_dir = data_dir().join("native-messaging");
    std::fs::create_dir_all(&host_dir).map_err(|e| e.to_string())?;

    // On Windows, Chrome Native Messaging launches the binary without args, so we wrap
    // `asterwarden-engine.exe --native-messaging` in a clean `.cmd` launcher!
    #[cfg(target_os = "windows")]
    let host_bin_path = {
        let cmd_path = host_dir.join("asterwarden-native-host.cmd");
        let script = format!("@echo off\r\n\"{}\" --native-messaging\r\n", exe_path.display());
        std::fs::write(&cmd_path, script).map_err(|e| e.to_string())?;
        cmd_path
    };

    #[cfg(not(target_os = "windows"))]
    let host_bin_path = {
        use std::os::unix::fs::PermissionsExt;
        let sh_path = host_dir.join("asterwarden-native-host.sh");
        let script = format!("#!/bin/sh\nexec \"{}\" --native-messaging\n", exe_path.display());
        std::fs::write(&sh_path, script).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(&sh_path, std::fs::Permissions::from_mode(0o755));
        sh_path
    };

    let manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "Aster Warden Desktop Biometric & Vault Bridge",
        "path": host_bin_path.display().to_string(),
        "type": "stdio",
        "allowed_origins": [
            format!("chrome-extension://{ext_id}/")
        ]
    });
    let manifest_path = host_dir.join(format!("{NATIVE_HOST_NAME}.json"));
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    #[cfg(target_os = "windows")]
    {
        let mpath = manifest_path.display().to_string();
        for reg_key in [
            format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            format!(r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
        ] {
            let status = std::process::Command::new("reg")
                .args(["add", &reg_key, "/ve", "/t", "REG_SZ", "/d", &mpath, "/f"])
                .status()
                .map_err(|e| format!("注册表写入失败: {e}"))?;
            if !status.success() {
                return Err(format!("写入注册表 {reg_key} 失败"));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = directories::UserDirs::new().map(|u| u.home_dir().to_path_buf()) {
            let target = home
                .join("Library/Application Support/Google/Chrome/NativeMessagingHosts")
                .join(format!("{NATIVE_HOST_NAME}.json"));
            if let Some(parent) = target.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::copy(&manifest_path, target);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(home) = directories::UserDirs::new().map(|u| u.home_dir().to_path_buf()) {
            let target = home
                .join(".config/google-chrome/NativeMessagingHosts")
                .join(format!("{NATIVE_HOST_NAME}.json"));
            if let Some(parent) = target.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::copy(&manifest_path, target);
        }
    }

    Ok(manifest_path.display().to_string())
}
