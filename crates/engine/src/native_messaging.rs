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
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const NATIVE_HOST_NAME: &str = "com.asterwarden.desktop";
pub const MAX_NATIVE_REQUEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_NATIVE_RESPONSE_BYTES: usize = 1024 * 1024;

#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn posix_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub(crate) fn serialize_native_response(
    req_id: Value,
    mut out_val: Value,
) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    if let Some(obj) = out_val.as_object_mut() {
        obj.insert("id".into(), req_id.clone());
    }
    let bytes = Zeroizing::new(serde_json::to_vec(&out_val)?);
    if bytes.len() <= MAX_NATIVE_RESPONSE_BYTES {
        return Ok(bytes);
    }
    let fallback = json!({
        "id": req_id,
        "ok": false,
        "error": format!("Native Messaging 响应超过 1 MiB 限制 ({} bytes)", bytes.len()),
    });
    Ok(Zeroizing::new(serde_json::to_vec(&fallback)?))
}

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
        if msg_len == 0 || msg_len > MAX_NATIVE_REQUEST_BYTES {
            break;
        }
        let mut buf = Zeroizing::new(vec![0u8; msg_len]);
        if stdin.read_exact(&mut buf).is_err() {
            break;
        }

        let req: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
        drop(buf);
        let req_id = req.get("id").cloned().unwrap_or(Value::Null);
        let out_val = dispatch_native_request(&req).await;
        let bytes = serialize_native_response(req_id, out_val)?;
        stdout.write_all(&(bytes.len() as u32).to_le_bytes())?;
        stdout.write_all(&bytes)?;
        stdout.flush()?;
    }

    Ok(())
}

async fn dispatch_native_request(req: &Value) -> Value {
    let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "ping" | "status" => forward_ipc(IpcCommand::Status).await,
        "unlock_biometric" => forward_ipc(build_unlock_biometric_command(req)).await,
        "claim_unlock_handoff" => {
            let email = req
                .get("email")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let server = req
                .get("server")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            forward_ipc(IpcCommand::ClaimUnlockHandoff { email, server }).await
        }
        "get_snapshot" => {
            json!({ "ok": false, "error": "get_snapshot 已禁用，请通过生物识别授权的 unlock_biometric 同步" })
        }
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
    }
}

fn build_unlock_biometric_command(req: &Value) -> IpcCommand {
    let email = req
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let server = req
        .get("server")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    IpcCommand::UnlockBiometric {
        email,
        server,
        require_biometric: Some(true),
    }
}

async fn forward_ipc(cmd: IpcCommand) -> Value {
    match try_send_ipc(cmd).await {
        Ok(Some(IpcResponse::Ok { data })) => json!({ "ok": true, "data": data }),
        Ok(Some(IpcResponse::Err { message })) => json!({ "ok": false, "error": message }),
        Ok(None) => json!({ "ok": false, "error": "Aster Warden 桌面端未运行" }),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    }
}

/// Detect whether the current engine binary resides inside an ephemeral AppImage mount
/// (e.g. `/tmp/.mount_aster-XXXXXX/...`) that disappears when the AppImage exits.
pub(crate) fn is_ephemeral_appimage_exe(exe_path: &Path, appimage_env: Option<&OsStr>) -> bool {
    if let Some(val) = appimage_env {
        if !val.is_empty() {
            return true;
        }
    }
    let s = exe_path.to_string_lossy();
    s.starts_with("/tmp/.mount_") || s.contains("/.mount_")
}

/// On Linux AppImage runs, copy `asterwarden-engine` into the persistent user `native-messaging`
/// directory so browsers can still launch it after the AppImage restarts or remounts.
pub(crate) fn resolve_persistent_native_host_binary(
    exe_path: &Path,
    host_dir: &Path,
    appimage_env: Option<&OsStr>,
) -> Result<PathBuf, String> {
    if !is_ephemeral_appimage_exe(exe_path, appimage_env) {
        return Ok(exe_path.to_path_buf());
    }

    let stable_bin = host_dir.join("asterwarden-engine");
    let same_content = (|| -> Option<bool> {
        let src_meta = std::fs::metadata(exe_path).ok()?;
        let dst_meta = std::fs::metadata(&stable_bin).ok()?;
        if !dst_meta.is_file() || src_meta.len() != dst_meta.len() {
            return Some(false);
        }
        let mut src = std::fs::File::open(exe_path).ok()?;
        let mut dst = std::fs::File::open(&stable_bin).ok()?;
        let mut b1 = [0u8; 64 * 1024];
        let mut b2 = [0u8; 64 * 1024];
        loop {
            let n1 = src.read(&mut b1).ok()?;
            let n2 = dst.read(&mut b2).ok()?;
            if n1 != n2 || b1[..n1] != b2[..n2] {
                return Some(false);
            }
            if n1 == 0 {
                return Some(true);
            }
        }
    })()
    .unwrap_or(false);

    if same_content {
        #[cfg(not(target_os = "windows"))]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&stable_bin, std::fs::Permissions::from_mode(0o700));
        }
        return Ok(stable_bin);
    }

    let tmp_bin = host_dir.join(format!(".asterwarden-engine.tmp.{}", std::process::id()));
    std::fs::copy(exe_path, &tmp_bin)
        .map_err(|e| format!("复制持久化 Native Messaging 宿主程序失败: {e}"))?;
    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_bin, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("设置 Native Messaging 宿主程序权限失败: {e}"))?;
    }
    std::fs::rename(&tmp_bin, &stable_bin)
        .map_err(|e| format!("更新持久化 Native Messaging 宿主程序失败: {e}"))?;
    Ok(stable_bin)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn collect_linux_native_messaging_dirs(
    home: &Path,
    config_home: Option<&Path>,
) -> Vec<PathBuf> {
    let config_base = match config_home {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        _ => home.join(".config"),
    };
    let mut dirs = vec![config_base.join("google-chrome").join("NativeMessagingHosts")];
    for browser_root in [
        "BraveSoftware/Brave-Browser",
        "BraveSoftware/Brave-Browser-Beta",
        "BraveSoftware/Brave-Browser-Nightly",
        "chromium",
        "microsoft-edge",
        "microsoft-edge-beta",
        "vivaldi",
        "google-chrome-beta",
        "google-chrome-unstable",
    ] {
        let root_path = config_base.join(browser_root);
        if root_path.exists() {
            dirs.push(root_path.join("NativeMessagingHosts"));
        }
    }
    dirs
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn collect_macos_native_messaging_dirs(home: &Path) -> Vec<PathBuf> {
    let app_support = home.join("Library").join("Application Support");
    let mut dirs = vec![app_support
        .join("Google/Chrome")
        .join("NativeMessagingHosts")];
    for browser_root in [
        "BraveSoftware/Brave-Browser",
        "Chromium",
        "Microsoft Edge",
        "Vivaldi",
    ] {
        let root_path = app_support.join(browser_root);
        if root_path.exists() {
            dirs.push(root_path.join("NativeMessagingHosts"));
        }
    }
    dirs
}

fn write_native_host_launcher(exe_path: &Path, host_dir: &Path) -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        let cmd_path = host_dir.join("asterwarden-native-host.cmd");
        let script = format!(
            "@echo off\r\n\"{}\" --native-messaging\r\n",
            exe_path.display()
        );
        std::fs::write(&cmd_path, script).map_err(|e| e.to_string())?;
        Ok(cmd_path)
    }

    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::PermissionsExt;
        let sh_path = host_dir.join("asterwarden-native-host.sh");
        let quoted_exe = posix_single_quote(&exe_path.to_string_lossy());
        let script = format!("#!/bin/sh\nexec {quoted_exe} --native-messaging\n");
        std::fs::write(&sh_path, script).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&sh_path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("设置 Native Messaging 脚本权限失败: {e}"))?;
        Ok(sh_path)
    }
}

fn sync_manifest_to_browsers(manifest_path: &Path) -> Result<(), String> {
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
            for target_dir in collect_macos_native_messaging_dirs(&home) {
                std::fs::create_dir_all(&target_dir)
                    .map_err(|e| format!("创建 NativeMessagingHosts 目录失败: {e}"))?;
                let target = target_dir.join(format!("{NATIVE_HOST_NAME}.json"));
                std::fs::copy(manifest_path, target)
                    .map_err(|e| format!("复制 Native Messaging 清单失败: {e}"))?;
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(home) = directories::UserDirs::new().map(|u| u.home_dir().to_path_buf()) {
            let xdg_cfg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
            for target_dir in collect_linux_native_messaging_dirs(&home, xdg_cfg.as_deref()) {
                std::fs::create_dir_all(&target_dir)
                    .map_err(|e| format!("创建 NativeMessagingHosts 目录失败: {e}"))?;
                let target = target_dir.join(format!("{NATIVE_HOST_NAME}.json"));
                std::fs::copy(manifest_path, target)
                    .map_err(|e| format!("复制 Native Messaging 清单失败: {e}"))?;
            }
        }
    }

    Ok(())
}

/// One-click Native Messaging Host registration for Chrome, Brave, Edge & Chromium!
pub fn install_native_messaging_manifest(extension_id: &str) -> Result<String, String> {
    let ext_id = extension_id.trim();
    if ext_id.len() != 32 || !ext_id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(
            "请填写 Aster Warden 浏览器插件 ID（在扩展管理页面可复制）".into(),
        );
    }

    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let host_dir = data_dir().join("native-messaging");
    std::fs::create_dir_all(&host_dir).map_err(|e| e.to_string())?;
    let persistent_exe =
        resolve_persistent_native_host_binary(&exe_path, &host_dir, std::env::var_os("APPIMAGE").as_deref())?;
    let host_bin_path = write_native_host_launcher(&persistent_exe, &host_dir)?;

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

    sync_manifest_to_browsers(&manifest_path)?;

    Ok(manifest_path.display().to_string())
}

/// Refresh an already-installed Native Messaging host binary/launcher on engine startup
/// (keeps AppImage copies up to date and repairs browser manifests without changing `allowed_origins`).
pub fn refresh_native_messaging_host_if_installed() -> Result<(), String> {
    let host_dir = data_dir().join("native-messaging");
    let manifest_path = host_dir.join(format!("{NATIVE_HOST_NAME}.json"));
    if !manifest_path.is_file() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let mut manifest: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let has_origins = manifest
        .get("allowed_origins")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| !arr.is_empty());
    if !has_origins {
        return Ok(());
    }

    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let persistent_exe =
        resolve_persistent_native_host_binary(&exe_path, &host_dir, std::env::var_os("APPIMAGE").as_deref())?;
    let host_bin_path = write_native_host_launcher(&persistent_exe, &host_dir)?;
    if let Some(obj) = manifest.as_object_mut() {
        obj.insert("path".into(), json!(host_bin_path.display().to_string()));
    }
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    sync_manifest_to_browsers(&manifest_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn native_messaging_disables_get_snapshot_and_forces_require_biometric() {
        let res = dispatch_native_request(&json!({ "action": "get_snapshot" })).await;
        assert_eq!(res["ok"], false);
        assert!(
            res["error"].as_str().is_some_and(|e| e.contains("禁用")),
            "expected disabled error, got: {res}"
        );

        let cmd = build_unlock_biometric_command(&json!({
            "action": "unlock_biometric",
            "email": "user@example.com",
            "requireBiometric": false,
        }));
        match cmd {
            IpcCommand::UnlockBiometric {
                require_biometric, ..
            } => assert_eq!(require_biometric, Some(true)),
            other => panic!("unexpected cmd: {other:?}"),
        }
    }

    #[test]
    fn posix_single_quote_neutralizes_shell_metacharacters() {
        assert_eq!(
            posix_single_quote("/opt/Aster's $HOME/`id`/engine"),
            "'/opt/Aster'\\''s $HOME/`id`/engine'"
        );
    }

    #[test]
    fn native_response_enforces_one_mib_limit() {
        let huge = json!({
            "ok": true,
            "data": "A".repeat(MAX_NATIVE_RESPONSE_BYTES + 128),
        });
        let encoded = serialize_native_response(json!(42), huge).expect("serialize");
        assert!(encoded.len() <= MAX_NATIVE_RESPONSE_BYTES);
        let parsed: Value = serde_json::from_slice(&encoded).expect("json");
        assert_eq!(parsed["id"], 42);
        assert_eq!(parsed["ok"], false);
        assert!(parsed["error"].as_str().is_some_and(|e| e.contains("1 MiB")));
    }

    #[test]
    fn appimage_detection_and_persistent_host_copy_work() {
        assert!(is_ephemeral_appimage_exe(
            Path::new("/tmp/.mount_aster-123456/resources/asterwarden-engine"),
            None
        ));
        assert!(is_ephemeral_appimage_exe(
            Path::new("/usr/bin/asterwarden-engine"),
            Some(OsStr::new("/home/user/AsterWarden.AppImage"))
        ));
        assert!(!is_ephemeral_appimage_exe(
            Path::new("/opt/Aster Warden/resources/asterwarden-engine"),
            None
        ));

        let tmp = std::env::temp_dir().join(format!(
            "aw-nm-appimage-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let src_dir = tmp.join("mount");
        let host_dir = tmp.join("host");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&host_dir).unwrap();

        let fake_exe = src_dir.join("asterwarden-engine");
        std::fs::write(&fake_exe, b"engine-v1").unwrap();

        // Non-AppImage path returns original executable without copying
        let direct = resolve_persistent_native_host_binary(&fake_exe, &host_dir, None).unwrap();
        assert_eq!(direct, fake_exe);

        // AppImage path copies into persistent host_dir/asterwarden-engine
        let stable = resolve_persistent_native_host_binary(
            &fake_exe,
            &host_dir,
            Some(OsStr::new("/home/user/AsterWarden.AppImage")),
        )
        .unwrap();
        assert_eq!(stable, host_dir.join("asterwarden-engine"));
        assert_eq!(std::fs::read(&stable).unwrap(), b"engine-v1");

        // Updated AppImage binary refreshes the persistent copy
        std::fs::write(&fake_exe, b"engine-v2-updated").unwrap();
        let stable2 = resolve_persistent_native_host_binary(
            &fake_exe,
            &host_dir,
            Some(OsStr::new("/home/user/AsterWarden.AppImage")),
        )
        .unwrap();
        assert_eq!(stable2, stable);
        assert_eq!(std::fs::read(&stable2).unwrap(), b"engine-v2-updated");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn linux_and_macos_native_messaging_dirs_include_brave_and_installed_browsers() {
        let tmp = std::env::temp_dir().join(format!(
            "aw-nm-browsers-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let cfg = tmp.join(".config");
        std::fs::create_dir_all(cfg.join("BraveSoftware/Brave-Browser")).unwrap();
        std::fs::create_dir_all(cfg.join("chromium")).unwrap();
        std::fs::create_dir_all(cfg.join("microsoft-edge")).unwrap();

        let linux_dirs = collect_linux_native_messaging_dirs(&tmp, None);
        assert!(linux_dirs.contains(&cfg.join("google-chrome/NativeMessagingHosts")));
        assert!(linux_dirs.contains(&cfg.join("BraveSoftware/Brave-Browser/NativeMessagingHosts")));
        assert!(linux_dirs.contains(&cfg.join("chromium/NativeMessagingHosts")));
        assert!(linux_dirs.contains(&cfg.join("microsoft-edge/NativeMessagingHosts")));
        // Uninstalled browsers are not polluted
        assert!(!linux_dirs.contains(&cfg.join("vivaldi/NativeMessagingHosts")));

        let mac_support = tmp.join("Library/Application Support");
        std::fs::create_dir_all(mac_support.join("BraveSoftware/Brave-Browser")).unwrap();
        let mac_dirs = collect_macos_native_messaging_dirs(&tmp);
        assert!(mac_dirs.contains(&mac_support.join("Google/Chrome/NativeMessagingHosts")));
        assert!(mac_dirs.contains(&mac_support.join("BraveSoftware/Brave-Browser/NativeMessagingHosts")));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
