//! Cross-platform Safe Clipboard with Timed Auto-Clear

use arboard::Clipboard;
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::Zeroizing;

/// Copy a secret string to the system clipboard and automatically wipe it after `clear_after_secs`
/// (only if the clipboard still contains that exact secret, so user's later copies are never clobbered).
pub fn copy_secret_with_auto_clear(value: String, clear_after_secs: u64) -> Result<(), String> {
    let mut cb = Clipboard::new().map_err(|e| format!("剪贴板初始化失败: {e}"))?;
    let value = Zeroizing::new(value);
    cb.set_text(value.as_str())
        .map_err(|e| format!("剪贴板写入失败: {e}"))?;

    if clear_after_secs > 0 {
        let expected = Sha256::digest(value.as_bytes());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(clear_after_secs));
            if let Ok(mut cb2) = Clipboard::new() {
                if let Ok(current) = cb2.get_text() {
                    let current = Zeroizing::new(current);
                    if Sha256::digest(current.as_bytes()) == expected {
                        let _ = cb2.set_text(String::new());
                    }
                }
            }
        });
    }
    Ok(())
}
