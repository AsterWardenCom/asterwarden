//! Cross-platform Safe Clipboard with Timed Auto-Clear & OS History/Cloud Exclusion

use arboard::Clipboard;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

static CLIPBOARD_GENERATION: GenerationGate = GenerationGate::new();

#[derive(Debug)]
pub(crate) struct GenerationGate {
    counter: AtomicU64,
}

impl GenerationGate {
    pub const fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
        }
    }

    pub fn next_token(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn is_current(&self, token: u64) -> bool {
        self.counter.load(Ordering::SeqCst) == token
    }
}

pub(crate) const WIN_EXCLUDE_MONITOR_FORMAT: &str = "ExcludeClipboardContentFromMonitorProcessing";
pub(crate) const WIN_CAN_INCLUDE_HISTORY_FORMAT: &str = "CanIncludeInClipboardHistory";
pub(crate) const WIN_CAN_UPLOAD_CLOUD_FORMAT: &str = "CanUploadClipboardContentToCloudClipboard";

pub(crate) fn windows_exclusion_formats() -> [(&'static str, [u8; 4]); 3] {
    [
        (WIN_EXCLUDE_MONITOR_FORMAT, 1u32.to_le_bytes()),
        (WIN_CAN_INCLUDE_HISTORY_FORMAT, 0u32.to_le_bytes()),
        (WIN_CAN_UPLOAD_CLOUD_FORMAT, 0u32.to_le_bytes()),
    ]
}

#[cfg(target_os = "windows")]
fn set_clipboard_secret_platform(value: &str) -> Result<(), String> {
    use std::ffi::c_void;
    use std::ptr;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(h_wnd_new_owner: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                CloseClipboard();
            }
        }
    }

    unsafe fn alloc_and_set(format: u32, bytes: &[u8]) -> Result<(), String> {
        let h_mem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if h_mem.is_null() {
            return Err("GlobalAlloc failed for clipboard".into());
        }
        let locked = unsafe { GlobalLock(h_mem) };
        if locked.is_null() {
            unsafe {
                GlobalFree(h_mem);
            }
            return Err("GlobalLock failed for clipboard".into());
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), locked.cast::<u8>(), bytes.len());
            GlobalUnlock(h_mem);
        }
        let res = unsafe { SetClipboardData(format, h_mem) };
        if res.is_null() {
            unsafe {
                GlobalFree(h_mem);
            }
            return Err(format!(
                "SetClipboardData({format}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    let mut opened = false;
    for _ in 0..5 {
        if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
            opened = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !opened {
        return Err(format!(
            "剪贴板打开失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _guard = ClipboardGuard;

    if unsafe { EmptyClipboard() } == 0 {
        return Err(format!(
            "清空剪贴板失败: {}",
            std::io::Error::last_os_error()
        ));
    }

    let utf16: Zeroizing<Vec<u16>> = Zeroizing::new(
        value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect(),
    );
    let byte_slice = unsafe {
        std::slice::from_raw_parts(utf16.as_ptr().cast::<u8>(), utf16.len() * 2)
    };
    unsafe { alloc_and_set(CF_UNICODETEXT, byte_slice)? };

    for (fmt_name, payload) in windows_exclusion_formats() {
        let wide: Vec<u16> = fmt_name.encode_utf16().chain(std::iter::once(0)).collect();
        let fmt_id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if fmt_id != 0 {
            let _ = unsafe { alloc_and_set(fmt_id, &payload) };
        }
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn set_clipboard_secret_platform(value: &str) -> Result<(), String> {
    let mut cb = Clipboard::new().map_err(|e| format!("剪贴板初始化失败: {e}"))?;
    cb.set_text(value)
        .map_err(|e| format!("剪贴板写入失败: {e}"))?;

    // Mark clipboard item with macOS NSPasteboard ConcealedType & TransientType so
    // clipboard managers ignore sensitive credentials.
    use std::ffi::{c_char, c_void};
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    unsafe {
        type Msg0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
        type Msg1Ptr = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
        type Msg1Obj = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
        type Msg2Obj =
            unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> i8;

        let msg0: Msg0 = std::mem::transmute(objc_msgSend as *const c_void);
        let msg1_ptr: Msg1Ptr = std::mem::transmute(objc_msgSend as *const c_void);
        let msg1_obj: Msg1Obj = std::mem::transmute(objc_msgSend as *const c_void);
        let msg2_obj: Msg2Obj = std::mem::transmute(objc_msgSend as *const c_void);

        let ns_pb_cls = objc_getClass(c"NSPasteboard".as_ptr());
        let ns_str_cls = objc_getClass(c"NSString".as_ptr());
        let ns_arr_cls = objc_getClass(c"NSArray".as_ptr());
        let ns_data_cls = objc_getClass(c"NSData".as_ptr());
        if ns_pb_cls.is_null()
            || ns_str_cls.is_null()
            || ns_arr_cls.is_null()
            || ns_data_cls.is_null()
        {
            return Ok(());
        }

        let pb = msg0(ns_pb_cls, sel_registerName(c"generalPasteboard".as_ptr()));
        let empty_data = msg0(ns_data_cls, sel_registerName(c"data".as_ptr()));
        if pb.is_null() || empty_data.is_null() {
            return Ok(());
        }

        let sel_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
        let sel_arr_obj = sel_registerName(c"arrayWithObject:".as_ptr());
        let sel_add_types = sel_registerName(c"addTypes:owner:".as_ptr());
        let sel_set_data = sel_registerName(c"setData:forType:".as_ptr());

        for uti in [
            c"org.nspasteboard.ConcealedType",
            c"org.nspasteboard.TransientType",
        ] {
            let type_str = msg1_ptr(ns_str_cls, sel_utf8, uti.as_ptr());
            if !type_str.is_null() {
                let arr = msg1_obj(ns_arr_cls, sel_arr_obj, type_str);
                if !arr.is_null() {
                    let _ = msg2_obj(pb, sel_add_types, arr, std::ptr::null_mut());
                    let _ = msg2_obj(pb, sel_set_data, empty_data, type_str);
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn set_clipboard_secret_platform(value: &str) -> Result<(), String> {
    let mut cb = Clipboard::new().map_err(|e| format!("剪贴板初始化失败: {e}"))?;
    cb.set_text(value)
        .map_err(|e| format!("剪贴板写入失败: {e}"))?;
    Ok(())
}

fn should_clear_with_gen(
    current_gen: &GenerationGate,
    my_gen: u64,
    current_clipboard_text: &str,
    expected_sha256: &[u8],
) -> bool {
    if !current_gen.is_current(my_gen) {
        return false;
    }
    Sha256::digest(current_clipboard_text.as_bytes()).as_slice() == expected_sha256
}

/// Copy a secret string to the system clipboard and automatically wipe it after `clear_after_secs`
/// (only if no newer secret copy has superseded this timer AND the clipboard still contains
/// that exact secret, so user's later copies are never clobbered).
pub fn copy_secret_with_auto_clear(value: String, clear_after_secs: u64) -> Result<(), String> {
    let value = Zeroizing::new(value);
    let my_gen = CLIPBOARD_GENERATION.next_token();
    set_clipboard_secret_platform(value.as_str())?;

    if clear_after_secs > 0 {
        let expected = Sha256::digest(value.as_bytes());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(clear_after_secs));
            if !CLIPBOARD_GENERATION.is_current(my_gen) {
                return;
            }
            if let Ok(mut cb2) = Clipboard::new() {
                if let Ok(current) = cb2.get_text() {
                    let current = Zeroizing::new(current);
                    if should_clear_with_gen(
                        &CLIPBOARD_GENERATION,
                        my_gen,
                        current.as_str(),
                        expected.as_slice(),
                    ) {
                        let _ = cb2.set_text(String::new());
                    }
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_token_prevents_older_timer_from_clearing_newer_identical_copy() {
        let gate = GenerationGate::new();
        let secret = "S3cr3tP@ssword!";
        let digest = Sha256::digest(secret.as_bytes());

        // Copy #1
        let gen1 = gate.next_token();
        assert!(should_clear_with_gen(&gate, gen1, secret, digest.as_slice()));

        // Copy #2 of the exact same secret cancels timer #1
        let gen2 = gate.next_token();
        assert!(
            !should_clear_with_gen(&gate, gen1, secret, digest.as_slice()),
            "older timer gen1 MUST NOT clear after newer identical copy gen2"
        );
        assert!(should_clear_with_gen(&gate, gen2, secret, digest.as_slice()));

        // Different clipboard content also blocks wipe
        assert!(!should_clear_with_gen(
            &gate,
            gen2,
            "something else",
            digest.as_slice()
        ));
    }

    #[test]
    fn windows_exclusion_formats_include_history_and_cloud_disable_flags() {
        let fmts = windows_exclusion_formats();
        assert_eq!(fmts[0].0, "ExcludeClipboardContentFromMonitorProcessing");
        assert_eq!(fmts[1], ("CanIncludeInClipboardHistory", [0, 0, 0, 0]));
        assert_eq!(
            fmts[2],
            ("CanUploadClipboardContentToCloudClipboard", [0, 0, 0, 0])
        );
    }
}
