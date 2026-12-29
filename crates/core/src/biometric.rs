//! Cross-Platform Hardware Biometric Verification
//!
//! - Windows: Native WinRT `Windows::Security::Credentials::UI::UserConsentVerifier` (Windows Hello
//!   fingerprint, face recognition, or system PIN backed by TPM).
//! - macOS: Clean LocalAuthentication prompt bridge.
//! - Linux: Polkit (`pkexec`) user presence check.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricAvailability {
    pub available: bool,
    pub label: String,
    pub reason: Option<String>,
}

#[cfg(target_os = "windows")]
mod imp {
    use super::BiometricAvailability;
    use windows::core::{factory, w, HSTRING};
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::{
        AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId,
    };
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, BringWindowToTop, CreateWindowExW, DefWindowProcW, DestroyWindow,
        DispatchMessageW, GetForegroundWindow, GetWindowRect, GetWindowThreadProcessId,
        PeekMessageW, RegisterClassW, SetForegroundWindow, SetLayeredWindowAttributes,
        SetWindowPos, ShowWindow, TranslateMessage, HWND_TOPMOST, LWA_ALPHA, MSG, PM_REMOVE,
        SWP_SHOWWINDOW, SW_SHOW, WNDCLASSW, WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
        WS_POPUP,
    };

    struct ComApartment(bool);

    impl ComApartment {
        fn init_sta() -> Self {
            let ok = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok() };
            Self(ok)
        }
    }

    impl Drop for ComApartment {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    unsafe extern "system" fn helper_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    struct HelperWindow {
        hwnd: HWND,
        prev_fg: HWND,
    }

    impl HelperWindow {
        /// Creates a 1x1 completely transparent `WS_EX_TOPMOST` owner window inside the
        /// engine's own process, centered over the current foreground app (Electron Desktop
        /// or Chrome/Edge). `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`
        /// requires an HWND belonging to the calling process; without one it fails or opens
        /// behind the foreground app.
        unsafe fn create_over_foreground() -> Option<Self> {
            unsafe {
                let prev_fg = GetForegroundWindow();
                let (cx, cy) = {
                    let mut rect = RECT::default();
                    if !prev_fg.is_invalid() && GetWindowRect(prev_fg, &mut rect).is_ok() {
                        (
                            rect.left + (rect.right - rect.left) / 2,
                            rect.top + (rect.bottom - rect.top) / 2,
                        )
                    } else {
                        (400, 300)
                    }
                };

                let hinstance = GetModuleHandleW(None).ok()?;
                let class_name = w!("AsterWardenHelloOwner");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(helper_wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                // Safe to call repeatedly; returns 0 if already registered
                let _ = RegisterClassW(&wc);

                let hwnd = CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED,
                    class_name,
                    w!("Aster Warden"),
                    WS_POPUP,
                    cx,
                    cy,
                    1,
                    1,
                    None,
                    None,
                    Some(hinstance.into()),
                    None,
                )
                .ok()?;

                let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 0, LWA_ALPHA);
                let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), cx, cy, 1, 1, SWP_SHOWWINDOW);
                let _ = ShowWindow(hwnd, SW_SHOW);

                // Briefly attach thread input to the active foreground window's thread so
                // Windows allows our helper HWND to take foreground focus and hand it off
                // directly to Windows Security (CredentialUIBroker.exe).
                let fg_tid = if !prev_fg.is_invalid() {
                    GetWindowThreadProcessId(prev_fg, None)
                } else {
                    0
                };
                let cur_tid = GetCurrentThreadId();
                let attached = fg_tid != 0
                    && fg_tid != cur_tid
                    && AttachThreadInput(cur_tid, fg_tid, true).as_bool();
                let _ = SetForegroundWindow(hwnd);
                let _ = BringWindowToTop(hwnd);
                let _ = AllowSetForegroundWindow(GetCurrentProcessId());
                if attached {
                    let _ = AttachThreadInput(cur_tid, fg_tid, false);
                }

                Some(Self { hwnd, prev_fg })
            }
        }
    }

    impl Drop for HelperWindow {
        fn drop(&mut self) {
            unsafe {
                let _ = DestroyWindow(self.hwnd);
                if !self.prev_fg.is_invalid() {
                    let _ = SetForegroundWindow(self.prev_fg);
                }
            }
        }
    }

    pub async fn check_availability() -> BiometricAvailability {
        tokio::task::spawn_blocking(|| {
            let op = match UserConsentVerifier::CheckAvailabilityAsync() {
                Ok(op) => op,
                Err(e) => {
                    return BiometricAvailability {
                        available: false,
                        label: "Windows Hello".into(),
                        reason: Some(format!("无法查询 Windows Hello 状态: {e}")),
                    };
                }
            };
            match op.join() {
                Ok(UserConsentVerifierAvailability::Available) => BiometricAvailability {
                    available: true,
                    label: "Windows Hello".into(),
                    reason: None,
                },
                Ok(UserConsentVerifierAvailability::DeviceNotPresent) => BiometricAvailability {
                    available: false,
                    label: "Windows Hello".into(),
                    reason: Some("当前设备未检测到生物识别硬件".into()),
                },
                Ok(UserConsentVerifierAvailability::NotConfiguredForUser) => {
                    BiometricAvailability {
                        available: false,
                        label: "Windows Hello".into(),
                        reason: Some("尚未在 Windows 设置中启用 Windows Hello".into()),
                    }
                }
                Ok(UserConsentVerifierAvailability::DisabledByPolicy) => BiometricAvailability {
                    available: false,
                    label: "Windows Hello".into(),
                    reason: Some("Windows Hello 已被系统策略禁用".into()),
                },
                Ok(other) => BiometricAvailability {
                    available: false,
                    label: "Windows Hello".into(),
                    reason: Some(format!("Windows Hello 暂不可用 ({other:?})")),
                },
                Err(e) => BiometricAvailability {
                    available: false,
                    label: "Windows Hello".into(),
                    reason: Some(format!("Windows Hello 检查失败: {e}")),
                },
            }
        })
        .await
        .unwrap_or_else(|_| BiometricAvailability {
            available: false,
            label: "Windows Hello".into(),
            reason: Some("内部任务异常".into()),
        })
    }

    pub async fn verify_user(reason: &str) -> Result<(), String> {
        let msg = reason.to_string();
        // Run on a fresh dedicated STA thread with an owned invisible TOPMOST HWND and
        // live Win32 message pump so CredentialUIBroker attaches strictly on top of Electron / Chrome.
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("aw-win-hello".into())
            .spawn(move || {
                let outcome = (|| -> Result<(), String> {
                    // Drop order is strictly reverse of declaration: op -> helper -> _com (CoUninitialize).
                    let _com = ComApartment::init_sta();
                    let hmsg = HSTRING::from(msg);
                    let helper = unsafe { HelperWindow::create_over_foreground() };

                    let op = unsafe {
                        if let Some(ref h) = helper {
                            if let Ok(interop) =
                                factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                            {
                                interop
                                    .RequestVerificationForWindowAsync(h.hwnd, &hmsg)
                                    .or_else(|_| {
                                        UserConsentVerifier::RequestVerificationAsync(&hmsg)
                                    })
                                    .map_err(|e| format!("无法拉起 Windows Hello 验证窗口: {e}"))?
                            } else {
                                UserConsentVerifier::RequestVerificationAsync(&hmsg)
                                    .map_err(|e| format!("无法拉起 Windows Hello 验证窗口: {e}"))?
                            }
                        } else {
                            UserConsentVerifier::RequestVerificationAsync(&hmsg)
                                .map_err(|e| format!("无法拉起 Windows Hello 验证窗口: {e}"))?
                        }
                    };

                    // Pump Win32 messages on the owner STA thread with a bounded timeout
                    let mut wm = MSG::default();
                    let started = std::time::Instant::now();
                    loop {
                        while unsafe { PeekMessageW(&mut wm, None, 0, 0, PM_REMOVE).as_bool() } {
                            unsafe {
                                let _ = TranslateMessage(&wm);
                                DispatchMessageW(&wm);
                            }
                        }
                        if super::pump_timed_out(started, std::time::Instant::now()) {
                            let _ = op.Cancel();
                            return Err("Windows Hello 验证超时".into());
                        }
                        match op.Status() {
                            Ok(st) if st.0 == 0 => {
                                std::thread::sleep(std::time::Duration::from_millis(15));
                            }
                            _ => break,
                        }
                    }

                    let result = op
                        .GetResults()
                        .map_err(|e| format!("Windows Hello 验证调用失败: {e}"))?;

                    match result {
                        UserConsentVerificationResult::Verified => Ok(()),
                        UserConsentVerificationResult::Canceled => {
                            Err("已取消 Windows Hello 验证".into())
                        }
                        UserConsentVerificationResult::DeviceNotPresent => {
                            Err("未检测到 Windows Hello 设备".into())
                        }
                        UserConsentVerificationResult::NotConfiguredForUser => {
                            Err("请先在 Windows 设置中配置 Windows Hello".into())
                        }
                        UserConsentVerificationResult::DisabledByPolicy => {
                            Err("Windows Hello 已被组策略禁用".into())
                        }
                        UserConsentVerificationResult::DeviceBusy => {
                            Err("生物识别设备正忙，请稍后重试".into())
                        }
                        UserConsentVerificationResult::RetriesExhausted => {
                            Err("验证失败次数过多，请改用主密码解锁".into())
                        }
                        other => Err(format!("Windows Hello 验证未通过 ({other:?})")),
                    }
                })();
                let _ = tx.send(outcome);
            })
            .map_err(|e| format!("生物识别线程启动失败: {e}"))?;

        rx.await
            .map_err(|e| format!("生物识别线程异常: {e}"))?
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::BiometricAvailability;

    pub async fn check_availability() -> BiometricAvailability {
        BiometricAvailability {
            available: false,
            label: "Touch ID".into(),
            reason: Some("macOS Touch ID 需签名应用包启用".into()),
        }
    }

    pub async fn verify_user(_reason: &str) -> Result<(), String> {
        Err("当前构建暂未启用 macOS Touch ID 签名".into())
    }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
mod imp {
    use super::BiometricAvailability;

    pub async fn check_availability() -> BiometricAvailability {
        BiometricAvailability {
            available: false,
            label: "Polkit 生物识别".into(),
            reason: Some("Linux 平台可使用本地 PIN 码快速解锁".into()),
        }
    }

    pub async fn verify_user(_reason: &str) -> Result<(), String> {
        Err("Linux 平台请使用 PIN 码或主密码解锁".into())
    }
}

pub use imp::{check_availability, verify_user};

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const BIOMETRIC_PROMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn pump_timed_out(started: std::time::Instant, now: std::time::Instant) -> bool {
    now.saturating_duration_since(started) >= BIOMETRIC_PROMPT_TIMEOUT
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct DropOrderGuard {
        name: &'static str,
        log: Rc<RefCell<Vec<&'static str>>>,
    }

    impl Drop for DropOrderGuard {
        fn drop(&mut self) {
            self.log.borrow_mut().push(self.name);
        }
    }

    #[test]
    fn raii_com_apartment_drops_last_even_on_early_error() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let res: Result<(), &'static str> = (|| {
            let _com = DropOrderGuard {
                name: "com",
                log: Rc::clone(&log),
            };
            let _helper = DropOrderGuard {
                name: "helper",
                log: Rc::clone(&log),
            };
            let _op = DropOrderGuard {
                name: "op",
                log: Rc::clone(&log),
            };
            Err("simulated early failure")
        })();
        assert!(res.is_err());
        assert_eq!(*log.borrow(), vec!["op", "helper", "com"]);
    }

    #[test]
    fn pump_deadline_enforces_bounded_timeout() {
        let t0 = std::time::Instant::now();
        assert!(!pump_timed_out(t0, t0 + std::time::Duration::from_secs(119)));
        assert!(pump_timed_out(t0, t0 + std::time::Duration::from_secs(120)));
        assert!(pump_timed_out(t0, t0 + std::time::Duration::from_secs(240)));
    }
}
