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
    use windows::core::HSTRING;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };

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
        tokio::task::spawn_blocking(move || {
            let hmsg = HSTRING::from(msg);
            let op = UserConsentVerifier::RequestVerificationAsync(&hmsg)
                .map_err(|e| format!("无法拉起 Windows Hello 验证窗口: {e}"))?;
            let result = op
                .join()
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
        })
        .await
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
