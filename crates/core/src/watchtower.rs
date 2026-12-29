//! Local Zero-Knowledge Watchtower Security Audit + Optional HIBP k-Anonymity Breach Check

use chrono::{Datelike, Utc};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::generator::evaluate_strength_bits;
use crate::types::{CipherType, VaultItem};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchtowerSeverity {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchtowerKind {
    Weak,
    Reused,
    UnsecuredHttp,
    Missing2Fa,
    ExpiringCard,
    Breached,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchtowerIssue {
    pub item_id: String,
    pub item_name: String,
    pub subtitle: String,
    pub kind: WatchtowerKind,
    pub severity: WatchtowerSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchtowerReport {
    pub score: u8,
    pub total_logins: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub http_count: usize,
    pub missing_2fa_count: usize,
    pub expiring_card_count: usize,
    pub breached_count: usize,
    pub issues: Vec<WatchtowerIssue>,
}

const HIGH_VALUE_2FA_DOMAINS: &[&str] = &[
    "github.com",
    "google.com",
    "accounts.google.com",
    "cloudflare.com",
    "apple.com",
    "amazon.com",
    "aws.amazon.com",
    "microsoft.com",
    "discord.com",
    "x.com",
    "twitter.com",
    "stripe.com",
    "vercel.com",
    "paypal.com",
    "binance.com",
    "coinbase.com",
    "digitalocean.com",
];

fn extract_uri_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed)
        .or_else(|_| url::Url::parse(&format!("https://{trimmed}")))
        .ok()?;
    parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
}

fn is_high_value_2fa_uri(raw: &str) -> bool {
    let Some(host) = extract_uri_host(raw) else {
        return false;
    };
    HIGH_VALUE_2FA_DOMAINS
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

pub fn analyze_vault(items: &[VaultItem]) -> WatchtowerReport {
    analyze_vault_with_breaches(items, &HashMap::new())
}

pub fn analyze_vault_with_breaches(
    items: &[VaultItem],
    breach_counts: &HashMap<String, u32>,
) -> WatchtowerReport {
    let mut password_counts: HashMap<&str, usize> = HashMap::new();
    let mut total_logins = 0usize;

    for item in items {
        if item.cipher_type != CipherType::Login {
            continue;
        }
        total_logins += 1;
        if let Some(login) = &item.login {
            if !login.password.is_empty() {
                *password_counts.entry(login.password.as_str()).or_insert(0) += 1;
            }
        }
    }

    let now = Utc::now();
    let cur_year = now.year();
    let cur_month = now.month() as i32;

    let mut issues = Vec::new();
    let mut weak_count = 0usize;
    let mut reused_count = 0usize;
    let mut http_count = 0usize;
    let mut missing_2fa_count = 0usize;
    let mut expiring_card_count = 0usize;
    let mut breached_count = 0usize;

    for item in items {
        // Expiring / expired credit cards
        if item.cipher_type == CipherType::Card {
            if let Some(card) = &item.card {
                let y = card.exp_year.trim().parse::<i32>().ok().map(|v| {
                    if v < 100 {
                        2000 + v
                    } else {
                        v
                    }
                });
                let m = card.exp_month.trim().parse::<i32>().ok();
                if let (Some(ey), Some(em)) = (y, m) {
                    let months_diff = (ey - cur_year) * 12 + (em - cur_month);
                    if months_diff < 0 {
                        expiring_card_count += 1;
                        issues.push(WatchtowerIssue {
                            item_id: item.id.clone(),
                            item_name: item.name.clone(),
                            subtitle: item.subtitle(),
                            kind: WatchtowerKind::ExpiringCard,
                            severity: WatchtowerSeverity::Medium,
                            message: format!("银行卡已过期（有效期 {em:02}/{ey}）"),
                        });
                    } else if months_diff <= 2 {
                        expiring_card_count += 1;
                        issues.push(WatchtowerIssue {
                            item_id: item.id.clone(),
                            item_name: item.name.clone(),
                            subtitle: item.subtitle(),
                            kind: WatchtowerKind::ExpiringCard,
                            severity: WatchtowerSeverity::Low,
                            message: format!("银行卡即将过期（有效期 {em:02}/{ey}）"),
                        });
                    }
                }
            }
            continue;
        }

        // Skip hidden custom template blueprint items
        if crate::templates::is_template_definition(item) {
            continue;
        }

        // Expiring / expired template items (API keys, documents, licenses, servers)
        if item.cipher_type == CipherType::SecureNote {
            if let Some((ey, em, ed)) = crate::templates::extract_expiry_date(item) {
                let months_diff = (ey - cur_year) * 12 + (em as i32 - cur_month);
                if months_diff < 0 {
                    expiring_card_count += 1;
                    issues.push(WatchtowerIssue {
                        item_id: item.id.clone(),
                        item_name: item.name.clone(),
                        subtitle: item.subtitle(),
                        kind: WatchtowerKind::ExpiringCard,
                        severity: WatchtowerSeverity::Medium,
                        message: format!("条目已过期（有效期至 {ey}-{em:02}-{ed:02}）"),
                    });
                } else if months_diff <= 3 {
                    expiring_card_count += 1;
                    issues.push(WatchtowerIssue {
                        item_id: item.id.clone(),
                        item_name: item.name.clone(),
                        subtitle: item.subtitle(),
                        kind: WatchtowerKind::ExpiringCard,
                        severity: WatchtowerSeverity::Low,
                        message: format!("条目即将过期（有效期至 {ey}-{em:02}-{ed:02}）"),
                    });
                }
            }
            continue;
        }

        if item.cipher_type != CipherType::Login {
            continue;
        }
        let Some(login) = &item.login else {
            continue;
        };

        if let Some(&hits) = breach_counts.get(&item.id) {
            if hits > 0 {
                breached_count += 1;
                issues.push(WatchtowerIssue {
                    item_id: item.id.clone(),
                    item_name: item.name.clone(),
                    subtitle: item.subtitle(),
                    kind: WatchtowerKind::Breached,
                    severity: WatchtowerSeverity::High,
                    message: format!("密码已出现在公开泄露库中（共命中 {hits} 次），建议立即更换"),
                });
            }
        }

        if !login.password.is_empty() {
            let (bits, _label) = evaluate_strength_bits(&login.password);
            if login.password.len() < 10 || bits < 45 {
                weak_count += 1;
                issues.push(WatchtowerIssue {
                    item_id: item.id.clone(),
                    item_name: item.name.clone(),
                    subtitle: item.subtitle(),
                    kind: WatchtowerKind::Weak,
                    severity: WatchtowerSeverity::High,
                    message: format!(
                        "弱密码（长度 {}，熵值约 {} bits）",
                        login.password.len(),
                        bits
                    ),
                });
            }

            if let Some(&count) = password_counts.get(login.password.as_str()) {
                if count > 1 {
                    reused_count += 1;
                    issues.push(WatchtowerIssue {
                        item_id: item.id.clone(),
                        item_name: item.name.clone(),
                        subtitle: item.subtitle(),
                        kind: WatchtowerKind::Reused,
                        severity: WatchtowerSeverity::High,
                        message: format!("密码在 {count} 个账号中重复使用"),
                    });
                }
            }
        }

        let has_http = login.uris.iter().any(|u| {
            let low = u.trim().to_lowercase();
            low.starts_with("http://")
                && !low.starts_with("http://localhost")
                && !low.starts_with("http://127.0.0.1")
                && !low.starts_with("http://192.168.")
                && !low.starts_with("http://10.")
        });
        if has_http {
            http_count += 1;
            issues.push(WatchtowerIssue {
                item_id: item.id.clone(),
                item_name: item.name.clone(),
                subtitle: item.subtitle(),
                kind: WatchtowerKind::UnsecuredHttp,
                severity: WatchtowerSeverity::Medium,
                message: "网站地址未使用 HTTPS 加密传输".into(),
            });
        }

        if login.totp.trim().is_empty() && !login.has_passkey {
            let is_high_value = login.uris.iter().any(|u| is_high_value_2fa_uri(u));
            if is_high_value {
                missing_2fa_count += 1;
                issues.push(WatchtowerIssue {
                    item_id: item.id.clone(),
                    item_name: item.name.clone(),
                    subtitle: item.subtitle(),
                    kind: WatchtowerKind::Missing2Fa,
                    severity: WatchtowerSeverity::Low,
                    message: "重要账号尚未配置 TOTP 验证码或通行密钥".into(),
                });
            }
        }
    }

    let penalty = (breached_count * 18)
        + (weak_count * 12)
        + (reused_count * 8)
        + (http_count * 6)
        + (expiring_card_count * 5)
        + (missing_2fa_count * 4);
    let score = if total_logins == 0 && expiring_card_count == 0 {
        100
    } else {
        100usize.saturating_sub(penalty).min(100) as u8
    };

    WatchtowerReport {
        score,
        total_logins,
        weak_count,
        reused_count,
        http_count,
        missing_2fa_count,
        expiring_card_count,
        breached_count,
        issues,
    }
}

/// Zero-knowledge HIBP k-Anonymity password breach check.
/// Only sends the first 5 uppercase hex chars of SHA-1(password) to `api.pwnedpasswords.com`;
/// the full password and remaining 35 hex chars NEVER leave this device.
pub async fn check_breached_passwords(items: &[VaultItem]) -> Result<HashMap<String, u32>, String> {
    let mut item_hashes: Vec<(String, String, String)> = Vec::new();
    let mut unique_prefixes: HashSet<String> = HashSet::new();

    for item in items {
        if item.cipher_type != CipherType::Login {
            continue;
        }
        let Some(login) = &item.login else { continue };
        if login.password.is_empty() {
            continue;
        }
        let digest = Sha1::digest(login.password.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
        let prefix = hex[..5].to_string();
        let suffix = hex[5..].to_string();
        unique_prefixes.insert(prefix.clone());
        item_hashes.push((item.id.clone(), prefix, suffix));
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("AsterWarden/", env!("CARGO_PKG_VERSION"), " (k-Anonymity Watchtower)"))
        .build()
        .map_err(|e| e.to_string())?;

    let results = stream::iter(unique_prefixes.into_iter().map(|prefix| {
        let client = client.clone();
        async move {
            let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
            let resp = client
                .get(&url)
                .header("Add-Padding", "true")
                .send()
                .await
                .map_err(|e| format!("HIBP 网络查询失败: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("HIBP 返回异常状态 {}", resp.status()));
            }
            let text = resp.text().await.unwrap_or_default();
            let mut map = HashMap::new();
            for line in text.lines() {
                if let Some((suf, cnt)) = line.trim().split_once(':') {
                    if let Ok(n) = cnt.trim().parse::<u32>() {
                        if n > 0 {
                            map.insert(suf.trim().to_ascii_uppercase(), n);
                        }
                    }
                }
            }
            Ok::<_, String>((prefix, map))
        }
    }))
    .buffer_unordered(4)
    .collect::<Vec<_>>()
    .await;

    let mut range_cache: HashMap<String, HashMap<String, u32>> = HashMap::new();
    for res in results {
        let (prefix, map) = res?;
        range_cache.insert(prefix, map);
    }

    let mut breached = HashMap::new();
    for (item_id, prefix, suffix) in item_hashes {
        if let Some(count) = range_cache.get(&prefix).and_then(|m| m.get(&suffix)) {
            breached.insert(item_id, *count);
        }
    }
    Ok(breached)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::DecryptedLogin;

    #[test]
    fn detects_weak_reused_http_and_missing_2fa() {
        let mk_login = |id: &str, name: &str, pwd: &str, uri: &str, totp: &str| VaultItem {
            id: id.into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: name.into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "u@example.com".into(),
                password: pwd.into(),
                totp: totp.into(),
                uris: vec![uri.into()],
                uri_items: vec![],
                has_passkey: false,
                password_revision_date: None,
                fido2_credentials: vec![],
                fido2_credentials_modified: false,
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };

        let items = vec![
            mk_login("1", "GitHub", "123456", "https://github.com", ""),
            mk_login("2", "Forum", "123456", "http://forum.example.com", ""),
            mk_login(
                "3",
                "Strong",
                "K9#mP2$vL8@qR4!zW6&n",
                "https://github.com",
                "JBSWY3DPEHPK3PXP",
            ),
        ];

        let report = analyze_vault(&items);
        assert_eq!(report.total_logins, 3);
        assert_eq!(report.weak_count, 2);
        assert_eq!(report.reused_count, 2);
        assert_eq!(report.http_count, 1);
        assert_eq!(report.missing_2fa_count, 1);
        assert!(report.score < 100);
    }

    #[test]
    fn high_value_2fa_domain_check_avoids_x_com_substring_false_positives() {
        assert!(!is_high_value_2fa_uri("https://dropbox.com/login"));
        assert!(!is_high_value_2fa_uri("https://www.netflix.com/browse"));
        assert!(!is_high_value_2fa_uri("https://accounts.firefox.com/"));
        assert!(!is_high_value_2fa_uri("https://evil-x.com/login"));

        assert!(is_high_value_2fa_uri("https://x.com/i/flow/login"));
        assert!(is_high_value_2fa_uri("https://api.x.com/2/oauth"));
        assert!(is_high_value_2fa_uri("https://github.com"));
        assert!(is_high_value_2fa_uri("https://gist.github.com"));
    }
}
