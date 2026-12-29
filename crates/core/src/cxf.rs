//! FIDO Alliance Credential Exchange Format (CXF / CXP) v1 Support
//!
//! Enables lossless cross-password-manager migration (1Password, Bitwarden, Apple Passwords,
//! Android Credential Manager) for Logins, TOTPs, Cards, Secure Notes, SSH Keys, and Passkey metadata.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use crate::types::{
    CipherType, DecryptedCard, DecryptedField, DecryptedLogin, DecryptedSshKey, DecryptedUri,
    VaultFolder, VaultItem,
};

const MAX_CXF_IMPORT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfExportLossReport {
    pub password_history_entries: usize,
    pub archived_items: usize,
    pub reprompt_items: usize,
    pub attachment_count: usize,
    pub identity_items: usize,
    #[serde(default)]
    pub passkey_private_keys: usize,
}

impl CxfExportLossReport {
    pub fn has_losses(&self) -> bool {
        self.password_history_entries > 0
            || self.archived_items > 0
            || self.reprompt_items > 0
            || self.attachment_count > 0
            || self.identity_items > 0
            || self.passkey_private_keys > 0
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.password_history_entries > 0 {
            out.push(format!(
                "CXF does not preserve password history ({} entries omitted).",
                self.password_history_entries
            ));
        }
        if self.archived_items > 0 {
            out.push(format!(
                "CXF does not preserve archive state ({} archived items exported as active).",
                self.archived_items
            ));
        }
        if self.reprompt_items > 0 {
            out.push(format!(
                "CXF does not preserve master-password reprompt flags ({} items).",
                self.reprompt_items
            ));
        }
        if self.attachment_count > 0 {
            out.push(format!(
                "CXF does not include encrypted file attachments ({} attachments omitted).",
                self.attachment_count
            ));
        }
        if self.identity_items > 0 {
            out.push(format!(
                "CXF export does not map structured Identity fields ({} identity items).",
                self.identity_items
            ));
        }
        if self.passkey_private_keys > 0 {
            out.push(format!(
                "CXF export includes passkey metadata only; private key material cannot be exported ({} passkeys).",
                self.passkey_private_keys
            ));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct CxfImportResult {
    pub items: Vec<VaultItem>,
    pub folders: Vec<VaultFolder>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfDocument {
    pub version: CxfVersion,
    pub exporter: String,
    pub timestamp: i64,
    pub accounts: Vec<CxfAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CxfVersion {
    pub major: u32,
    pub minor: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfAccount {
    pub id: String,
    pub user_name: String,
    pub email: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub collections: Vec<CxfCollection>,
    #[serde(default)]
    pub items: Vec<CxfItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfCollection {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfItem {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    #[serde(default)]
    pub credentials: Vec<CxfCredential>,
    #[serde(default)]
    pub scope: Option<CxfScope>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfScope {
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub android_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", rename_all_fields = "camelCase")]
pub enum CxfCredential {
    BasicAuth {
        #[serde(default, alias = "user_name")]
        user_name: Option<CxfFieldVal>,
        #[serde(default)]
        password: Option<CxfFieldVal>,
    },
    Totp {
        secret: String,
        #[serde(default = "default_period")]
        period: u32,
        #[serde(default = "default_digits")]
        digits: u32,
        #[serde(default = "default_algo")]
        algorithm: String,
    },
    CreditCard {
        #[serde(default)]
        number: String,
        #[serde(default, alias = "full_name")]
        full_name: String,
        #[serde(default, alias = "card_type")]
        card_type: String,
        #[serde(default, alias = "expiry_date")]
        expiry_date: String,
        #[serde(default, alias = "verification_number")]
        verification_number: String,
    },
    Note {
        content: String,
    },
    SshKey {
        #[serde(default, alias = "private_key")]
        private_key: String,
        #[serde(default, alias = "public_key")]
        public_key: String,
        #[serde(default)]
        fingerprint: String,
    },
    Passkey {
        #[serde(default, alias = "credential_id")]
        credential_id: String,
        #[serde(default, alias = "rp_id")]
        rp_id: String,
        #[serde(default, alias = "user_name")]
        user_name: String,
    },
    CustomFields {
        #[serde(default)]
        fields: Vec<CxfCustomField>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfFieldVal {
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfCustomField {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub concealed: bool,
}

fn default_period() -> u32 {
    30
}
fn default_digits() -> u32 {
    6
}
fn default_algo() -> String {
    "sha1".to_string()
}

fn parse_totp_for_cxf(raw: &str) -> (String, u32, u32, String) {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        if let Ok(url) = url::Url::parse(trimmed) {
            let mut secret = String::new();
            let mut period = 30u32;
            let mut digits = 6u32;
            let mut algorithm = "sha1".to_string();
            for (k, v) in url.query_pairs() {
                match k.as_ref() {
                    "secret" => secret = v.into_owned(),
                    "period" => {
                        if let Ok(p) = v.parse::<u32>() {
                            if (5..=300).contains(&p) {
                                period = p;
                            }
                        }
                    }
                    "digits" => {
                        if let Ok(d) = v.parse::<u32>() {
                            if (5..=8).contains(&d) {
                                digits = d;
                            }
                        }
                    }
                    "algorithm" => algorithm = v.to_ascii_lowercase(),
                    _ => {}
                }
            }
            if !secret.is_empty() {
                return (secret, period, digits, algorithm);
            }
        }
    }
    (trimmed.to_string(), 30, 6, "sha1".to_string())
}

fn format_totp_from_cxf(
    title: &str,
    secret: &str,
    period: u32,
    digits: u32,
    algorithm: &str,
) -> String {
    let trimmed = secret.trim();
    let norm_alg = algorithm.trim().to_ascii_lowercase();
    let is_default = period == 30
        && digits == 6
        && (norm_alg.is_empty() || norm_alg == "sha1" || norm_alg == "sha-1");
    if is_default || trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        return trimmed.to_string();
    }
    let label = if title.trim().is_empty() {
        "Account"
    } else {
        title.trim()
    };
    let mut url = url::Url::parse("otpauth://totp/").expect("valid base");
    url.path_segments_mut().unwrap().push(label);
    let alg_upper = match norm_alg.as_str() {
        "sha256" | "sha-256" => "SHA256",
        "sha512" | "sha-512" => "SHA512",
        _ => "SHA1",
    };
    url.query_pairs_mut()
        .append_pair("secret", trimmed)
        .append_pair("algorithm", alg_upper)
        .append_pair("digits", &digits.clamp(5, 8).to_string())
        .append_pair("period", &period.clamp(5, 300).to_string());
    url.into()
}

/// Export Aster Warden vault items & folders into FIDO Alliance CXF JSON alongside a loss report
/// documenting fields that the CXF schema cannot represent.
pub fn export_cxf_with_report(
    items: &[VaultItem],
    folders: &[VaultFolder],
    account_email: &str,
) -> (String, CxfExportLossReport) {
    let mut report = CxfExportLossReport::default();
    for item in items {
        report.password_history_entries += item.password_history.len();
        if item.archived_date.is_some() {
            report.archived_items += 1;
        }
        if item.reprompt {
            report.reprompt_items += 1;
        }
        report.attachment_count += item.attachments.len();
        if item.cipher_type == CipherType::Identity || item.identity.is_some() {
            report.identity_items += 1;
        }
        if let Some(login) = &item.login {
            if !login.fido2_credentials.is_empty() {
                report.passkey_private_keys += login.fido2_credentials.len();
            } else if login.has_passkey {
                report.passkey_private_keys += 1;
            }
        }
    }

    let collections = folders
        .iter()
        .map(|f| CxfCollection {
            id: f.id.clone(),
            title: f.name.clone(),
        })
        .collect();

    let cxf_items = items
        .iter()
        .map(|item| {
            let mut creds = Vec::new();
            let mut urls = Vec::new();
            let mut android_apps = Vec::new();

            if let Some(login) = &item.login {
                if !login.username.is_empty() || !login.password.is_empty() {
                    creds.push(CxfCredential::BasicAuth {
                        user_name: (!login.username.is_empty()).then(|| CxfFieldVal {
                            value: login.username.clone(),
                        }),
                        password: (!login.password.is_empty()).then(|| CxfFieldVal {
                            value: login.password.clone(),
                        }),
                    });
                }
                if !login.totp.trim().is_empty() {
                    let (secret, period, digits, algorithm) = parse_totp_for_cxf(&login.totp);
                    creds.push(CxfCredential::Totp {
                        secret,
                        period,
                        digits,
                        algorithm,
                    });
                }
                if !login.fido2_credentials.is_empty() {
                    for fido in &login.fido2_credentials {
                        creds.push(CxfCredential::Passkey {
                            credential_id: fido.credential_id.clone(),
                            rp_id: if !fido.rp_id.is_empty() {
                                fido.rp_id.clone()
                            } else {
                                login.uris.first().cloned().unwrap_or_default()
                            },
                            user_name: if !fido.user_name.is_empty() {
                                fido.user_name.clone()
                            } else {
                                login.username.clone()
                            },
                        });
                    }
                } else if login.has_passkey {
                    creds.push(CxfCredential::Passkey {
                        credential_id: String::new(),
                        rp_id: login.uris.first().cloned().unwrap_or_default(),
                        user_name: login.username.clone(),
                    });
                }
                for u in &login.uris {
                    if let Some(pkg) = u.strip_prefix("androidapp://") {
                        android_apps.push(pkg.to_string());
                    } else {
                        urls.push(u.clone());
                    }
                }
            }

            if let Some(card) = &item.card {
                let expiry = if !card.exp_year.is_empty() && !card.exp_month.is_empty() {
                    format!("{}-{}", card.exp_year, card.exp_month)
                } else {
                    String::new()
                };
                creds.push(CxfCredential::CreditCard {
                    number: card.number.clone(),
                    full_name: card.cardholder_name.clone(),
                    card_type: card.brand.clone(),
                    expiry_date: expiry,
                    verification_number: card.code.clone(),
                });
            }

            if let Some(ssh) = &item.ssh_key {
                creds.push(CxfCredential::SshKey {
                    private_key: ssh.private_key.clone(),
                    public_key: ssh.public_key.clone(),
                    fingerprint: ssh.key_fingerprint.clone(),
                });
            }

            if item.cipher_type == CipherType::SecureNote && !item.notes.is_empty() {
                creds.push(CxfCredential::Note {
                    content: item.notes.clone(),
                });
            }

            if !item.fields.is_empty() {
                creds.push(CxfCredential::CustomFields {
                    fields: item
                        .fields
                        .iter()
                        .map(|f| CxfCustomField {
                            label: f.name.clone(),
                            value: f.value.clone(),
                            concealed: f.hidden,
                        })
                        .collect(),
                });
            }

            CxfItem {
                id: item.id.clone(),
                title: item.name.clone(),
                favorite: item.favorite,
                collection_ids: item.folder_id.iter().cloned().collect(),
                credentials: creds,
                scope: if urls.is_empty() && android_apps.is_empty() {
                    None
                } else {
                    Some(CxfScope { urls, android_apps })
                },
                notes: (!item.notes.is_empty()).then(|| item.notes.clone()),
            }
        })
        .collect();

    let doc = CxfDocument {
        version: CxfVersion { major: 1, minor: 0 },
        exporter: "Aster Warden".into(),
        timestamp: Utc::now().timestamp(),
        accounts: vec![CxfAccount {
            id: Uuid::new_v4().to_string(),
            user_name: account_email.to_string(),
            email: account_email.to_string(),
            full_name: String::new(),
            collections,
            items: cxf_items,
        }],
    };

    let json = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into());
    (json, report)
}

/// Export Aster Warden vault items & folders into FIDO Alliance CXF JSON.
pub fn export_cxf_json(
    items: &[VaultItem],
    folders: &[VaultFolder],
    account_email: &str,
) -> String {
    export_cxf_with_report(items, folders, account_email).0
}

/// Import FIDO CXF JSON preserving collection-to-folder associations.
/// Each imported `VaultItem.folder_id` references a matching `VaultFolder.id` in `folders`.
pub fn import_cxf_with_folders(raw: &str) -> Result<CxfImportResult, String> {
    if raw.len() > MAX_CXF_IMPORT_BYTES {
        return Err("CXF 导入文件超过 32 MiB 安全上限".into());
    }
    let doc: CxfDocument =
        serde_json::from_str(raw).map_err(|e| format!("无效的 CXP / CXF JSON 格式: {e}"))?;

    let mut items = Vec::new();
    let mut folders: Vec<VaultFolder> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut folder_title_to_id: HashMap<String, String> = HashMap::new();
    let mut used_folder_ids: HashSet<String> = HashSet::new();
    let mut multi_collection_items = 0usize;

    for acc in doc.accounts {
        let mut collection_id_map: HashMap<String, String> = HashMap::new();
        for c in &acc.collections {
            let title = c.title.trim();
            if title.is_empty() {
                continue;
            }
            let lower = title.to_lowercase();
            let canonical_id = if let Some(existing_id) = folder_title_to_id.get(&lower) {
                existing_id.clone()
            } else {
                let raw_id = c.id.trim();
                let id = if !raw_id.is_empty() && !used_folder_ids.contains(raw_id) {
                    raw_id.to_string()
                } else {
                    format!("cxf-folder-{}", folders.len() + 1)
                };
                used_folder_ids.insert(id.clone());
                folder_title_to_id.insert(lower, id.clone());
                folders.push(VaultFolder {
                    id: id.clone(),
                    name: title.to_string(),
                });
                id
            };
            if !c.id.trim().is_empty() {
                collection_id_map.insert(c.id.clone(), canonical_id);
            }
        }

        for ci in acc.items {
            let mut matched_folders: Vec<String> = Vec::new();
            for cid in &ci.collection_ids {
                if let Some(fid) = collection_id_map.get(cid) {
                    if !matched_folders.contains(fid) {
                        matched_folders.push(fid.clone());
                    }
                }
            }
            if matched_folders.len() > 1 {
                multi_collection_items += 1;
            }
            let folder_id = matched_folders.into_iter().next();

            let mut login: Option<DecryptedLogin> = None;
            let mut card: Option<DecryptedCard> = None;
            let mut ssh_key: Option<DecryptedSshKey> = None;
            let mut fields: Vec<DecryptedField> = Vec::new();
            let mut notes = ci.notes.clone().unwrap_or_default();
            let mut cipher_type: Option<CipherType> = None;

            let mut uris = Vec::new();
            if let Some(scope) = &ci.scope {
                for u in &scope.urls {
                    if !u.trim().is_empty() {
                        uris.push(u.clone());
                    }
                }
                for app in &scope.android_apps {
                    if !app.trim().is_empty() {
                        uris.push(format!("androidapp://{app}"));
                    }
                }
            }

            for cred in ci.credentials {
                match cred {
                    CxfCredential::BasicAuth {
                        user_name,
                        password,
                    } => {
                        if cipher_type.is_none() {
                            cipher_type = Some(CipherType::Login);
                        }
                        let entry = login.get_or_insert_with(|| DecryptedLogin {
                            username: String::new(),
                            password: String::new(),
                            totp: String::new(),
                            uris: uris.clone(),
                            uri_items: uris
                                .iter()
                                .map(|u| DecryptedUri {
                                    uri: u.clone(),
                                    match_type: None,
                                })
                                .collect(),
                            has_passkey: false,
                            password_revision_date: None,
                            fido2_credentials: vec![],
                            fido2_credentials_modified: false,
                        });
                        if let Some(u) = user_name {
                            entry.username = u.value;
                        }
                        if let Some(p) = password {
                            entry.password = p.value;
                        }
                    }
                    CxfCredential::Totp {
                        secret,
                        period,
                        digits,
                        algorithm,
                    } => {
                        if cipher_type.is_none() {
                            cipher_type = Some(CipherType::Login);
                        }
                        let entry = login.get_or_insert_with(|| DecryptedLogin {
                            username: String::new(),
                            password: String::new(),
                            totp: String::new(),
                            uris: uris.clone(),
                            uri_items: uris
                                .iter()
                                .map(|u| DecryptedUri {
                                    uri: u.clone(),
                                    match_type: None,
                                })
                                .collect(),
                            has_passkey: false,
                            password_revision_date: None,
                            fido2_credentials: vec![],
                            fido2_credentials_modified: false,
                        });
                        entry.totp = format_totp_from_cxf(&ci.title, &secret, period, digits, &algorithm);
                    }
                    CxfCredential::Passkey {
                        rp_id, user_name, ..
                    } => {
                        if cipher_type.is_none() {
                            cipher_type = Some(CipherType::Login);
                        }
                        let entry = login.get_or_insert_with(|| DecryptedLogin {
                            username: user_name.clone(),
                            password: String::new(),
                            totp: String::new(),
                            uris: uris.clone(),
                            uri_items: uris
                                .iter()
                                .map(|u| DecryptedUri {
                                    uri: u.clone(),
                                    match_type: None,
                                })
                                .collect(),
                            has_passkey: true,
                            password_revision_date: None,
                            fido2_credentials: vec![],
                            fido2_credentials_modified: false,
                        });
                        entry.has_passkey = true;
                        if entry.username.is_empty() && !user_name.is_empty() {
                            entry.username = user_name;
                        }
                        if !rp_id.is_empty() && !entry.uris.contains(&rp_id) {
                            entry.uris.push(rp_id.clone());
                            entry.uri_items.push(DecryptedUri {
                                uri: rp_id,
                                match_type: None,
                            });
                        }
                    }
                    CxfCredential::CreditCard {
                        number,
                        full_name,
                        card_type,
                        expiry_date,
                        verification_number,
                    } => {
                        if cipher_type.is_none() {
                            cipher_type = Some(CipherType::Card);
                        }
                        let (exp_year, exp_month) = expiry_date
                            .split_once('-')
                            .map(|(y, m)| (y.to_string(), m.to_string()))
                            .unwrap_or_default();
                        card = Some(DecryptedCard {
                            cardholder_name: full_name,
                            brand: card_type,
                            number,
                            exp_month,
                            exp_year,
                            code: verification_number,
                        });
                    }
                    CxfCredential::SshKey {
                        private_key,
                        public_key,
                        fingerprint,
                    } => {
                        if cipher_type.is_none() {
                            cipher_type = Some(CipherType::SshKey);
                        }
                        ssh_key = Some(DecryptedSshKey {
                            private_key,
                            public_key,
                            key_fingerprint: fingerprint,
                        });
                    }
                    CxfCredential::Note { content } => {
                        if notes.is_empty() {
                            notes = content;
                        }
                    }
                    CxfCredential::CustomFields { fields: cf } => {
                        for f in cf {
                            fields.push(DecryptedField {
                                name: f.label,
                                value: f.value,
                                hidden: f.concealed,
                                field_type: if f.concealed { 1 } else { 0 },
                                linked_id: None,
                            });
                        }
                    }
                }
            }

            items.push(VaultItem {
                id: String::new(),
                organization_id: None,
                folder_id,
                collection_ids: vec![],
                cipher_type: cipher_type.unwrap_or(CipherType::SecureNote),
                name: if ci.title.trim().is_empty() {
                    "Imported Item".into()
                } else {
                    ci.title
                },
                notes,
                favorite: ci.favorite,
                reprompt: false,
                login,
                card,
                identity: None,
                ssh_key,
                fields,
                password_history: vec![],
                attachments: vec![],
                creation_date: None,
                revision_date: None,
                deleted_date: None,
                archived_date: None,
                local_version: None,
            });
        }
    }

    if multi_collection_items > 0 {
        warnings.push(format!(
            "{multi_collection_items} items belonged to multiple CXF collections; assigned each to its first matching folder."
        ));
    }

    Ok(CxfImportResult {
        items,
        folders,
        warnings,
    })
}

/// Import FIDO CXF JSON (from 1Password, Bitwarden, Apple Passwords, or Android CXP) into VaultItems.
pub fn import_cxf_json(raw: &str) -> Result<(Vec<VaultItem>, Vec<String>), String> {
    let res = import_cxf_with_folders(raw)?;
    let folder_names = res.folders.into_iter().map(|f| f.name).collect();
    Ok((res.items, folder_names))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cxf_roundtrip_login_totp_and_android_app() {
        let item = VaultItem {
            id: "item-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: "GitHub".into(),
            notes: "Work account".into(),
            favorite: true,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "dev@example.com".into(),
                password: "S3curePassword!".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec![
                    "https://github.com".into(),
                    "androidapp://com.github.android".into(),
                ],
                uri_items: vec![],
                has_passkey: true,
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

        let json = export_cxf_json(&[item], &[], "dev@example.com");
        let (imported, _) = import_cxf_json(&json).expect("CXF import should succeed");
        assert_eq!(imported.len(), 1);
        let got = &imported[0];
        assert_eq!(got.name, "GitHub");
        let login = got.login.as_ref().unwrap();
        assert_eq!(login.username, "dev@example.com");
        assert_eq!(login.password, "S3curePassword!");
        assert_eq!(login.totp, "JBSWY3DPEHPK3PXP");
        assert!(login.has_passkey);
        assert!(login.uris.iter().any(|u| u == "androidapp://com.github.android"));
    }

    #[test]
    fn cxf_roundtrip_preserves_folder_association() {
        let folders = vec![
            VaultFolder {
                id: "folder-work".into(),
                name: "Work".into(),
            },
            VaultFolder {
                id: "folder-personal".into(),
                name: "Personal".into(),
            },
        ];
        let items = vec![
            VaultItem {
                id: "item-work".into(),
                organization_id: None,
                folder_id: Some("folder-work".into()),
                collection_ids: vec![],
                cipher_type: CipherType::Login,
                name: "Corp VPN".into(),
                notes: "Office login".into(),
                favorite: false,
                reprompt: false,
                login: Some(DecryptedLogin {
                    username: "alice@corp.test".into(),
                    password: "WorkPassword!".into(),
                    totp: String::new(),
                    uris: vec!["https://vpn.corp.test".into()],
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
            },
            VaultItem {
                id: "item-unfiled".into(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                cipher_type: CipherType::SecureNote,
                name: "Unfiled Note".into(),
                notes: "Loose note".into(),
                favorite: false,
                reprompt: false,
                login: None,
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
            },
        ];

        let (json, report) = export_cxf_with_report(&items, &folders, "alice@corp.test");
        assert!(!report.has_losses());

        let imported = import_cxf_with_folders(&json).expect("CXF import should succeed");
        assert_eq!(imported.folders.len(), 2);
        assert_eq!(imported.items.len(), 2);

        let work_item = imported
            .items
            .iter()
            .find(|i| i.name == "Corp VPN")
            .expect("work item present");
        let work_folder_id = work_item
            .folder_id
            .as_deref()
            .expect("folder_id preserved on CXF round-trip");
        let matched_folder = imported
            .folders
            .iter()
            .find(|f| f.id == work_folder_id)
            .expect("folder_id matches imported folder list");
        assert_eq!(matched_folder.name, "Work");

        let unfiled = imported
            .items
            .iter()
            .find(|i| i.name == "Unfiled Note")
            .expect("unfiled item present");
        assert!(unfiled.folder_id.is_none());
    }

    #[test]
    fn cxf_export_loss_report_counts_unsupported_fields() {
        use crate::types::{DecryptedAttachment, DecryptedIdentity, DecryptedPasswordHistory};

        let items = vec![
            VaultItem {
                id: "item-1".into(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                cipher_type: CipherType::Login,
                name: "Sensitive Login".into(),
                notes: String::new(),
                favorite: false,
                reprompt: true,
                login: Some(DecryptedLogin {
                    username: "user@example.com".into(),
                    password: "CurrentPassword1!".into(),
                    totp: String::new(),
                    uris: vec![],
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
                password_history: vec![
                    DecryptedPasswordHistory {
                        password: "OldPassword1!".into(),
                        last_used_date: "2026-01-01T00:00:00Z".into(),
                    },
                    DecryptedPasswordHistory {
                        password: "OlderPassword0!".into(),
                        last_used_date: "2025-01-01T00:00:00Z".into(),
                    },
                ],
                attachments: vec![
                    DecryptedAttachment {
                        id: "att-1".into(),
                        file_name: "recovery.pdf".into(),
                        size_name: "12 KB".into(),
                        size_bytes: Some(12_000),
                        has_key: true,
                    },
                    DecryptedAttachment {
                        id: "att-2".into(),
                        file_name: "backup.key".into(),
                        size_name: "2 KB".into(),
                        size_bytes: Some(2_000),
                        has_key: true,
                    },
                ],
                creation_date: None,
                revision_date: None,
                deleted_date: None,
                archived_date: Some("2026-06-01T00:00:00Z".into()),
                local_version: None,
            },
            VaultItem {
                id: "item-2".into(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                cipher_type: CipherType::Identity,
                name: "My Passport".into(),
                notes: String::new(),
                favorite: false,
                reprompt: false,
                login: None,
                card: None,
                identity: Some({
                    let mut id = DecryptedIdentity::default();
                    id.first_name = "Jane".into();
                    id.last_name = "Doe".into();
                    id.email = "jane@example.com".into();
                    id
                }),
                ssh_key: None,
                fields: vec![],
                password_history: vec![],
                attachments: vec![],
                creation_date: None,
                revision_date: None,
                deleted_date: None,
                archived_date: None,
                local_version: None,
            },
        ];

        let (_json, report) = export_cxf_with_report(&items, &[], "user@example.com");
        assert!(report.has_losses());
        assert_eq!(report.password_history_entries, 2);
        assert_eq!(report.archived_items, 1);
        assert_eq!(report.reprompt_items, 1);
        assert_eq!(report.attachment_count, 2);
        assert_eq!(report.identity_items, 1);
        assert_eq!(report.warnings().len(), 5);
    }

    #[test]
    fn cxf_camelcase_serialization_totp_params_multi_cred_passkey_and_size_cap() {
        use crate::types::DecryptedFido2Credential;

        let item = VaultItem {
            id: "i1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: "GitHub".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "alice@example.com".into(),
                password: "pw".into(),
                totp: "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60".into(),
                uris: vec!["https://github.com".into()],
                uri_items: vec![],
                has_passkey: true,
                password_revision_date: None,
                fido2_credentials: vec![DecryptedFido2Credential {
                    credential_id: "cred-123".into(),
                    rp_id: "github.com".into(),
                    user_name: "alice@github".into(),
                    ..Default::default()
                }],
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

        let (json, report) = export_cxf_with_report(&[item], &[], "alice@example.com");
        // Standard camelCase field names inside CxfCredential enum variants
        assert!(json.contains("\"userName\""));
        assert!(json.contains("\"credentialId\": \"cred-123\""));
        assert!(json.contains("\"rpId\": \"github.com\""));
        assert!(!json.contains("\"user_name\""));
        assert!(!json.contains("\"credential_id\""));
        assert_eq!(report.passkey_private_keys, 1);
        assert!(report.has_losses());

        // Non-default TOTP params preserved via otpauth:// on import
        let imported = import_cxf_with_folders(&json).unwrap();
        let totp = &imported.items[0].login.as_ref().unwrap().totp;
        assert!(totp.starts_with("otpauth://totp/"));
        assert!(totp.contains("algorithm=SHA256"));
        assert!(totp.contains("digits=8"));
        assert!(totp.contains("period=60"));

        // Multi-credential item preserves primary cipher_type (CreditCard + Totp stays Card)
        let multi_json = r#"{
            "version": {"major": 1, "minor": 0},
            "exporter": "Test",
            "timestamp": 1,
            "accounts": [{
                "id": "a1",
                "userName": "u",
                "email": "u@e.com",
                "items": [{
                    "id": "c1",
                    "title": "Corp Card",
                    "credentials": [
                        {"type": "credit-card", "number": "4111", "fullName": "Alice", "cardType": "Visa", "expiryDate": "2029-12", "verificationNumber": "123"},
                        {"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "period": 30, "digits": 6, "algorithm": "sha1"}
                    ]
                }]
            }]
        }"#;
        let multi = import_cxf_with_folders(multi_json).unwrap();
        assert_eq!(multi.items[0].cipher_type, CipherType::Card);
        assert!(multi.items[0].card.is_some());

        // Oversized import rejected before JSON parse
        let huge = " ".repeat(MAX_CXF_IMPORT_BYTES + 1);
        assert!(import_cxf_with_folders(&huge).is_err());
    }
}
