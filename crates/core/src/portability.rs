//! Vault Import & Export (Bitwarden JSON + CSV)

use serde_json::{json, Value};
use std::collections::HashMap;

use crate::types::{
    CipherType, DecryptedCard, DecryptedFido2Credential, DecryptedField, DecryptedIdentity,
    DecryptedLogin, DecryptedPasswordHistory, DecryptedSshKey, VaultFolder, VaultItem,
};

#[derive(Debug, Clone)]
pub struct ParsedBitwardenImport {
    pub folders: Vec<VaultFolder>,
    pub items: Vec<VaultItem>,
}

/// Export decrypted vault to official Bitwarden JSON format.
pub fn export_bitwarden_json(items: &[VaultItem], folders: &[VaultFolder]) -> String {
    let folders_json: Vec<Value> = folders
        .iter()
        .map(|f| json!({ "id": f.id, "name": f.name }))
        .collect();

    let items_json: Vec<Value> = items
        .iter()
        .map(|item| {
            let fields_json: Vec<Value> = item
                .fields
                .iter()
                .map(|f| {
                    let ft = if f.field_type == 0 && f.hidden {
                        1
                    } else {
                        f.field_type
                    };
                    let mut fobj = json!({
                        "name": f.name,
                        "value": f.value,
                        "type": ft,
                        "linkedId": f.linked_id,
                    });
                    if f.linked_id.is_none() {
                        fobj["linkedId"] = Value::Null;
                    }
                    fobj
                })
                .collect();

            let mut obj = json!({
                "id": item.id,
                "organizationId": item.organization_id,
                "folderId": item.folder_id,
                "type": item.cipher_type as u8,
                "reprompt": if item.reprompt { 1 } else { 0 },
                "name": item.name,
                "notes": if item.notes.is_empty() { Value::Null } else { json!(item.notes) },
                "favorite": item.favorite,
                "fields": fields_json,
            });
            if let Some(archived_date) = &item.archived_date {
                obj["archivedDate"] = json!(archived_date);
            }
            if !item.collection_ids.is_empty() {
                obj["collectionIds"] = json!(item.collection_ids);
            }
            if !item.password_history.is_empty() {
                obj["passwordHistory"] = json!(item
                    .password_history
                    .iter()
                    .map(|h| json!({
                        "lastUsedDate": h.last_used_date,
                        "password": h.password,
                    }))
                    .collect::<Vec<_>>());
            }
            if let Some(l) = &item.login {
                let uris_json: Vec<Value> = if !l.uri_items.is_empty() {
                    l.uri_items
                        .iter()
                        .map(|u| json!({ "match": u.match_type, "uri": u.uri }))
                        .collect()
                } else {
                    l.uris
                        .iter()
                        .map(|u| json!({ "match": Value::Null, "uri": u }))
                        .collect()
                };
                let mut login_obj = json!({
                    "uris": uris_json,
                    "username": l.username,
                    "password": l.password,
                    "totp": if l.totp.is_empty() { Value::Null } else { json!(l.totp) },
                });
                if let Some(prd) = &l.password_revision_date {
                    login_obj["passwordRevisionDate"] = json!(prd);
                }
                if !l.fido2_credentials.is_empty() {
                    login_obj["fido2Credentials"] = json!(l.fido2_credentials);
                }
                obj["login"] = login_obj;
            }
            if let Some(c) = &item.card {
                obj["card"] = json!({
                    "cardholderName": c.cardholder_name,
                    "brand": c.brand,
                    "number": c.number,
                    "expMonth": c.exp_month,
                    "expYear": c.exp_year,
                    "code": c.code,
                });
            }
            if let Some(id) = &item.identity {
                obj["identity"] = json!({
                    "title": id.title,
                    "firstName": id.first_name,
                    "middleName": id.middle_name,
                    "lastName": id.last_name,
                    "company": id.company,
                    "email": id.email,
                    "phone": id.phone,
                    "address1": id.address1,
                    "address2": id.address2,
                    "address3": id.address3,
                    "city": id.city,
                    "state": id.state,
                    "postalCode": id.postal_code,
                    "country": id.country,
                    "ssn": id.ssn,
                    "username": id.username,
                    "passportNumber": id.passport_number,
                    "licenseNumber": id.license_number,
                });
            }
            if let Some(ssh) = &item.ssh_key {
                obj["sshKey"] = json!({
                    "privateKey": ssh.private_key,
                    "publicKey": ssh.public_key,
                    "keyFingerprint": ssh.key_fingerprint,
                });
            }
            if item.cipher_type == CipherType::SecureNote {
                obj["secureNote"] = json!({ "type": 0 });
            }
            obj
        })
        .collect();

    serde_json::to_string_pretty(&json!({
        "encrypted": false,
        "folders": folders_json,
        "items": items_json,
    }))
    .unwrap_or_else(|_| "{}".into())
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Neutralize spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`)
/// on non-secret display columns before CSV quoting.
fn csv_escape_safe(s: &str) -> String {
    let trimmed = s.trim_start_matches(' ');
    if matches!(
        trimmed.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) {
        csv_escape(&format!("'{s}"))
    } else {
        csv_escape(s)
    }
}

fn format_otpauth_uri(item_name: &str, raw_totp: &str) -> String {
    let trimmed = raw_totp.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        return trimmed.to_string();
    }
    let label = if item_name.trim().is_empty() {
        "Account"
    } else {
        item_name.trim()
    };
    let encoded_label = url::form_urlencoded::byte_serialize(label.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let encoded_secret: String = url::form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
    format!("otpauth://totp/{encoded_label}?secret={encoded_secret}")
}

/// Export decrypted vault to standard Bitwarden CSV format.
pub fn export_bitwarden_csv(items: &[VaultItem], folders: &[VaultFolder]) -> String {
    let folder_map: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut out = String::from(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n",
    );

    for item in items {
        let folder = item
            .folder_id
            .as_deref()
            .and_then(|id| folder_map.get(id).copied())
            .unwrap_or("");
        let fav = if item.favorite { "1" } else { "" };
        let ctype = match item.cipher_type {
            CipherType::Login => "login",
            CipherType::SecureNote => "note",
            CipherType::Card => "card",
            CipherType::Identity => "identity",
            CipherType::SshKey => "sshKey",
        };
        let fields_str = item
            .fields
            .iter()
            .map(|f| format!("{}: {}", f.name, f.value))
            .collect::<Vec<_>>()
            .join("\n");
        let reprompt = if item.reprompt { "1" } else { "0" };
        let (uri, user, pwd, totp) = if let Some(l) = &item.login {
            (
                l.uris.join(","),
                l.username.as_str(),
                l.password.as_str(),
                l.totp.as_str(),
            )
        } else {
            (String::new(), "", "", "")
        };

        let cols = [
            csv_escape_safe(folder),
            csv_escape(fav),
            csv_escape(ctype),
            csv_escape_safe(&item.name),
            csv_escape_safe(&item.notes),
            csv_escape_safe(&fields_str),
            csv_escape(reprompt),
            csv_escape_safe(&uri),
            csv_escape_safe(user),
            csv_escape(pwd),
            csv_escape(totp),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

/// Export login items to 1Password-compatible CSV (`Title,Url,Username,Password,OTPAuth,Notes`).
pub fn export_1password_csv(items: &[VaultItem]) -> String {
    let mut out = String::from("Title,Url,Username,Password,OTPAuth,Notes\n");
    for item in items {
        let (url, user, pwd, otp) = if let Some(l) = &item.login {
            let otp_auth = if l.totp.is_empty() {
                String::new()
            } else {
                format_otpauth_uri(&item.name, &l.totp)
            };
            (
                l.uris.first().cloned().unwrap_or_default(),
                l.username.as_str(),
                l.password.as_str(),
                otp_auth,
            )
        } else {
            (String::new(), "", "", String::new())
        };
        let cols = [
            csv_escape_safe(&item.name),
            csv_escape_safe(&url),
            csv_escape_safe(user),
            csv_escape(pwd),
            csv_escape_safe(&otp),
            csv_escape_safe(&item.notes),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

/// Export login items to Chrome / Edge / Safari standard Passwords CSV (`name,url,username,password,note`)
/// returning `(csv_text, exported_count, skipped_count)`.
pub fn export_chrome_csv_with_stats(items: &[VaultItem]) -> (String, usize, usize) {
    let mut out = String::from("name,url,username,password,note\n");
    let mut exported = 0usize;
    let mut skipped = 0usize;
    for item in items {
        let Some(l) = &item.login else {
            skipped += 1;
            continue;
        };
        let cols = [
            csv_escape_safe(&item.name),
            csv_escape_safe(l.uris.first().map(String::as_str).unwrap_or("")),
            csv_escape_safe(&l.username),
            csv_escape(&l.password),
            csv_escape_safe(&item.notes),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
        exported += 1;
    }
    (out, exported, skipped)
}

/// Export login items to Chrome / Edge / Safari standard Passwords CSV (`name,url,username,password,note`).
pub fn export_chrome_csv(items: &[VaultItem]) -> String {
    export_chrome_csv_with_stats(items).0
}

/// Standard IEEE 802.3 CRC-32 for PKZIP archive headers.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Build an uncompressed (STORE method) standard PKZIP archive in memory.
fn build_zip_store(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let offset = out.len() as u32;

        // Local File Header (0x04034b50)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory File Header (0x02014b50)
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central.extend_from_slice(&0u16.to_le_bytes()); // STORE
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of Central Directory Record (0x06054b50)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // central dir start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

/// Export decrypted vault to official 1Password Unencrypted Export (`.1pux`) ZIP archive.
pub fn export_1password_1pux(
    items: &[VaultItem],
    folders: &[VaultFolder],
    account_email: &str,
) -> Vec<u8> {
    let now = chrono::Utc::now().timestamp();
    let folder_map: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut op_items = Vec::with_capacity(items.len());
    for item in items {
        let category_uuid = match item.cipher_type {
            CipherType::Login => "001",
            CipherType::Card => "002",
            CipherType::SecureNote => "003",
            CipherType::Identity => "004",
            CipherType::SshKey => "114",
        };
        let mut tags = Vec::new();
        if let Some(fid) = item.folder_id.as_deref() {
            if let Some(fname) = folder_map.get(fid) {
                tags.push(Value::String((*fname).to_string()));
            }
        }

        let mut login_fields = Vec::new();
        let mut sections = Vec::new();
        let mut primary_url = String::new();
        let mut urls_json = Vec::new();
        let mut subtitle = String::new();

        if let Some(l) = &item.login {
            subtitle = l.username.clone();
            if let Some(first) = l.uris.first() {
                primary_url = first.clone();
            }
            for u in &l.uris {
                urls_json.push(json!({ "label": "website", "url": u }));
            }
            login_fields.push(json!({
                "value": l.username,
                "id": "username",
                "name": "username",
                "fieldType": "T",
                "designation": "username",
            }));
            login_fields.push(json!({
                "value": l.password,
                "id": "password",
                "name": "password",
                "fieldType": "P",
                "designation": "password",
            }));
            if !l.totp.is_empty() {
                let otp_uri = format_otpauth_uri(&item.name, &l.totp);
                sections.push(json!({
                    "title": "",
                    "name": "Section_totp",
                    "fields": [{
                        "title": "one-time password",
                        "id": "TOTP_1",
                        "value": { "totp": otp_uri },
                        "indexAtSource": 0,
                        "guarded": false,
                        "multiline": false,
                        "dontGenerate": false,
                        "inputTraits": { "keyboard": "default", "correction": "default", "capitalization": "default" }
                    }]
                }));
            }
        }

        if let Some(c) = &item.card {
            subtitle = c.brand.clone();
            let exp_val = match (c.exp_year.parse::<i64>(), c.exp_month.parse::<i64>()) {
                (Ok(y), Ok(m)) => {
                    let full_y = if y < 100 { 2000 + y } else { y };
                    json!({ "monthYear": full_y * 100 + m })
                }
                _ => json!({ "string": format!("{}/{}", c.exp_month, c.exp_year) }),
            };
            sections.push(json!({
                "title": "",
                "name": "Section_card",
                "fields": [
                    { "title": "cardholder name", "id": "cardholder", "value": { "string": c.cardholder_name } },
                    { "title": "type", "id": "type", "value": { "creditCardType": c.brand } },
                    { "title": "number", "id": "ccnum", "value": { "creditCardNumber": c.number } },
                    { "title": "verification number", "id": "cvv", "value": { "concealed": c.code } },
                    { "title": "expiry date", "id": "expiry", "value": exp_val },
                ]
            }));
        }

        if let Some(id) = &item.identity {
            subtitle = id.email.clone();
            sections.push(json!({
                "title": "Identification",
                "name": "name",
                "fields": [
                    { "title": "first name", "id": "firstname", "value": { "string": id.first_name } },
                    { "title": "last name", "id": "lastname", "value": { "string": id.last_name } },
                    { "title": "company", "id": "company", "value": { "string": id.company } },
                    { "title": "email", "id": "email", "value": { "email": { "email_address": id.email, "provider": "" } } },
                    { "title": "phone", "id": "defphone", "value": { "phone": id.phone } },
                ]
            }));
        }

        if let Some(ssh) = &item.ssh_key {
            subtitle = ssh.key_fingerprint.clone();
            sections.push(json!({
                "title": "",
                "name": "Section_ssh",
                "fields": [
                    { "title": "private key", "id": "private_key", "value": { "concealed": ssh.private_key } },
                    { "title": "public key", "id": "public_key", "value": { "string": ssh.public_key } },
                    { "title": "fingerprint", "id": "fingerprint", "value": { "string": ssh.key_fingerprint } },
                ]
            }));
        }

        if !item.fields.is_empty() {
            let custom: Vec<Value> = item
                .fields
                .iter()
                .enumerate()
                .map(|(idx, f)| {
                    let val = if f.hidden {
                        json!({ "concealed": f.value })
                    } else {
                        json!({ "string": f.value })
                    };
                    json!({
                        "title": f.name,
                        "id": format!("custom_{idx}"),
                        "value": val,
                    })
                })
                .collect();
            sections.push(json!({
                "title": "Custom Fields",
                "name": "Section_custom",
                "fields": custom,
            }));
        }

        op_items.push(json!({
            "uuid": item.id,
            "favIndex": if item.favorite { 1 } else { 0 },
            "createdAt": now,
            "updatedAt": now,
            "state": "active",
            "categoryUuid": category_uuid,
            "details": {
                "loginFields": login_fields,
                "notesPlain": item.notes,
                "sections": sections,
                "passwordHistory": [],
            },
            "overview": {
                "subtitle": subtitle,
                "urls": urls_json,
                "title": item.name,
                "url": primary_url,
                "ps": 0,
                "pbe": 0.0,
                "pgrng": false,
                "tags": tags,
            }
        }));
    }

    let email = if account_email.is_empty() {
        "user@asterwarden.com"
    } else {
        account_email
    };

    let export_attrs = serde_json::to_vec(&json!({
        "version": 3,
        "description": "1Password Export from Aster Warden",
        "createdAt": now,
    }))
    .unwrap_or_default();

    let export_data = serde_json::to_vec(&json!({
        "accounts": [{
            "attrs": {
                "accountName": "Aster Warden",
                "name": email,
                "avatar": "",
                "email": email,
                "uuid": uuid::Uuid::new_v4().to_string(),
                "domain": "https://asterwarden.com",
            },
            "vaults": [{
                "attrs": {
                    "uuid": uuid::Uuid::new_v4().to_string(),
                    "desc": "Exported from Aster Warden",
                    "avatar": "",
                    "name": "Private",
                    "type": "P",
                },
                "items": op_items,
            }]
        }]
    }))
    .unwrap_or_default();

    build_zip_store(&[
        ("export.attributes", &export_attrs),
        ("export.data", &export_data),
    ])
}

/// Base64-encoded `.1pux` export helper for JSON-RPC / JNI mobile bridges.
pub fn export_1password_1pux_base64(
    items: &[VaultItem],
    folders: &[VaultFolder],
    account_email: &str,
) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let bytes = export_1password_1pux(items, folders, account_email);
    STANDARD.encode(bytes)
}

/// Parse an unencrypted Bitwarden JSON export into both `VaultFolder`s and `VaultItem`s.
pub fn parse_bitwarden_json_import_full(raw: &str) -> Result<ParsedBitwardenImport, String> {
    let root: Value = serde_json::from_str(raw).map_err(|e| format!("JSON 格式无效: {e}"))?;
    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err("暂不支持直接导入加密 JSON，请导出为未加密 Bitwarden JSON 或 CSV".into());
    }
    let arr = root
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "JSON 中未找到 items 数组".to_string())?;

    let folders: Vec<VaultFolder> = root
        .get("folders")
        .and_then(|v| v.as_array())
        .map(|fs| {
            fs.iter()
                .filter_map(|f| {
                    let id = f.get("id").and_then(|v| v.as_str())?.trim();
                    let name = f.get("name").and_then(|v| v.as_str())?.trim();
                    if id.is_empty() || name.is_empty() {
                        return None;
                    }
                    Some(VaultFolder {
                        id: id.to_string(),
                        name: name.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    for entry in arr {
        let ctype = CipherType::from_u8(
            entry.get("type").and_then(|v| v.as_u64()).unwrap_or(1) as u8,
        );
        let name = entry
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("未命名项目")
            .to_string();
        let notes = entry
            .get("notes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let favorite = entry
            .get("favorite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let reprompt = entry.get("reprompt").and_then(|v| v.as_u64()).unwrap_or(0) > 0;
        let folder_id = entry
            .get("folderId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let archived_date = entry
            .get("archivedDate")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let collection_ids: Vec<String> = entry
            .get("collectionIds")
            .and_then(|v| v.as_array())
            .map(|cs| {
                cs.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let password_history: Vec<DecryptedPasswordHistory> = entry
            .get("passwordHistory")
            .and_then(|v| v.as_array())
            .map(|hs| {
                hs.iter()
                    .filter_map(|h| {
                        let password = h.get("password").and_then(|v| v.as_str())?;
                        if password.is_empty() {
                            return None;
                        }
                        let last_used_date = h
                            .get("lastUsedDate")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        Some(DecryptedPasswordHistory {
                            password: password.to_string(),
                            last_used_date,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let fields = entry
            .get("fields")
            .and_then(|v| v.as_array())
            .map(|fs| {
                fs.iter()
                    .map(|f| {
                        let raw_ft = f.get("type").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                        let ft = if raw_ft <= 3 { raw_ft } else { 0 };
                        DecryptedField {
                            name: f.get("name").and_then(|v| v.as_str()).unwrap_or("").into(),
                            value: f.get("value").and_then(|v| v.as_str()).unwrap_or("").into(),
                            hidden: ft == 1,
                            field_type: ft,
                            linked_id: f.get("linkedId").and_then(|v| v.as_u64()).map(|n| n as u32),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let login = if ctype == CipherType::Login {
            entry.get("login").map(|l| {
                let mut uris = Vec::new();
                let mut uri_items = Vec::new();
                if let Some(us) = l.get("uris").and_then(|v| v.as_array()) {
                    for u in us {
                        if let Some(s) = u.get("uri").and_then(|s| s.as_str()) {
                            uris.push(s.to_string());
                            uri_items.push(crate::types::DecryptedUri {
                                uri: s.to_string(),
                                match_type: u.get("match").and_then(|v| v.as_u64()).map(|n| n as u8),
                            });
                        }
                    }
                }
                let fido2_credentials: Vec<DecryptedFido2Credential> = l
                    .get("fido2Credentials")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| serde_json::from_value(v.clone()).ok())
                            .collect()
                    })
                    .unwrap_or_default();
                DecryptedLogin {
                    username: l.get("username").and_then(|v| v.as_str()).unwrap_or("").into(),
                    password: l.get("password").and_then(|v| v.as_str()).unwrap_or("").into(),
                    totp: l.get("totp").and_then(|v| v.as_str()).unwrap_or("").into(),
                    uris,
                    uri_items,
                    has_passkey: !fido2_credentials.is_empty(),
                    password_revision_date: l
                        .get("passwordRevisionDate")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    fido2_credentials,
                    fido2_credentials_modified: false,
                }
            })
        } else {
            None
        };

        let card = if ctype == CipherType::Card {
            entry.get("card").map(|c| DecryptedCard {
                cardholder_name: c.get("cardholderName").and_then(|v| v.as_str()).unwrap_or("").into(),
                brand: c.get("brand").and_then(|v| v.as_str()).unwrap_or("").into(),
                number: c.get("number").and_then(|v| v.as_str()).unwrap_or("").into(),
                exp_month: c.get("expMonth").and_then(|v| v.as_str()).unwrap_or("").into(),
                exp_year: c.get("expYear").and_then(|v| v.as_str()).unwrap_or("").into(),
                code: c.get("code").and_then(|v| v.as_str()).unwrap_or("").into(),
            })
        } else {
            None
        };

        let identity = if ctype == CipherType::Identity {
            entry.get("identity").map(|id| DecryptedIdentity {
                title: id.get("title").and_then(|v| v.as_str()).unwrap_or("").into(),
                first_name: id.get("firstName").and_then(|v| v.as_str()).unwrap_or("").into(),
                middle_name: id.get("middleName").and_then(|v| v.as_str()).unwrap_or("").into(),
                last_name: id.get("lastName").and_then(|v| v.as_str()).unwrap_or("").into(),
                company: id.get("company").and_then(|v| v.as_str()).unwrap_or("").into(),
                email: id.get("email").and_then(|v| v.as_str()).unwrap_or("").into(),
                phone: id.get("phone").and_then(|v| v.as_str()).unwrap_or("").into(),
                address1: id.get("address1").and_then(|v| v.as_str()).unwrap_or("").into(),
                address2: id.get("address2").and_then(|v| v.as_str()).unwrap_or("").into(),
                address3: id.get("address3").and_then(|v| v.as_str()).unwrap_or("").into(),
                city: id.get("city").and_then(|v| v.as_str()).unwrap_or("").into(),
                state: id.get("state").and_then(|v| v.as_str()).unwrap_or("").into(),
                postal_code: id.get("postalCode").and_then(|v| v.as_str()).unwrap_or("").into(),
                country: id.get("country").and_then(|v| v.as_str()).unwrap_or("").into(),
                ssn: id.get("ssn").and_then(|v| v.as_str()).unwrap_or("").into(),
                username: id.get("username").and_then(|v| v.as_str()).unwrap_or("").into(),
                passport_number: id.get("passportNumber").and_then(|v| v.as_str()).unwrap_or("").into(),
                license_number: id.get("licenseNumber").and_then(|v| v.as_str()).unwrap_or("").into(),
            })
        } else {
            None
        };

        let ssh_key = if ctype == CipherType::SshKey {
            entry.get("sshKey").map(|s| DecryptedSshKey {
                private_key: s.get("privateKey").and_then(|v| v.as_str()).unwrap_or("").into(),
                public_key: s.get("publicKey").and_then(|v| v.as_str()).unwrap_or("").into(),
                key_fingerprint: s.get("keyFingerprint").and_then(|v| v.as_str()).unwrap_or("").into(),
            })
        } else {
            None
        };

        out.push(VaultItem {
            id: String::new(),
            organization_id: None,
            folder_id,
            collection_ids,
            cipher_type: ctype,
            name,
            notes,
            favorite,
            reprompt,
            login,
            card,
            identity,
            ssh_key,
            fields,
            password_history,
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date,
            local_version: None,
        });
    }
    Ok(ParsedBitwardenImport {
        folders,
        items: out,
    })
}

/// Parse an unencrypted Bitwarden JSON export into `VaultItem`s ready for encrypted import.
pub fn parse_bitwarden_json_import(raw: &str) -> Result<Vec<VaultItem>, String> {
    parse_bitwarden_json_import_full(raw).map(|p| p.items)
}

/// Official Bitwarden Password-Protected Encrypted JSON Export (`passwordProtected: true`).
/// 100% compatible with official Bitwarden Web Vault / Desktop / CLI encrypted import!
pub fn export_bitwarden_encrypted_json(
    items: &[VaultItem],
    folders: &[VaultFolder],
    export_password: &str,
) -> Result<String, String> {
    use crate::crypto::{derive_key_with_raw_salt, encrypt_string, stretch_master_key};
    use crate::types::KdfConfig;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use rand::RngCore;
    use zeroize::Zeroizing;

    if export_password.is_empty() {
        return Err("加密导出密码不能为空".into());
    }
    let plain_json = Zeroizing::new(export_bitwarden_json(items, folders));
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    let salt = B64.encode(salt_bytes);

    let kdf = KdfConfig {
        kdf: 0,
        kdf_iterations: 600_000,
        kdf_memory: None,
        kdf_parallelism: None,
    };
    let mk = derive_key_with_raw_salt(export_password, &salt, &kdf).map_err(|e| e.to_string())?;
    let key = stretch_master_key(&mk);

    let validation = encrypt_string(&uuid::Uuid::new_v4().to_string(), &key)
        .map_err(|e| e.to_string())?;
    let data = encrypt_string(&plain_json, &key).map_err(|e| e.to_string())?;

    let payload = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfIterations": 600_000,
        "kdfType": 0,
        "encKeyValidation_DO_NOT_EDIT": validation,
        "data": data,
    });
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

/// Import either plaintext OR Bitwarden Password-Protected Encrypted JSON (folders + items).
pub fn parse_bitwarden_any_json_import_full(
    raw_json: &str,
    password: Option<&str>,
) -> Result<ParsedBitwardenImport, String> {
    use crate::crypto::{
        decrypt_string_authenticated, derive_key_with_raw_salt, make_master_key,
        stretch_master_key, validate_kdf_config, MasterKey,
    };
    use crate::types::KdfConfig;
    use zeroize::Zeroizing;

    let v: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| format!("JSON 格式无效: {e}"))?;
    if v.get("encrypted").and_then(|b| b.as_bool()).unwrap_or(false) {
        if !v
            .get("passwordProtected")
            .and_then(|b| b.as_bool())
            .unwrap_or(false)
        {
            return Err("此文件为账号密钥加密 JSON，请使用密码保护加密 JSON 或明文 JSON 导入".into());
        }
        let pwd = password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| "此文件已加密，请输入导出密码".to_string())?;
        let salt = v
            .get("salt")
            .and_then(|s| s.as_str())
            .ok_or_else(|| "缺少 salt 字段".to_string())?;
        let kdf_type = match v.get("kdfType") {
            None | Some(serde_json::Value::Null) => 0u8,
            Some(n) => n
                .as_u64()
                .and_then(|x| u8::try_from(x).ok())
                .ok_or_else(|| "无效的 kdfType 参数".to_string())?,
        };
        let kdf_iterations = match v.get("kdfIterations") {
            None | Some(serde_json::Value::Null) => 600_000u32,
            Some(n) => n
                .as_u64()
                .and_then(|x| u32::try_from(x).ok())
                .ok_or_else(|| "无效的 kdfIterations 参数".to_string())?,
        };
        let kdf_memory = match v.get("kdfMemory") {
            None | Some(serde_json::Value::Null) => None,
            Some(n) => Some(
                n.as_u64()
                    .and_then(|x| u32::try_from(x).ok())
                    .ok_or_else(|| "无效的 kdfMemory 参数".to_string())?,
            ),
        };
        let kdf_parallelism = match v.get("kdfParallelism") {
            None | Some(serde_json::Value::Null) => None,
            Some(n) => Some(
                n.as_u64()
                    .and_then(|x| u32::try_from(x).ok())
                    .ok_or_else(|| "无效的 kdfParallelism 参数".to_string())?,
            ),
        };
        let kdf = KdfConfig {
            kdf: kdf_type,
            kdf_iterations,
            kdf_memory,
            kdf_parallelism,
        };
        validate_kdf_config(&kdf).map_err(|e| e.to_string())?;

        let val_enc = v.get("encKeyValidation_DO_NOT_EDIT").and_then(|s| s.as_str());
        let data_enc = v
            .get("data")
            .and_then(|s| s.as_str())
            .ok_or_else(|| "缺少加密 data 字段".to_string())?;

        let try_decrypt = |mk: &MasterKey| -> Result<Zeroizing<String>, String> {
            let key = stretch_master_key(mk);
            if let Some(ve) = val_enc {
                decrypt_string_authenticated(Some(ve), &key)
                    .map_err(|_| "导入密码错误，无法解密".to_string())?;
            }
            decrypt_string_authenticated(Some(data_enc), &key)
                .map(Zeroizing::new)
                .map_err(|_| "解密 data 失败".to_string())
        };

        let raw_mk = derive_key_with_raw_salt(pwd, salt, &kdf).map_err(|e| e.to_string())?;
        let plain_json = match try_decrypt(&raw_mk) {
            Ok(p) => p,
            Err(err) => {
                if salt.trim().to_lowercase() != salt {
                    let legacy_mk = make_master_key(pwd, salt, &kdf).map_err(|e| e.to_string())?;
                    try_decrypt(&legacy_mk)?
                } else {
                    return Err(err);
                }
            }
        };
        return parse_bitwarden_json_import_full(&plain_json);
    }
    parse_bitwarden_json_import_full(raw_json)
}

/// Import either plaintext OR Bitwarden Password-Protected Encrypted JSON.
pub fn parse_bitwarden_any_json_import(
    raw_json: &str,
    password: Option<&str>,
) -> Result<Vec<VaultItem>, String> {
    parse_bitwarden_any_json_import_full(raw_json, password).map(|p| p.items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::DecryptedUri;

    fn sample_roundtrip_fixtures() -> (Vec<VaultItem>, Vec<VaultFolder>) {
        let folders = vec![
            VaultFolder {
                id: "folder-work".into(),
                name: "Work".into(),
            },
            VaultFolder {
                id: "folder-id".into(),
                name: "Personal IDs".into(),
            },
        ];

        let login_item = VaultItem {
            id: "item-login".into(),
            organization_id: None,
            folder_id: Some("folder-work".into()),
            collection_ids: vec!["col-1".into()],
            cipher_type: CipherType::Login,
            name: "GitHub Enterprise".into(),
            notes: "primary dev login".into(),
            favorite: true,
            reprompt: true,
            login: Some(DecryptedLogin {
                username: "alice@example.com".into(),
                password: "CurrentPassword#99".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec![
                    "https://github.com".into(),
                    "https://internal.github.example/never".into(),
                ],
                uri_items: vec![
                    DecryptedUri {
                        uri: "https://github.com".into(),
                        match_type: Some(1),
                    },
                    DecryptedUri {
                        uri: "https://internal.github.example/never".into(),
                        match_type: Some(5),
                    },
                ],
                has_passkey: false,
                password_revision_date: Some("2026-01-15T10:00:00Z".into()),
                fido2_credentials: vec![],
                fido2_credentials_modified: false,
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                DecryptedField {
                    name: "IsAdmin".into(),
                    value: "true".into(),
                    hidden: false,
                    field_type: 2,
                    linked_id: None,
                },
                DecryptedField {
                    name: "LinkedUser".into(),
                    value: String::new(),
                    hidden: false,
                    field_type: 3,
                    linked_id: Some(100),
                },
                DecryptedField {
                    name: "ApiToken".into(),
                    value: "secret-tok".into(),
                    hidden: true,
                    field_type: 1,
                    linked_id: None,
                },
            ],
            password_history: vec![DecryptedPasswordHistory {
                password: "OldPassword#1".into(),
                last_used_date: "2025-12-01T00:00:00Z".into(),
            }],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: Some("2026-02-01T12:00:00Z".into()),
            local_version: None,
        };

        let identity_item = VaultItem {
            id: "item-identity".into(),
            organization_id: None,
            folder_id: Some("folder-id".into()),
            collection_ids: vec![],
            cipher_type: CipherType::Identity,
            name: "Alice Identity".into(),
            notes: "full profile".into(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: Some(DecryptedIdentity {
                title: "Dr".into(),
                first_name: "Alice".into(),
                middle_name: "Marie".into(),
                last_name: "Smith".into(),
                company: "Acme Corp".into(),
                email: "alice@acme.test".into(),
                phone: "+1-555-0100".into(),
                address1: "123 Main St".into(),
                address2: "Suite 400".into(),
                address3: "Building B".into(),
                city: "Metropolis".into(),
                state: "CA".into(),
                postal_code: "94105".into(),
                country: "US".into(),
                ssn: "123-45-6789".into(),
                username: "asmith".into(),
                passport_number: "P98765432".into(),
                license_number: "DL-555-999".into(),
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
        };

        (vec![login_item, identity_item], folders)
    }

    fn assert_roundtrip_preserved(parsed: &ParsedBitwardenImport) {
        assert_eq!(parsed.folders.len(), 2);
        assert_eq!(parsed.folders[0].id, "folder-work");
        assert_eq!(parsed.folders[0].name, "Work");
        assert_eq!(parsed.items.len(), 2);

        let login_item = &parsed.items[0];
        assert_eq!(login_item.folder_id.as_deref(), Some("folder-work"));
        assert_eq!(
            login_item.archived_date.as_deref(),
            Some("2026-02-01T12:00:00Z")
        );
        assert_eq!(login_item.collection_ids, vec!["col-1"]);
        assert_eq!(login_item.password_history.len(), 1);
        assert_eq!(login_item.password_history[0].password, "OldPassword#1");
        assert_eq!(
            login_item.password_history[0].last_used_date,
            "2025-12-01T00:00:00Z"
        );

        let login = login_item.login.as_ref().unwrap();
        assert_eq!(login.uri_items.len(), 2);
        assert_eq!(login.uri_items[0].match_type, Some(1));
        assert_eq!(login.uri_items[1].match_type, Some(5));
        assert_eq!(
            login.password_revision_date.as_deref(),
            Some("2026-01-15T10:00:00Z")
        );

        assert_eq!(login_item.fields.len(), 3);
        assert_eq!(login_item.fields[0].field_type, 2);
        assert!(!login_item.fields[0].hidden);
        assert_eq!(login_item.fields[1].field_type, 3);
        assert_eq!(login_item.fields[1].linked_id, Some(100));
        assert_eq!(login_item.fields[2].field_type, 1);
        assert!(login_item.fields[2].hidden);

        let id_item = &parsed.items[1];
        assert_eq!(id_item.folder_id.as_deref(), Some("folder-id"));
        let id = id_item.identity.as_ref().unwrap();
        assert_eq!(id.title, "Dr");
        assert_eq!(id.first_name, "Alice");
        assert_eq!(id.middle_name, "Marie");
        assert_eq!(id.last_name, "Smith");
        assert_eq!(id.company, "Acme Corp");
        assert_eq!(id.email, "alice@acme.test");
        assert_eq!(id.phone, "+1-555-0100");
        assert_eq!(id.address1, "123 Main St");
        assert_eq!(id.address2, "Suite 400");
        assert_eq!(id.address3, "Building B");
        assert_eq!(id.city, "Metropolis");
        assert_eq!(id.state, "CA");
        assert_eq!(id.postal_code, "94105");
        assert_eq!(id.country, "US");
        assert_eq!(id.ssn, "123-45-6789");
        assert_eq!(id.username, "asmith");
        assert_eq!(id.passport_number, "P98765432");
        assert_eq!(id.license_number, "DL-555-999");
    }

    #[test]
    fn bitwarden_plaintext_json_roundtrip_preserves_all_fields() {
        let (items, folders) = sample_roundtrip_fixtures();
        let raw = export_bitwarden_json(&items, &folders);
        let parsed = parse_bitwarden_any_json_import_full(&raw, None).unwrap();
        assert_roundtrip_preserved(&parsed);
    }

    #[test]
    fn bitwarden_encrypted_json_roundtrip_preserves_all_fields() {
        let (items, folders) = sample_roundtrip_fixtures();
        let enc = export_bitwarden_encrypted_json(&items, &folders, "ExportSecret!42").unwrap();
        assert!(parse_bitwarden_any_json_import_full(&enc, Some("wrong")).is_err());
        let parsed =
            parse_bitwarden_any_json_import_full(&enc, Some("ExportSecret!42")).unwrap();
        assert_roundtrip_preserved(&parsed);
    }

    #[test]
    fn chrome_csv_export_reports_exported_and_skipped_counts() {
        let (items, _) = sample_roundtrip_fixtures();
        let (csv, exported, skipped) = export_chrome_csv_with_stats(&items);
        assert_eq!(exported, 1);
        assert_eq!(skipped, 1);
        assert!(csv.contains("GitHub Enterprise"));
        assert!(!csv.contains("Alice Identity"));
    }

    #[test]
    fn exports_valid_1pux_zip_archive() {
        let item = VaultItem {
            id: "item-1".into(),
            cipher_type: CipherType::Login,
            name: "GitHub".into(),
            notes: "dev account".into(),
            favorite: true,
            reprompt: false,
            folder_id: Some("f-1".into()),
            organization_id: None,
            collection_ids: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
            fields: vec![],
            attachments: vec![],
            password_history: vec![],
            login: Some(DecryptedLogin {
                username: "alice@example.com".into(),
                password: "S3curePassword!".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec!["https://github.com".into()],
                uri_items: vec![],
                has_passkey: false,
                password_revision_date: None,
                fido2_credentials: vec![],
                fido2_credentials_modified: false,
            }),
            card: None,
            identity: None,
            ssh_key: None,
        };
        let folders = vec![VaultFolder {
            id: "f-1".into(),
            name: "Work".into(),
        }];
        let zip_bytes = export_1password_1pux(&[item], &folders, "alice@example.com");
        // Local file header magic PK\x03\x04
        assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
        // Contains EOCD magic PK\x05\x06
        assert!(zip_bytes.windows(4).any(|w| w == b"PK\x05\x06"));
        // Contains both standard 1PUX files & payload
        let as_lossy = String::from_utf8_lossy(&zip_bytes);
        assert!(as_lossy.contains("export.attributes"));
        assert!(as_lossy.contains("export.data"));
        assert!(as_lossy.contains("alice@example.com"));
        assert!(as_lossy.contains("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn encrypted_json_uses_raw_case_sensitive_salt_and_supports_legacy_fallback_and_kdf_bounds() {
        use crate::crypto::{derive_key_with_raw_salt, encrypt_string, make_master_key, stretch_master_key};
        use crate::types::KdfConfig;

        let (items, folders) = sample_roundtrip_fixtures();
        let plain_json = export_bitwarden_json(&items, &folders);
        let mixed_salt = "AbCdEfGhIjKlMnOpQrStUv==";
        let kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };

        // 1. Official Bitwarden encrypted JSON (case-sensitive raw salt)
        let official_mk = derive_key_with_raw_salt("ExportPass!1", mixed_salt, &kdf).unwrap();
        let official_key = stretch_master_key(&official_mk);
        let official_payload = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_salt,
            "kdfIterations": 5_000,
            "kdfType": 0,
            "encKeyValidation_DO_NOT_EDIT": encrypt_string("val", &official_key).unwrap(),
            "data": encrypt_string(&plain_json, &official_key).unwrap(),
        })
        .to_string();
        assert!(parse_bitwarden_any_json_import_full(&official_payload, Some("wrong")).is_err());
        let parsed_official =
            parse_bitwarden_any_json_import_full(&official_payload, Some("ExportPass!1")).unwrap();
        assert_roundtrip_preserved(&parsed_official);

        // 2. Legacy AsterWarden <=1.3.8 encrypted JSON (lowercased salt) still imports read-only
        let legacy_mk = make_master_key("ExportPass!1", mixed_salt, &kdf).unwrap();
        let legacy_key = stretch_master_key(&legacy_mk);
        let legacy_payload = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_salt,
            "kdfIterations": 5_000,
            "kdfType": 0,
            "encKeyValidation_DO_NOT_EDIT": encrypt_string("val", &legacy_key).unwrap(),
            "data": encrypt_string(&plain_json, &legacy_key).unwrap(),
        })
        .to_string();
        assert!(parse_bitwarden_any_json_import_full(&legacy_payload, Some("wrong")).is_err());
        let parsed_legacy =
            parse_bitwarden_any_json_import_full(&legacy_payload, Some("ExportPass!1")).unwrap();
        assert_roundtrip_preserved(&parsed_legacy);

        // 3. Export strictly uses raw salt (not lowercased)
        let exported = export_bitwarden_encrypted_json(&items, &folders, "ExportPass!1").unwrap();
        let exported_val: serde_json::Value = serde_json::from_str(&exported).unwrap();
        let exported_salt = exported_val["salt"].as_str().unwrap();
        let exported_kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let check_mk = derive_key_with_raw_salt("ExportPass!1", exported_salt, &exported_kdf).unwrap();
        let check_key = stretch_master_key(&check_mk);
        assert!(crate::crypto::decrypt_string(
            exported_val["encKeyValidation_DO_NOT_EDIT"].as_str(),
            &check_key
        )
        .is_ok());

        // 4. Malformed / overflowing KDF parameters in encrypted JSON are rejected immediately
        let bad_kdf_type = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_salt,
            "kdfIterations": 600_000,
            "kdfType": 2,
            "data": "2.a|b|c"
        })
        .to_string();
        assert!(parse_bitwarden_any_json_import_full(&bad_kdf_type, Some("ExportPass!1")).is_err());

        let bad_argon_overflow = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_salt,
            "kdfType": 1,
            "kdfIterations": 3,
            "kdfMemory": 4_194_304u64,
            "kdfParallelism": 4,
            "data": "2.a|b|c"
        })
        .to_string();
        assert!(
            parse_bitwarden_any_json_import_full(&bad_argon_overflow, Some("ExportPass!1"))
                .is_err()
        );
    }

    #[test]
    fn csv_neutralizes_formula_injection_and_otpauth_percent_encodes_name() {
        let item = VaultItem {
            id: "csv-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: "=HYPERLINK(\"http://evil.test\",\"My Bank\")".into(),
            notes: "+1+cmd|' /C calc'!A0".into(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "@SUM(A1)".into(),
                password: "=KeepExactPassword!".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec!["https://bank.example.com".into()],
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

        let bw_csv = export_bitwarden_csv(&[item.clone()], &[]);
        assert!(bw_csv.contains("\"'=HYPERLINK"));
        assert!(bw_csv.contains("'+1+cmd"));
        assert!(bw_csv.contains("'@SUM(A1)"));
        // Password must NOT be corrupted with a leading apostrophe
        assert!(bw_csv.contains(",=KeepExactPassword!,"));

        let op_csv = export_1password_csv(&[item]);
        assert!(op_csv.contains("otpauth://totp/%3DHYPERLINK"));
        assert!(!op_csv.contains("otpauth://totp/=HYPERLINK"));
    }
}
