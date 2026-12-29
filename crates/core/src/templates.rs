//! Bitwarden-Compatible Smart Templates & User Custom Template Definitions
//!
//! Protocol design:
//! - Template items are stored as standard Bitwarden `SecureNote` (CipherType = 2) with
//!   encrypted `fields` containing a reserved marker: `{ name: "aw:template", value: "<id>", type: 0 }`.
//! - User-defined custom template blueprints are stored as `SecureNote` items with
//!   `{ name: "aw:template_def", value: "v1", type: 0 }` and JSON schema in `notes`.
//! - 100% compatible with official Bitwarden Cloud, Vaultwarden, and Bitwarden official clients.

use crate::types::{CipherType, DecryptedField, VaultItem};
use serde::{Deserialize, Serialize};

pub const TEMPLATE_FIELD_KEY: &str = "aw:template";
pub const TEMPLATE_DEF_FIELD_KEY: &str = "aw:template_def";
pub const CUSTOM_TEMPLATE_PREFIX: &str = "custom:";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomTemplateFieldSpec {
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    /// Bitwarden field type: 0 = Text, 1 = Hidden, 2 = Boolean
    #[serde(default)]
    pub field_type: u8,
    #[serde(default)]
    pub placeholder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomTemplateDefinition {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub color: String,
    #[serde(default)]
    pub fields: Vec<CustomTemplateFieldSpec>,
}

/// Returns true if this item stores a custom template blueprint definition (`aw:template_def`).
pub fn is_template_definition(item: &VaultItem) -> bool {
    item.fields
        .iter()
        .any(|f| f.name == TEMPLATE_DEF_FIELD_KEY && !f.value.trim().is_empty())
}

/// Resolves the template ID for a vault item (e.g. `"database"`, `"crypto_wallet"`, `"custom:nas"`),
/// or `None` for standard native Bitwarden items.
pub fn resolve_template_id(item: &VaultItem) -> Option<&str> {
    if is_template_definition(item) {
        return None;
    }
    item.fields
        .iter()
        .find(|f| f.name == TEMPLATE_FIELD_KEY)
        .map(|f| f.value.trim())
        .filter(|v| !v.is_empty())
}

/// Extract custom template definition from a `aw:template_def` item.
pub fn parse_template_definition(item: &VaultItem) -> Option<CustomTemplateDefinition> {
    if !is_template_definition(item) {
        return None;
    }
    serde_json::from_str::<CustomTemplateDefinition>(item.notes.trim()).ok()
}

/// Helper to read a case-insensitive field value from an item's custom fields.
pub fn get_field<'a>(item: &'a VaultItem, names: &[&str]) -> Option<&'a str> {
    for target in names {
        if let Some(f) = item
            .fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(target))
        {
            let v = f.value.trim();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn pct_encode_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

fn is_safe_ssh_token(s: &str, allow_brackets: bool) -> bool {
    if s.is_empty() || s.starts_with('-') {
        return false;
    }
    s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '-' | '_' | ':')
            || (allow_brackets && matches!(c, '[' | ']'))
    })
}

/// Build a database connection URI for `database` template items.
pub fn format_database_uri(item: &VaultItem) -> Option<String> {
    let host = get_field(item, &["Host", "Hostname", "Server"])?;
    if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let engine = get_field(item, &["Engine", "Type"]).unwrap_or("PostgreSQL").to_lowercase();
    let (scheme, default_port) = if engine.contains("mysql") || engine.contains("maria") {
        ("mysql", "3306")
    } else if engine.contains("redis") {
        ("redis", "6379")
    } else if engine.contains("mongo") {
        ("mongodb", "27017")
    } else if engine.contains("sqlite") {
        return Some(format!("sqlite:///{}", pct_encode_component(host)));
    } else {
        ("postgres", "5432")
    };
    let port = get_field(item, &["Port"]).unwrap_or(default_port);
    if port.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
        return None;
    }
    let user = get_field(item, &["Username", "User"]).unwrap_or("");
    let pass = get_field(item, &["Password"]).unwrap_or("");
    let db = get_field(item, &["Database", "DB", "Database Name"]).unwrap_or("");
    let ssl = get_field(item, &["SSL Mode", "SSL"]);

    let enc_user = pct_encode_component(user);
    let enc_pass = pct_encode_component(pass);
    let enc_db = pct_encode_component(db);

    let auth = match (user.is_empty(), pass.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{enc_user}@"),
        (true, false) => format!(":{enc_pass}@"),
        (false, false) => format!("{enc_user}:{enc_pass}@"),
    };
    let mut uri = if db.is_empty() {
        format!("{scheme}://{auth}{host}:{port}")
    } else {
        format!("{scheme}://{auth}{host}:{port}/{enc_db}")
    };
    if let Some(ssl_mode) = ssl {
        if !ssl_mode.eq_ignore_ascii_case("disable") && !ssl_mode.eq_ignore_ascii_case("none") {
            uri.push_str(&format!("?sslmode={}", pct_encode_component(ssl_mode)));
        }
    }
    Some(uri)
}

/// Build an `ssh user@host -p port` command for `server` template items.
pub fn format_server_ssh_command(item: &VaultItem) -> Option<String> {
    let host = get_field(item, &["Hostname / IP", "Host", "IP", "Hostname"])?;
    let user = get_field(item, &["Username", "User"]).unwrap_or("root");
    let port = get_field(item, &["SSH Port", "Port"]).unwrap_or("22");
    if !is_safe_ssh_token(host, true) || !is_safe_ssh_token(user, false) {
        return None;
    }
    let port_num = port.parse::<u16>().ok().filter(|&p| p > 0)?;
    if port_num == 22 {
        Some(format!("ssh {user}@{host}"))
    } else {
        Some(format!("ssh -p {port_num} {user}@{host}"))
    }
}

/// Extract `.env` formatted lines from `env_vars` template items.
pub fn format_env_vars(item: &VaultItem) -> Option<String> {
    if let Some(raw) = get_field(item, &["Variables", "Env", "Content"]) {
        return Some(raw.to_string());
    }
    if !item.notes.trim().is_empty() {
        return Some(item.notes.trim().to_string());
    }
    let lines: Vec<String> = item
        .fields
        .iter()
        .filter(|f| {
            !f.name.starts_with("aw:")
                && !f.name.eq_ignore_ascii_case("Project")
                && !f.name.eq_ignore_ascii_case("Environment")
                && !f.name.trim().is_empty()
        })
        .map(|f| format!("{}={}", f.name.trim(), f.value))
        .collect();
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

/// Extract an ISO-like expiry date (`YYYY-MM-DD` or `YYYY-MM`) from template fields if present.
pub fn extract_expiry_date(item: &VaultItem) -> Option<(i32, u32, u32)> {
    let raw = get_field(
        item,
        &[
            "Expires At",
            "Expiry Date",
            "Expiration Date",
            "Valid Until",
            "Renewal Date",
        ],
    )?;
    let cleaned = raw.trim().replace('/', "-");
    let parts: Vec<&str> = cleaned.split('-').collect();
    if parts.len() >= 2 {
        let year = parts[0].parse::<i32>().ok()?;
        let month = parts[1].parse::<u32>().ok()?;
        let day = parts
            .get(2)
            .and_then(|d| d.get(0..2).unwrap_or(d).parse::<u32>().ok())
            .unwrap_or(28);
        if (2000..=2199).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day) {
            return Some((year, month, day));
        }
    }
    None
}

fn mk_field(name: &str, value: String, hidden: bool) -> DecryptedField {
    DecryptedField {
        name: name.into(),
        value,
        hidden,
        field_type: if hidden { 1 } else { 0 },
        linked_id: None,
    }
}

/// Construct a ready-to-save Crypto Wallet `VaultItem` from a generated wallet.
pub fn build_crypto_wallet_item(
    name: String,
    wallet: &crate::wallet::GeneratedWallet,
    passphrase: &str,
) -> VaultItem {
    let mut fields = vec![
        mk_field(TEMPLATE_FIELD_KEY, "crypto_wallet".into(), false),
        mk_field("Network", wallet.network.clone(), false),
        mk_field("Address", wallet.address.clone(), false),
        mk_field("Public Key", wallet.public_key.clone(), false),
        mk_field("Derivation Path", wallet.derivation_path.clone(), false),
        mk_field("Private Key", wallet.private_key.clone(), true),
        mk_field("Seed Phrase", wallet.mnemonic.clone(), true),
    ];
    if !passphrase.is_empty() {
        fields.push(mk_field("Passphrase", passphrase.to_string(), true));
    }
    VaultItem {
        id: String::new(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        cipher_type: CipherType::SecureNote,
        name,
        notes: String::new(),
        favorite: false,
        reprompt: true,
        login: None,
        card: None,
        identity: None,
        ssh_key: None,
        fields,
        password_history: Vec::new(),
        attachments: Vec::new(),
        creation_date: None,
        revision_date: None,
        deleted_date: None,
        archived_date: None,
        local_version: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::{derive_wallet_from_mnemonic, WalletChain};

    #[test]
    fn resolves_template_and_formats_database_uri() {
        let item = VaultItem {
            id: "1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::SecureNote,
            name: "Prod DB".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                mk_field("aw:template", "database".into(), false),
                mk_field("Engine", "PostgreSQL".into(), false),
                mk_field("Host", "db.acme.dev".into(), false),
                mk_field("Port", "5432".into(), false),
                mk_field("Database", "prod".into(), false),
                mk_field("Username", "admin".into(), false),
                mk_field("Password", "secret".into(), true),
            ],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };
        assert_eq!(resolve_template_id(&item), Some("database"));
        assert_eq!(
            format_database_uri(&item).as_deref(),
            Some("postgres://admin:secret@db.acme.dev:5432/prod")
        );
    }

    #[test]
    fn builds_wallet_item_with_hidden_secrets() {
        let w = derive_wallet_from_mnemonic(
            WalletChain::Evm,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let item = build_crypto_wallet_item("Main EVM".into(), &w, "");
        assert_eq!(resolve_template_id(&item), Some("crypto_wallet"));
        let addr = item.fields.iter().find(|f| f.name == "Address").unwrap();
        assert_eq!(addr.field_type, 0);
        let pk = item.fields.iter().find(|f| f.name == "Private Key").unwrap();
        assert_eq!(pk.field_type, 1);
        let seed = item.fields.iter().find(|f| f.name == "Seed Phrase").unwrap();
        assert_eq!(seed.field_type, 1);
    }

    #[test]
    fn resolves_code_signing_template_and_expiry_date() {
        let item = VaultItem {
            id: "cs-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::SecureNote,
            name: "Android Release Keystore".into(),
            notes: String::new(),
            favorite: false,
            reprompt: true,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                mk_field("aw:template", "code_signing".into(), false),
                mk_field("Platform", "Android Keystore".into(), false),
                mk_field("App / Team ID", "com.asterwarden.app".into(), false),
                mk_field("Key Alias / ID", "aster-release".into(), false),
                mk_field("Store / Cert Password", "store-secret".into(), true),
                mk_field("Key Password", "key-secret".into(), true),
                mk_field("Expires At", "2029-12-31".into(), false),
            ],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };
        assert_eq!(resolve_template_id(&item), Some("code_signing"));
        assert_eq!(extract_expiry_date(&item), Some((2029, 12, 31)));
        assert_eq!(get_field(&item, &["Key Alias / ID"]), Some("aster-release"));
    }

    #[test]
    fn database_uri_percent_encodes_credentials_and_ssh_rejects_injection() {
        let db_item = VaultItem {
            id: "db-enc".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::SecureNote,
            name: "DB".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                mk_field("aw:template", "database".into(), false),
                mk_field("Host", "db.acme.dev".into(), false),
                mk_field("Username", "u@org".into(), false),
                mk_field("Password", "p:a/s?s#1".into(), true),
                mk_field("Database", "my/db".into(), false),
                mk_field("SSL Mode", "require&foo=bar".into(), false),
            ],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };
        assert_eq!(
            format_database_uri(&db_item).as_deref(),
            Some("postgres://u%40org:p%3Aa%2Fs%3Fs%231@db.acme.dev:5432/my%2Fdb?sslmode=require%26foo%3Dbar")
        );

        let mk_ssh = |user: &str, host: &str, port: &str| VaultItem {
            id: "srv".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::SecureNote,
            name: "Srv".into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![
                mk_field("aw:template", "server".into(), false),
                mk_field("Username", user.into(), false),
                mk_field("Host", host.into(), false),
                mk_field("Port", port.into(), false),
            ],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };
        assert_eq!(
            format_server_ssh_command(&mk_ssh("deploy", "prod.acme.dev", "2222")).as_deref(),
            Some("ssh -p 2222 deploy@prod.acme.dev")
        );
        assert!(format_server_ssh_command(&mk_ssh("root", "-oProxyCommand=calc", "22")).is_none());
        assert!(format_server_ssh_command(&mk_ssh("root;id", "prod.acme.dev", "22")).is_none());
        assert!(format_server_ssh_command(&mk_ssh("root", "prod.acme.dev", "notaport")).is_none());
    }
}
