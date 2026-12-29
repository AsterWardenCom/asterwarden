//! Bitwarden / Vaultwarden Protocol & Decrypted Vault Data Models

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KdfType {
    Pbkdf2Sha256 = 0,
    Argon2id = 1,
}

impl KdfType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Argon2id,
            _ => Self::Pbkdf2Sha256,
        }
    }

    pub fn try_from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Pbkdf2Sha256),
            1 => Ok(Self::Argon2id),
            _ => Err(format!("不支持的 KDF 类型: {v}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfConfig {
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
}

impl Default for KdfConfig {
    fn default() -> Self {
        Self {
            kdf: 0,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerPreset {
    Us,
    Eu,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub preset: ServerPreset,
    pub base_url: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            preset: ServerPreset::Us,
            base_url: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedEndpoints {
    pub web_vault: String,
    pub api: String,
    pub identity: String,
    pub icons: String,
    pub notifications: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherType {
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5,
}

impl CipherType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::SecureNote,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::SshKey,
            _ => Self::Login,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Login => "登录账号",
            Self::SecureNote => "安全笔记",
            Self::Card => "银行卡",
            Self::Identity => "身份资料",
            Self::SshKey => "SSH 密钥",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLoginUri {
    pub uri: Option<String>,
    #[serde(rename = "match")]
    pub match_type: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFido2Credential {
    pub credential_id: Option<String>,
    pub key_type: Option<String>,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
    pub key_value: Option<String>,
    pub rp_id: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub counter: Option<String>,
    pub rp_name: Option<String>,
    pub user_display_name: Option<String>,
    pub discoverable: Option<String>,
    pub creation_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Option<Vec<RawLoginUri>>,
    pub password_revision_date: Option<String>,
    pub fido2_credentials: Option<Vec<RawFido2Credential>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCard {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawIdentity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawField {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub field_type: u8,
    pub linked_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawPasswordHistory {
    pub password: Option<String>,
    pub last_used_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawAttachment {
    pub id: String,
    pub file_name: Option<String>,
    pub size_name: Option<String>,
    pub size: Option<String>,
    pub key: Option<String>,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCollection {
    pub id: String,
    pub organization_id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCipher {
    pub id: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(default)]
    pub collection_ids: Option<Vec<String>>,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub name: String,
    pub notes: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: u8,
    pub key: Option<String>,
    pub login: Option<RawLogin>,
    pub card: Option<RawCard>,
    pub identity: Option<RawIdentity>,
    pub ssh_key: Option<RawSshKey>,
    pub fields: Option<Vec<RawField>>,
    pub password_history: Option<Vec<RawPasswordHistory>>,
    pub attachments: Option<Vec<RawAttachment>>,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub deleted_date: Option<String>,
    #[serde(default)]
    pub archived_date: Option<String>,
    pub edit: Option<bool>,
    pub view_password: Option<bool>,
}

#[derive(PartialEq, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFolder {
    pub id: String,
    pub name: String,
    pub revision_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawOrganization {
    pub id: String,
    pub name: String,
    pub key: Option<String>,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawProfile {
    pub id: String,
    pub name: Option<String>,
    pub email: String,
    pub key: String,
    pub private_key: Option<String>,
    pub organizations: Option<Vec<RawOrganization>>,
    #[serde(default)]
    pub premium: bool,
    #[serde(default)]
    pub premium_from_organization: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSendText {
    pub text: Option<String>,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSendFile {
    pub file_name: Option<String>,
    pub size_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSend {
    pub id: String,
    pub access_id: String,
    #[serde(rename = "type")]
    pub send_type: u8,
    pub name: String,
    pub notes: Option<String>,
    pub key: String,
    pub text: Option<RawSendText>,
    pub file: Option<RawSendFile>,
    #[serde(default)]
    pub access_count: u32,
    pub max_access_count: Option<u32>,
    pub deletion_date: String,
    pub expiration_date: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    /// Local-only typed V2 snapshot. Never accepted as an input field from the server.
    #[serde(rename = "_asterV2", default, skip_serializing_if = "Option::is_none")]
    pub v2: Option<Box<V2Snapshot>>,
    pub profile: RawProfile,
    #[serde(default)]
    pub folders: Vec<RawFolder>,
    #[serde(default)]
    pub collections: Vec<RawCollection>,
    #[serde(default)]
    pub ciphers: Vec<RawCipher>,
    #[serde(default)]
    pub sends: Vec<RawSend>,
}

// The read-only V2 path retains only encrypted personal item payloads and metadata.
// It never round-trips a partially decoded response to a write endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2Snapshot {
    pub account_keys: V2AccountKeys,
    pub ciphers: Vec<V2Cipher>,
    pub user_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2AccountKeys {
    pub public_key_encryption_key_pair: V2EncryptionPair,
    pub signature_key_pair: V2SignaturePair,
    pub security_state: V2SecurityState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2EncryptionPair {
    pub wrapped_private_key: String,
    pub signed_public_key: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2SignaturePair {
    pub wrapped_signing_key: String,
    pub verifying_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2SecurityState {
    pub security_version: u64,
    pub security_state: String,
}

#[derive(PartialEq, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2Cipher {
    #[serde(default)]
    pub attachments: Option<serde_json::Value>,
    pub edit: Option<bool>,
    pub id: String,
    pub folder_id: Option<String>,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub key: String,
    pub data: String,
    pub favorite: bool,
    pub reprompt: u8,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub deleted_date: Option<String>,
    pub archived_date: Option<String>,
}

// --- Decrypted In-Memory View Models (NEVER written to disk) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedUri {
    pub uri: String,
    /// Bitwarden URI match detection: None=Default, 0=BaseDomain, 1=Host, 2=StartsWith, 3=Exact, 4=RegEx, 5=Never
    #[serde(default)]
    pub match_type: Option<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedFido2Credential {
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub key_algorithm: String,
    #[serde(default)]
    pub key_curve: String,
    #[serde(default)]
    pub key_value: String,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub counter: String,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default)]
    pub user_display_name: String,
    #[serde(default)]
    pub discoverable: String,
    #[serde(default)]
    pub creation_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedLogin {
    pub username: String,
    pub password: String,
    pub totp: String,
    pub uris: Vec<String>,
    #[serde(default)]
    pub uri_items: Vec<DecryptedUri>,
    pub has_passkey: bool,
    #[serde(default)]
    pub password_revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fido2_credentials: Vec<DecryptedFido2Credential>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fido2_credentials_modified: bool,
}

impl DecryptedLogin {
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.totp.zeroize();
        for cred in &mut self.fido2_credentials {
            cred.key_value.zeroize();
        }
    }
}

impl Drop for DecryptedLogin {
    fn drop(&mut self) {
        self.zeroize_secrets();
        #[cfg(test)]
        tests::record_login_drop(self);
    }
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedCard {
    pub cardholder_name: String,
    pub brand: String,
    pub number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub code: String,
}

impl Drop for DecryptedCard {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.number.zeroize();
        self.code.zeroize();
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedIdentity {
    #[serde(default)]
    pub title: String,
    pub first_name: String,
    #[serde(default)]
    pub middle_name: String,
    pub last_name: String,
    pub company: String,
    pub email: String,
    pub phone: String,
    pub address1: String,
    #[serde(default)]
    pub address2: String,
    #[serde(default)]
    pub address3: String,
    pub city: String,
    #[serde(default)]
    pub state: String,
    pub postal_code: String,
    pub country: String,
    #[serde(default)]
    pub ssn: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub passport_number: String,
    #[serde(default)]
    pub license_number: String,
}

impl DecryptedIdentity {
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.title.zeroize();
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.company.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.address1.zeroize();
        self.address2.zeroize();
        self.address3.zeroize();
        self.city.zeroize();
        self.state.zeroize();
        self.postal_code.zeroize();
        self.country.zeroize();
        self.ssn.zeroize();
        self.username.zeroize();
        self.passport_number.zeroize();
        self.license_number.zeroize();
    }
}

impl Drop for DecryptedIdentity {
    fn drop(&mut self) {
        self.zeroize_secrets();
        #[cfg(test)]
        tests::record_identity_drop(self);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedField {
    pub name: String,
    pub value: String,
    pub hidden: bool,
    /// Bitwarden Custom Field Type: 0=Text, 1=Hidden, 2=Boolean, 3=Linked
    #[serde(default)]
    pub field_type: u8,
    #[serde(default)]
    pub linked_id: Option<u32>,
}

impl Drop for DecryptedField {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedSshKey {
    pub private_key: String,
    pub public_key: String,
    pub key_fingerprint: String,
}

impl Drop for DecryptedSshKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedPasswordHistory {
    pub password: String,
    pub last_used_date: String,
}

impl Drop for DecryptedPasswordHistory {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedAttachment {
    pub id: String,
    pub file_name: String,
    pub size_name: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub has_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultOrganization {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultCollection {
    pub id: String,
    pub organization_id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub id: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    pub cipher_type: CipherType,
    pub name: String,
    pub notes: String,
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    pub login: Option<DecryptedLogin>,
    pub card: Option<DecryptedCard>,
    pub identity: Option<DecryptedIdentity>,
    #[serde(default)]
    pub ssh_key: Option<DecryptedSshKey>,
    pub fields: Vec<DecryptedField>,
    #[serde(default)]
    pub password_history: Vec<DecryptedPasswordHistory>,
    #[serde(default)]
    pub attachments: Vec<DecryptedAttachment>,
    pub creation_date: Option<String>,
    pub revision_date: Option<String>,
    pub deleted_date: Option<String>,
    #[serde(default)]
    pub archived_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedPasskeyCheck {
    pub persisted: bool,
    pub synced: bool,
    pub pending_ops_count: usize,
    pub item_id: Option<String>,
}

impl VaultItem {
    /// Explicitly zeroize sensitive plaintext secrets in RAM before dropping/locking.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.notes.zeroize();
        if let Some(l) = self.login.as_mut() {
            l.zeroize_secrets();
        }
        if let Some(c) = self.card.as_mut() {
            c.number.zeroize();
            c.code.zeroize();
        }
        if let Some(id) = self.identity.as_mut() {
            id.zeroize_secrets();
        }
        if let Some(s) = self.ssh_key.as_mut() {
            s.private_key.zeroize();
        }
        for f in &mut self.fields {
            f.value.zeroize();
        }
        for h in &mut self.password_history {
            h.password.zeroize();
        }
    }

    pub fn subtitle(&self) -> String {
        match self.cipher_type {
            CipherType::Login => self
                .login
                .as_ref()
                .map(|l| {
                    if !l.username.is_empty() {
                        l.username.clone()
                    } else {
                        l.uris.first().cloned().unwrap_or_else(|| "登录账号".into())
                    }
                })
                .unwrap_or_default(),
            CipherType::Card => self
                .card
                .as_ref()
                .map(|c| {
                    let digits: String = c.number.chars().filter(|ch| ch.is_ascii_digit()).collect();
                    let last4 = if digits.len() >= 4 {
                        &digits[digits.len() - 4..]
                    } else {
                        &digits
                    };
                    if last4.is_empty() {
                        c.brand.clone()
                    } else {
                        format!("{} · •••• {}", c.brand, last4)
                    }
                })
                .unwrap_or_default(),
            CipherType::Identity => self
                .identity
                .as_ref()
                .map(|id| {
                    if !id.email.is_empty() {
                        id.email.clone()
                    } else {
                        format!("{} {}", id.first_name, id.last_name).trim().to_string()
                    }
                })
                .unwrap_or_default(),
            CipherType::SecureNote => self
                .notes
                .lines()
                .next()
                .unwrap_or("安全笔记")
                .to_string(),
            CipherType::SshKey => self
                .ssh_key
                .as_ref()
                .map(|s| {
                    if !s.key_fingerprint.is_empty() {
                        s.key_fingerprint.clone()
                    } else if !s.public_key.is_empty() {
                        s.public_key.chars().take(32).collect()
                    } else {
                        "SSH 密钥".into()
                    }
                })
                .unwrap_or_else(|| "SSH 密钥".into()),
        }
    }
}

impl Drop for VaultItem {
    fn drop(&mut self) {
        self.zeroize_secrets();
        #[cfg(test)]
        tests::record_item_drop(self);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSend {
    pub id: String,
    pub access_id: String,
    pub send_type: u8,
    pub name: String,
    pub notes: String,
    pub text: String,
    pub hidden: bool,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub file_size: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
    pub access_count: u32,
    pub max_access_count: Option<u32>,
    pub deletion_date: String,
    pub has_password: bool,
    pub share_url: String,
}

impl VaultSend {
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.name.zeroize();
        self.notes.zeroize();
        self.text.zeroize();
        if let Some(f) = self.file_name.as_mut() {
            f.zeroize();
        }
        self.share_url.zeroize();
    }
}

impl Drop for VaultSend {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    pub state: String, // "synced" | "syncing" | "pending" | "offline" | "error"
    pub pending_count: usize,
    pub realtime_connected: bool,
    pub last_sync: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: String,
    pub email: String,
    pub name: String,
    pub server_label: String,
    pub is_demo: bool,
    pub is_active: bool,
    pub biometric_enabled: bool,
    pub pin_enabled: bool,
    pub item_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthRequestState {
    pub id: String,
    pub access_code: String,
    pub fingerprint_phrase: String,
    pub private_key_pem: String,
    #[serde(default)]
    pub device_id: String,
    pub approved: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingAuthRequest {
    pub id: String,
    pub public_key: String,
    pub request_device_type: String,
    pub request_ip_address: String,
    pub creation_date: String,
    pub fingerprint_phrase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountMetadata {
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub server: ServerConfig,
    pub is_demo: bool,
    pub last_sync: Option<i64>,
    pub kdf: KdfConfig,
    pub device_id: String,
    #[serde(default)]
    pub server_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthChallenge {
    pub kind: String, // "two_factor" | "new_device"
    pub providers: Vec<u8>,
    pub providers2: HashMap<String, serde_json::Value>,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static LOGIN_DROPS_ZEROIZED: Cell<usize> = const { Cell::new(0) };
        static IDENTITY_DROPS_ZEROIZED: Cell<usize> = const { Cell::new(0) };
        static ITEM_DROPS_ZEROIZED: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn record_login_drop(login: &DecryptedLogin) {
        if login.password.is_empty()
            && login.totp.is_empty()
            && login.fido2_credentials.iter().all(|c| c.key_value.is_empty())
        {
            LOGIN_DROPS_ZEROIZED.with(|c| c.set(c.get() + 1));
        }
    }

    pub(super) fn record_identity_drop(id: &DecryptedIdentity) {
        if id.ssn.is_empty()
            && id.passport_number.is_empty()
            && id.license_number.is_empty()
            && id.email.is_empty()
            && id.phone.is_empty()
            && id.address1.is_empty()
            && id.first_name.is_empty()
            && id.last_name.is_empty()
        {
            IDENTITY_DROPS_ZEROIZED.with(|c| c.set(c.get() + 1));
        }
    }

    pub(super) fn record_item_drop(item: &VaultItem) {
        if item.notes.is_empty() {
            ITEM_DROPS_ZEROIZED.with(|c| c.set(c.get() + 1));
        }
    }

    #[test]
    fn vault_item_zeroize_secrets_clears_identity_pii_and_send_secrets() {
        let mut item = VaultItem {
            id: "id-1".into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Identity,
            name: "Passport".into(),
            notes: "secret note".into(),
            favorite: false,
            reprompt: false,
            login: None,
            card: None,
            identity: Some(DecryptedIdentity {
                title: "Ms".into(),
                first_name: "Alice".into(),
                middle_name: "M".into(),
                last_name: "Smith".into(),
                company: "Acme".into(),
                email: "alice@example.com".into(),
                phone: "+1-555-0100".into(),
                address1: "123 Main St".into(),
                address2: "Apt 4".into(),
                address3: "Floor 2".into(),
                city: "NYC".into(),
                state: "NY".into(),
                postal_code: "10001".into(),
                country: "US".into(),
                ssn: "123-45-6789".into(),
                username: "asmith".into(),
                passport_number: "P1234567".into(),
                license_number: "DL999".into(),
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
        item.zeroize_secrets();
        assert!(item.notes.is_empty());
        let id = item.identity.as_ref().unwrap();
        assert!(id.ssn.is_empty());
        assert!(id.passport_number.is_empty());
        assert!(id.license_number.is_empty());
        assert!(id.email.is_empty());
        assert!(id.phone.is_empty());
        assert!(id.address1.is_empty());
        assert!(id.first_name.is_empty());
        assert!(id.last_name.is_empty());

        let mut send = VaultSend {
            id: "s1".into(),
            access_id: "a1".into(),
            send_type: 0,
            name: "Secret Send".into(),
            notes: "Note".into(),
            text: "TopSecretPayload".into(),
            hidden: true,
            file_name: Some("doc.pdf".into()),
            file_size: None,
            disabled: false,
            hide_email: false,
            access_count: 0,
            max_access_count: None,
            deletion_date: "2027-01-01".into(),
            has_password: false,
            share_url: "https://vault.bitwarden.com/#/send/a1/seed".into(),
        };
        send.zeroize_secrets();
        assert!(send.name.is_empty());
        assert!(send.notes.is_empty());
        assert!(send.text.is_empty());
        assert!(send.file_name.as_ref().unwrap().is_empty());
        assert!(send.share_url.is_empty());
    }

    #[test]
    fn drop_zeroizes_vault_item_login_and_identity_secrets() {
        LOGIN_DROPS_ZEROIZED.with(|c| c.set(0));
        IDENTITY_DROPS_ZEROIZED.with(|c| c.set(0));
        ITEM_DROPS_ZEROIZED.with(|c| c.set(0));

        {
            let login_item = VaultItem {
                id: "login-drop".into(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                cipher_type: CipherType::Login,
                name: "Corp".into(),
                notes: "secret-note".into(),
                favorite: false,
                reprompt: false,
                login: Some(DecryptedLogin {
                    username: "user@example.com".into(),
                    password: "SuperSecretPassword!".into(),
                    totp: "JBSWY3DPEHPK3PXP".into(),
                    uris: vec!["https://example.com".into()],
                    uri_items: vec![],
                    has_passkey: true,
                    password_revision_date: None,
                    fido2_credentials: vec![DecryptedFido2Credential {
                        credential_id: "cred-1".into(),
                        key_value: "private-key-material".into(),
                        ..Default::default()
                    }],
                    fido2_credentials_modified: false,
                }),
                card: None,
                identity: Some(DecryptedIdentity {
                    title: "Dr".into(),
                    first_name: "Bob".into(),
                    middle_name: "Q".into(),
                    last_name: "Jones".into(),
                    company: "Acme".into(),
                    email: "bob@example.com".into(),
                    phone: "555-0199".into(),
                    address1: "742 Evergreen".into(),
                    address2: "Suite 9".into(),
                    address3: String::new(),
                    city: "Springfield".into(),
                    state: "OR".into(),
                    postal_code: "97477".into(),
                    country: "US".into(),
                    ssn: "999-00-1111".into(),
                    username: "bjones".into(),
                    passport_number: "P998877".into(),
                    license_number: "DL-42".into(),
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
            drop(login_item);
        }

        assert_eq!(ITEM_DROPS_ZEROIZED.with(|c| c.get()), 1);
        assert_eq!(LOGIN_DROPS_ZEROIZED.with(|c| c.get()), 1);
        assert_eq!(IDENTITY_DROPS_ZEROIZED.with(|c| c.get()), 1);
    }
}
