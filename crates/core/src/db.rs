//! Encrypted SQLite 3 Local Store (WAL mode, Multi-Account, Persistent Optimistic Sync Queue)
//!
//! Security Invariants:
//! - Vault ciphers, folders, collections, sends, and `protected_user_key` remain 100% Bitwarden
//!   Type 2 ciphertext on disk (AES-256-CBC + HMAC-SHA256).
//! - OAuth `access_token` / `refresh_token` and optional Biometric-wrapped `UserKey` are wrapped
//!   with OS-level DPAPI (`CryptProtectData` on Windows, `0600` file permissions on Unix).
//! - Optional PIN-wrapped `UserKey` is encrypted with Argon2id(PIN, random 16B salt) + Type 2 MAC.
//! - Master Password and raw plaintext UserKey are NEVER written to SQLite.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroize;

use crate::crypto::{decrypt_bytes, encrypt_bytes, make_master_key, stretch_master_key, SymmetricKey};
use crate::store::{
    data_dir, load_disk_state, protect_local_secret, state_file_path, unprotect_local_secret,
    EncryptedDiskState, StoredTokens,
};
use crate::types::{AccountMetadata, KdfConfig, ServerConfig, SyncResponse};

pub fn db_file_path() -> PathBuf {
    data_dir().join("asterwarden.db")
}

pub fn db_file_path_string() -> String {
    db_file_path().display().to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredAccountRecord {
    pub id: String,
    pub account: AccountMetadata,
    pub protected_user_key: String,
    pub tokens: Option<StoredTokens>,
    pub encrypted_sync: SyncResponse,
    pub biometric_wrapped_key: Option<String>,
    pub pin_wrapped_key: Option<String>,
    pub pin_salt: Option<String>,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingOpRecord {
    pub seq: i64,
    pub account_id: String,
    pub op_type: String,
    pub target_id: Option<String>,
    pub payload_json: String,
    pub created_at: i64,
    pub attempts: i64,
    pub unconfirmed: bool,
    pub state_version: i64,
    pub last_error: Option<String>,
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_schema_migrations(conn: &Connection) -> rusqlite::Result<()> {
    if !table_has_column(conn, "pending_ops", "unconfirmed")? {
        conn.execute_batch(
            "ALTER TABLE pending_ops ADD COLUMN unconfirmed INTEGER NOT NULL DEFAULT 0;
             UPDATE pending_ops
             SET unconfirmed = 1
             WHERE attempts > 0
               AND (last_error IS NULL OR last_error LIKE 'UNCONFIRMED_CREATE:%')
               AND op_type IN ('create_cipher', 'create_org_cipher', 'create_folder');",
        )?;
    }
    if !table_has_column(conn, "pending_ops", "state_version")? {
        conn.execute(
            "ALTER TABLE pending_ops ADD COLUMN state_version INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    if !table_has_column(conn, "account_cipher_deltas", "local_version")? {
        conn.execute(
            "ALTER TABLE account_cipher_deltas ADD COLUMN local_version INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_pending_ops_account_unconfirmed_seq
         ON pending_ops(account_id, seq) WHERE unconfirmed = 1",
        [],
    )?;
    Ok(())
}

pub fn open_db() -> rusqlite::Result<Connection> {
    let path = db_file_path();
    let conn = Connection::open(&path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;

         CREATE TABLE IF NOT EXISTS accounts (
             id TEXT PRIMARY KEY,
             email TEXT NOT NULL,
             account_json TEXT NOT NULL,
             protected_user_key TEXT NOT NULL,
             tokens_enc TEXT,
             sync_json TEXT NOT NULL,
             biometric_wrapped_key TEXT,
             pin_wrapped_key TEXT,
             pin_salt TEXT,
             is_demo INTEGER NOT NULL DEFAULT 0,
             is_active INTEGER NOT NULL DEFAULT 0,
             last_sync INTEGER,
             updated_at INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS pending_ops (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             account_id TEXT NOT NULL,
             op_type TEXT NOT NULL,
             target_id TEXT,
             payload_json TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             attempts INTEGER NOT NULL DEFAULT 0,
             unconfirmed INTEGER NOT NULL DEFAULT 0,
             state_version INTEGER NOT NULL DEFAULT 1,
             last_error TEXT
         );

         CREATE INDEX IF NOT EXISTS idx_pending_ops_account
             ON pending_ops(account_id, seq);

         CREATE INDEX IF NOT EXISTS idx_pending_ops_account_target_type_seq
             ON pending_ops(account_id, target_id, op_type, seq);

         CREATE TABLE IF NOT EXISTS account_cipher_deltas (
             account_id TEXT NOT NULL,
             cipher_id TEXT NOT NULL,
             cipher_json TEXT,
             updated_at INTEGER NOT NULL,
             local_version INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (account_id, cipher_id)
         );

         CREATE TABLE IF NOT EXISTS app_settings (
             key TEXT PRIMARY KEY,
             value_json TEXT NOT NULL
         );",
    )?;

    ensure_schema_migrations(&conn)?;
    migrate_legacy_json_if_needed(&conn);
    Ok(conn)
}

/// Seamless one-time migration from legacy `vault.encrypted.json` into `asterwarden.db`.
fn migrate_legacy_json_if_needed(conn: &Connection) {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0))
        .unwrap_or(0);
    if count > 0 {
        return;
    }
    if let Some(legacy) = load_disk_state() {
        let id = account_id_for(&legacy.account.email, &legacy.account.server);
        let rec = StoredAccountRecord {
            id,
            account: legacy.account,
            protected_user_key: legacy.protected_user_key,
            tokens: legacy.tokens,
            encrypted_sync: legacy.encrypted_sync,
            biometric_wrapped_key: None,
            pin_wrapped_key: None,
            pin_salt: None,
            is_active: true,
        };
        if upsert_account_conn(conn, &rec).is_ok() {
            // Keep backup renamed instead of deleting abruptly just in case
            let legacy_path = state_file_path();
            if legacy_path.exists() {
                let migrated_path = data_dir().join("vault.encrypted.json.migrated");
                let _ = std::fs::rename(legacy_path, migrated_path);
            }
        }
    }
}

pub fn account_id_for(email: &str, server: &ServerConfig) -> String {
    let base = server
        .base_url
        .as_deref()
        .unwrap_or(match server.preset {
            crate::types::ServerPreset::Us => "us",
            crate::types::ServerPreset::Eu => "eu",
            crate::types::ServerPreset::Custom => "custom",
        })
        .trim()
        .trim_end_matches('/')
        .to_lowercase();
    format!("{}@{}", email.trim().to_lowercase(), base)
}

fn protect_tokens_json(tokens: &Option<StoredTokens>) -> Option<String> {
    let t = tokens.as_ref()?;
    let protected = StoredTokens {
        access_token: protect_local_secret(&t.access_token),
        refresh_token: t.refresh_token.as_deref().map(protect_local_secret),
        expires_at: t.expires_at,
    };
    serde_json::to_string(&protected).ok()
}

fn unprotect_tokens_json(raw: Option<String>) -> Option<StoredTokens> {
    let s = raw?;
    let mut t: StoredTokens = serde_json::from_str(&s).ok()?;
    t.access_token = unprotect_local_secret(&t.access_token);
    t.refresh_token = t.refresh_token.as_deref().map(unprotect_local_secret);
    Some(t)
}

fn upsert_account_conn(conn: &Connection, rec: &StoredAccountRecord) -> rusqlite::Result<()> {
    // Enforce the boundary inside the transaction, including stale writers in other processes.
    let v2 = rec.encrypted_sync.v2.is_some();
    let conflict: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM accounts WHERE id=?1 AND
            ((?2=0 AND json_type(sync_json, '$._asterV2')='object')
            OR (?2=1 AND json_extract(account_json, '$.userId') IS NOT ?3)))
        OR (?2=1 AND EXISTS(SELECT 1 FROM pending_ops WHERE account_id=?1))",
        params![rec.id, v2, rec.account.user_id], |row| row.get(0),
    )?;
    if conflict {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let account_json = serde_json::to_string(&rec.account)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    let sync_json = serde_json::to_string(&rec.encrypted_sync)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    let tokens_enc = protect_tokens_json(&rec.tokens);
    let now = Utc::now().timestamp();

    if rec.is_active {
        conn.execute("UPDATE accounts SET is_active = 0", [])?;
    }

    conn.execute(
        "INSERT INTO accounts (
            id, email, account_json, protected_user_key, tokens_enc, sync_json,
            biometric_wrapped_key, pin_wrapped_key, pin_salt, is_demo, is_active, last_sync, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        ON CONFLICT(id) DO UPDATE SET
            email = excluded.email,
            account_json = excluded.account_json,
            protected_user_key = excluded.protected_user_key,
            tokens_enc = excluded.tokens_enc,
            sync_json = excluded.sync_json,
            biometric_wrapped_key = excluded.biometric_wrapped_key,
            pin_wrapped_key = excluded.pin_wrapped_key,
            pin_salt = excluded.pin_salt,
            is_demo = excluded.is_demo,
            is_active = excluded.is_active,
            last_sync = excluded.last_sync,
            updated_at = excluded.updated_at",
        params![
            rec.id,
            rec.account.email,
            account_json,
            rec.protected_user_key,
            tokens_enc,
            sync_json,
            rec.biometric_wrapped_key,
            rec.pin_wrapped_key,
            rec.pin_salt,
            if rec.account.is_demo { 1i64 } else { 0i64 },
            if rec.is_active { 1i64 } else { 0i64 },
            rec.account.last_sync,
            now,
        ],
    )?;
    conn.execute(
        "DELETE FROM account_cipher_deltas WHERE account_id = ?1",
        params![rec.id],
    )?;
    Ok(())
}

pub fn upsert_account(rec: &StoredAccountRecord) -> std::io::Result<()> {
    let conn = open_db().map_err(std::io::Error::other)?;
    let tx = conn
        .unchecked_transaction()
        .map_err(std::io::Error::other)?;
    upsert_account_conn(&tx, rec).map_err(std::io::Error::other)?;
    tx.commit().map_err(std::io::Error::other)
}

fn row_to_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredAccountRecord> {
    let id: String = row.get(0)?;
    let account_json: String = row.get(1)?;
    let protected_user_key: String = row.get(2)?;
    let tokens_enc: Option<String> = row.get(3)?;
    let sync_json: String = row.get(4)?;
    let biometric_wrapped_key: Option<String> = row.get(5)?;
    let pin_wrapped_key: Option<String> = row.get(6)?;
    let pin_salt: Option<String> = row.get(7)?;
    let is_active: i64 = row.get(8)?;

    let account: AccountMetadata = serde_json::from_str(&account_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let encrypted_sync: SyncResponse = serde_json::from_str(&sync_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(StoredAccountRecord {
        id,
        account,
        protected_user_key,
        tokens: unprotect_tokens_json(tokens_enc),
        encrypted_sync,
        biometric_wrapped_key,
        pin_wrapped_key,
        pin_salt,
        is_active: is_active != 0,
    })
}

fn apply_cipher_deltas(conn: &Connection, rec: &mut StoredAccountRecord) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(
        "SELECT cipher_id, cipher_json FROM account_cipher_deltas
         WHERE account_id = ?1
         ORDER BY updated_at ASC, cipher_id ASC",
    )?;
    let rows = stmt.query_map(params![rec.id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
    })?;
    for row in rows {
        let (cipher_id, cipher_json) = row?;
        match cipher_json {
            Some(json) => {
                let cipher: crate::types::RawCipher = serde_json::from_str(&json).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                if let Some(pos) = rec
                    .encrypted_sync
                    .ciphers
                    .iter()
                    .position(|c| c.id == cipher_id || c.id == cipher.id)
                {
                    rec.encrypted_sync.ciphers[pos] = cipher;
                } else {
                    rec.encrypted_sync.ciphers.push(cipher);
                }
            }
            None => {
                rec.encrypted_sync.ciphers.retain(|c| c.id != cipher_id);
            }
        }
    }
    Ok(())
}

pub fn load_cipher_local_versions(
    account_id: &str,
) -> std::collections::HashMap<String, u64> {
    let mut versions = std::collections::HashMap::new();
    if account_id.is_empty() {
        return versions;
    }
    let Ok(conn) = open_db() else {
        return versions;
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT cipher_id, local_version FROM account_cipher_deltas
         WHERE account_id = ?1 AND cipher_json IS NOT NULL",
    ) else {
        return versions;
    };
    if let Ok(rows) = stmt.query_map(params![account_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }) {
        for (cid, ver) in rows.flatten() {
            if ver > 0 {
                versions.insert(cid, ver as u64);
            }
        }
    }
    versions
}

pub fn load_all_accounts() -> Vec<StoredAccountRecord> {
    let Ok(conn) = open_db() else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, account_json, protected_user_key, tokens_enc, sync_json,
                biometric_wrapped_key, pin_wrapped_key, pin_salt, is_active
         FROM accounts
         ORDER BY is_active DESC, updated_at DESC",
    ) else {
        return Vec::new();
    };
    let mut rows: Vec<StoredAccountRecord> = stmt
        .query_map([], row_to_account)
        .ok()
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default();
    drop(stmt);
    for rec in &mut rows {
        let _ = apply_cipher_deltas(&conn, rec);
    }
    rows
}

// The account picker needs metadata only. In particular, never unwrap other
// accounts' tokens or deserialize their entire encrypted vaults to draw it.
pub(crate) fn account_headers(
    active: &str,
    count: usize,
) -> rusqlite::Result<Vec<(String, AccountMetadata, bool, bool, usize)>> {
    let conn = open_db()?;
    let mut stmt = conn.prepare(
        "SELECT id, account_json, biometric_wrapped_key IS NOT NULL, pin_wrapped_key IS NOT NULL,
          CASE WHEN id=?1 THEN ?2 ELSE (
              (SELECT count(*) FROM json_each(sync_json, '$.ciphers')
               WHERE json_extract(value, '$.deletedDate') IS NULL
                 AND NOT EXISTS (
                     SELECT 1 FROM account_cipher_deltas d
                     WHERE d.account_id = accounts.id
                       AND d.cipher_id = json_extract(value, '$.id')
                 ))
              +
              (SELECT count(*) FROM account_cipher_deltas d
               WHERE d.account_id = accounts.id
                 AND d.cipher_json IS NOT NULL
                 AND json_extract(d.cipher_json, '$.deletedDate') IS NULL)
          ) END
         FROM accounts ORDER BY is_active DESC, updated_at DESC",
    )?;
    stmt.query_map(params![active, count as i64], |r| {
        let account = serde_json::from_str(&r.get::<_, String>(1)?).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?;
        Ok((r.get(0)?, account, r.get(2)?, r.get(3)?, r.get::<_, i64>(4)? as usize))
    })?
    .collect()
}

pub fn load_active_account() -> Option<StoredAccountRecord> {
    let conn = open_db().ok()?;
    let mut rec = conn
        .query_row(
            "SELECT id, account_json, protected_user_key, tokens_enc, sync_json,
                biometric_wrapped_key, pin_wrapped_key, pin_salt, is_active
         FROM accounts ORDER BY is_active DESC, updated_at DESC LIMIT 1",
            [],
            row_to_account,
        )
        .ok()?;
    apply_cipher_deltas(&conn, &mut rec).ok()?;
    Some(rec)
}

pub fn load_account_by_id(id: &str) -> Option<StoredAccountRecord> {
    let conn = open_db().ok()?;
    let mut rec = conn
        .query_row(
            "SELECT id, account_json, protected_user_key, tokens_enc, sync_json,
                biometric_wrapped_key, pin_wrapped_key, pin_salt, is_active
         FROM accounts WHERE id = ?1",
            params![id],
            row_to_account,
        )
        .optional()
        .ok()
        .flatten()?;
    apply_cipher_deltas(&conn, &mut rec).ok()?;
    Some(rec)
}

pub fn set_active_account(id: &str) -> std::io::Result<()> {
    let conn = open_db().map_err(std::io::Error::other)?;
    conn.execute("UPDATE accounts SET is_active = 0", [])
        .map_err(std::io::Error::other)?;
    conn.execute(
        "UPDATE accounts SET is_active = 1, updated_at = ?2 WHERE id = ?1",
        params![id, Utc::now().timestamp()],
    )
    .map_err(std::io::Error::other)?;
    Ok(())
}

pub fn delete_account(id: &str) -> std::io::Result<()> {
    let mut conn = open_db().map_err(std::io::Error::other)?;
    let tx = conn.transaction().map_err(std::io::Error::other)?;
    tx.execute("DELETE FROM pending_ops WHERE account_id = ?1", params![id])
        .map_err(std::io::Error::other)?;
    tx.execute(
        "DELETE FROM account_cipher_deltas WHERE account_id = ?1",
        params![id],
    )
    .map_err(std::io::Error::other)?;
    tx.execute("DELETE FROM accounts WHERE id = ?1", params![id])
        .map_err(std::io::Error::other)?;
    tx.commit().map_err(std::io::Error::other)?;
    drop(conn);
    let _ = clear_unconfirmed_writes(id);
    let conn = open_db().map_err(std::io::Error::other)?;
    // Promote another account to active if any remain
    let next: Option<String> = conn
        .query_row(
            "SELECT id FROM accounts ORDER BY updated_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    if let Some(next_id) = next {
        let _ = conn.execute(
            "UPDATE accounts SET is_active = 1 WHERE id = ?1",
            params![next_id],
        );
    }
    Ok(())
}

// --- Pending Optimistic Sync Queue ---

pub fn list_pending_ops(account_id: &str) -> Vec<PendingOpRecord> {
    let Ok(conn) = open_db() else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT seq, account_id, op_type, target_id, payload_json, created_at, attempts, unconfirmed, state_version, last_error
         FROM pending_ops
         WHERE account_id = ?1
         ORDER BY seq ASC",
    ) else {
        return Vec::new();
    };
    stmt.query_map(params![account_id], |r| {
        Ok(PendingOpRecord {
            seq: r.get(0)?,
            account_id: r.get(1)?,
            op_type: r.get(2)?,
            target_id: r.get(3)?,
            payload_json: r.get(4)?,
            created_at: r.get(5)?,
            attempts: r.get(6)?,
            unconfirmed: r.get::<_, i64>(7)? != 0,
            state_version: r.get(8)?,
            last_error: r.get(9)?,
        })
    })
    .ok()
    .map(|it| it.filter_map(Result::ok).collect())
    .unwrap_or_default()
}

pub fn count_pending_ops(account_id: &str) -> usize {
    let Ok(conn) = open_db() else {
        return 0;
    };
    conn.query_row(
        "SELECT COUNT(*) FROM pending_ops WHERE account_id = ?1",
        params![account_id],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0) as usize
}

pub fn mark_pending_op_error(seq: i64, err: &str, unconfirmed: bool) -> std::io::Result<()> {
    let conn = open_db().map_err(std::io::Error::other)?;
    let changed = conn
        .execute(
            "UPDATE pending_ops
             SET last_error = ?2,
                 unconfirmed = ?3,
                 state_version = state_version + 1
             WHERE seq = ?1",
            params![seq, err, if unconfirmed { 1i64 } else { 0i64 }],
        )
        .map_err(std::io::Error::other)?;
    if changed != 1 {
        return Err(std::io::Error::other("Pending operation not found"));
    }
    Ok(())
}

// --- App Settings KV ---

pub fn get_app_setting(key: &str) -> Option<String> {
    let conn = open_db().ok()?;
    conn.query_row(
        "SELECT value_json FROM app_settings WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn set_app_setting(key: &str, value_json: &str) -> std::io::Result<()> {
    let conn = open_db().map_err(std::io::Error::other)?;
    conn.execute(
        "INSERT INTO app_settings (key, value_json) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![key, value_json],
    )
    .map_err(std::io::Error::other)?;
    Ok(())
}

pub fn delete_app_setting(key: &str) {
    if let Ok(conn) = open_db() {
        let _ = conn.execute("DELETE FROM app_settings WHERE key = ?1", params![key]);
    }
}

// --- Persistent Non-Secret Unconfirmed V2 Write Markers (S05) ---

pub const UNCONFIRMED_V2_WRITES_KEY: &str = "unconfirmed_v2_writes";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnconfirmedWriteMarker {
    pub id: String,
    pub account_id: String,
    pub op_kind: String,
    pub target_id: Option<String>,
    pub created_at: i64,
}

fn load_all_unconfirmed_writes() -> Vec<UnconfirmedWriteMarker> {
    get_app_setting(UNCONFIRMED_V2_WRITES_KEY)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn record_unconfirmed_write(marker: UnconfirmedWriteMarker) -> std::io::Result<()> {
    let mut list = load_all_unconfirmed_writes();
    list.push(marker);
    if list.len() > 200 {
        let drop_n = list.len() - 200;
        list.drain(0..drop_n);
    }
    let json = serde_json::to_string(&list).map_err(std::io::Error::other)?;
    set_app_setting(UNCONFIRMED_V2_WRITES_KEY, &json)
}

pub fn list_unconfirmed_writes(account_id: &str) -> Vec<UnconfirmedWriteMarker> {
    if account_id.is_empty() {
        return Vec::new();
    }
    load_all_unconfirmed_writes()
        .into_iter()
        .filter(|m| m.account_id == account_id)
        .collect()
}

pub fn clear_unconfirmed_writes(account_id: &str) -> std::io::Result<()> {
    let remaining: Vec<UnconfirmedWriteMarker> = load_all_unconfirmed_writes()
        .into_iter()
        .filter(|m| m.account_id != account_id)
        .collect();
    let json = serde_json::to_string(&remaining).map_err(std::io::Error::other)?;
    set_app_setting(UNCONFIRMED_V2_WRITES_KEY, &json)
}

pub fn remove_unconfirmed_write(marker_id: &str) -> std::io::Result<()> {
    let remaining: Vec<UnconfirmedWriteMarker> = load_all_unconfirmed_writes()
        .into_iter()
        .filter(|m| m.id != marker_id)
        .collect();
    let json = serde_json::to_string(&remaining).map_err(std::io::Error::other)?;
    set_app_setting(UNCONFIRMED_V2_WRITES_KEY, &json)
}

// --- Hardware Biometric & PIN Key Wrapping (V1 64-byte UserKey & V2 COSE Key) ---

pub fn wrap_bytes_for_biometric(raw: &[u8]) -> String {
    let mut b64 = B64.encode(raw);
    let wrapped = protect_local_secret(&b64);
    b64.zeroize();
    wrapped
}

pub fn unwrap_bytes_for_biometric(wrapped: &str) -> Option<Vec<u8>> {
    let mut b64 = unprotect_local_secret(wrapped);
    let bytes = B64.decode(b64.trim()).ok();
    b64.zeroize();
    bytes
}

pub fn wrap_user_key_for_biometric(user_key: &SymmetricKey) -> String {
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&user_key.enc_key);
    raw[32..].copy_from_slice(&user_key.mac_key);
    let wrapped = wrap_bytes_for_biometric(&raw);
    raw.zeroize();
    wrapped
}

pub fn unwrap_user_key_for_biometric(wrapped: &str) -> Option<SymmetricKey> {
    let mut bytes = unwrap_bytes_for_biometric(wrapped)?;
    let key = SymmetricKey::from_bytes(&bytes).ok();
    bytes.zeroize();
    key
}

fn pin_kdf_config() -> KdfConfig {
    KdfConfig {
        kdf: 1, // Argon2id
        kdf_iterations: 3,
        kdf_memory: Some(32),
        kdf_parallelism: Some(2),
    }
}

pub fn wrap_bytes_with_pin(raw: &[u8], pin: &str) -> Result<(String, String), String> {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let salt_b64 = B64.encode(salt);
    let mk = make_master_key(pin, &salt_b64, &pin_kdf_config()).map_err(|e| e.to_string())?;
    let wrapping_key = stretch_master_key(&mk);
    let enc = encrypt_bytes(raw, &wrapping_key).map_err(|e| e.to_string())?;
    Ok((enc, salt_b64))
}

pub fn unwrap_bytes_with_pin(wrapped: &str, salt_b64: &str, pin: &str) -> Result<Vec<u8>, String> {
    let mk = make_master_key(pin, salt_b64, &pin_kdf_config()).map_err(|e| e.to_string())?;
    let wrapping_key = stretch_master_key(&mk);
    decrypt_bytes(wrapped, &wrapping_key).map_err(|_| "PIN 码错误".to_string())
}

pub fn wrap_user_key_with_pin(user_key: &SymmetricKey, pin: &str) -> Result<(String, String), String> {
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&user_key.enc_key);
    raw[32..].copy_from_slice(&user_key.mac_key);
    let res = wrap_bytes_with_pin(&raw, pin);
    raw.zeroize();
    res
}

pub fn unwrap_user_key_with_pin(wrapped: &str, salt_b64: &str, pin: &str) -> Result<SymmetricKey, String> {
    let mut raw = unwrap_bytes_with_pin(wrapped, salt_b64, pin)?;
    let key = SymmetricKey::from_bytes(&raw).map_err(|e| e.to_string())?;
    raw.zeroize();
    Ok(key)
}

impl From<StoredAccountRecord> for EncryptedDiskState {
    fn from(r: StoredAccountRecord) -> Self {
        Self {
            account: r.account,
            protected_user_key: r.protected_user_key,
            tokens: r.tokens,
            encrypted_sync: r.encrypted_sync,
        }
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    #[test]
    fn schema_migration_is_idempotent_and_backfills_legacy_unconfirmed_creates() {
        let conn = Connection::open_in_memory().unwrap();
        // Simulate pre-1.3.3 schema without `unconfirmed`, `state_version`, `local_version`
        conn.execute_batch(
            "CREATE TABLE pending_ops (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 account_id TEXT NOT NULL,
                 op_type TEXT NOT NULL,
                 target_id TEXT,
                 payload_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 last_error TEXT
             );
             CREATE TABLE account_cipher_deltas (
                 account_id TEXT NOT NULL,
                 cipher_id TEXT NOT NULL,
                 cipher_json TEXT,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (account_id, cipher_id)
             );
             INSERT INTO pending_ops (account_id, op_type, target_id, payload_json, created_at, attempts, last_error)
             VALUES
                 ('acc1', 'create_cipher', 'tmp-1', '{}', 100, 1, NULL),
                 ('acc1', 'create_folder', 'tmp-2', '{}', 101, 1, 'UNCONFIRMED_CREATE:timeout'),
                 ('acc1', 'create_cipher', 'tmp-3', '{}', 102, 1, 'HTTP 400 Bad Request'),
                 ('acc1', 'create_cipher', 'tmp-4', '{}', 103, 0, NULL),
                 ('acc1', 'update_cipher', 'id-5', '{}', 104, 1, NULL);",
        )
        .unwrap();

        ensure_schema_migrations(&conn).unwrap();
        // Second call must be completely idempotent
        ensure_schema_migrations(&conn).unwrap();

        assert!(table_has_column(&conn, "pending_ops", "unconfirmed").unwrap());
        assert!(table_has_column(&conn, "pending_ops", "state_version").unwrap());
        assert!(table_has_column(&conn, "account_cipher_deltas", "local_version").unwrap());

        let mut stmt = conn
            .prepare("SELECT target_id, unconfirmed, state_version FROM pending_ops ORDER BY seq ASC")
            .unwrap();
        let rows: Vec<(String, i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            rows,
            vec![
                ("tmp-1".into(), 1, 1),
                ("tmp-2".into(), 1, 1),
                ("tmp-3".into(), 0, 1),
                ("tmp-4".into(), 0, 1),
                ("id-5".into(), 0, 1),
            ]
        );
    }

    #[test]
    fn biometric_and_pin_byte_wrappers_support_v1_and_v2_payloads() {
        // V1 64-byte SymmetricKey backward compatibility
        let v1_key = SymmetricKey::from_bytes(&[0x42u8; 64]).unwrap();
        let (v1_pin_wrapped, v1_salt) = wrap_user_key_with_pin(&v1_key, "2468").unwrap();
        let v1_unwrapped = unwrap_user_key_with_pin(&v1_pin_wrapped, &v1_salt, "2468").unwrap();
        assert_eq!(v1_unwrapped.enc_key, v1_key.enc_key);
        assert_eq!(v1_unwrapped.mac_key, v1_key.mac_key);
        assert!(unwrap_bytes_with_pin(&v1_pin_wrapped, &v1_salt, "9999").is_err());

        // V2 arbitrary COSE payload with AWV2: prefix
        let mut v2_payload = b"AWV2:".to_vec();
        v2_payload.extend(0u8..66u8);
        let (v2_pin_wrapped, v2_salt) = wrap_bytes_with_pin(&v2_payload, "13579").unwrap();
        let v2_unwrapped = unwrap_bytes_with_pin(&v2_pin_wrapped, &v2_salt, "13579").unwrap();
        assert_eq!(v2_unwrapped, v2_payload);

        let bio_wrapped = wrap_bytes_for_biometric(&v2_payload);
        let bio_unwrapped = unwrap_bytes_for_biometric(&bio_wrapped).unwrap();
        assert_eq!(bio_unwrapped, v2_payload);
    }
}
