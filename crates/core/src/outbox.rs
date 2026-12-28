//! Transactions for the encrypted local snapshot and its ordered write queue.
use crate::db::{PendingOpRecord, StoredAccountRecord, open_db};
use crate::types::SyncResponse;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Error, Result};

pub const UNCONFIRMED_CREATE_PREFIX: &str = "UNCONFIRMED_CREATE:";
pub const UNCONFIRMED_CREATE_DISPATCHED_MSG: &str =
    "UNCONFIRMED_CREATE:Create request dispatched; outcome unconfirmed";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnconfirmedPendingOp {
    pub seq: i64,
    pub op_type: String,
    pub target_id: Option<String>,
    pub item_name: Option<String>,
    pub dependent_edit_count: usize,
    pub created_at: i64,
    pub attempts: i64,
    pub last_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteCreateCandidate {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub exact_match: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnconfirmedCreateCheckResult {
    pub seq: i64,
    pub attempts: i64,
    pub op_type: String,
    pub target_id: String,
    pub local_name: String,
    pub dependent_edit_count: usize,
    pub status: String, // "not_found" | "matched" | "ambiguous"
    pub candidates: Vec<RemoteCreateCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUnconfirmedOp {
    pub op_type: String,
    pub target_id: Option<String>,
    pub discarded: bool,
    pub remapped_to: Option<String>,
}

pub fn is_create_op(op_type: &str) -> bool {
    matches!(
        op_type,
        "create_cipher" | "create_org_cipher" | "create_folder"
    )
}

pub fn is_unconfirmed_create(op: &PendingOpRecord) -> bool {
    is_create_op(&op.op_type)
        && op.attempts > 0
        && op
            .last_error
            .as_deref()
            .is_none_or(|e| e.starts_with(UNCONFIRMED_CREATE_PREFIX))
}

pub fn has_unconfirmed_creates(account_id: &str) -> bool {
    if account_id.is_empty() {
        return false;
    }
    let Ok(db) = open_db() else {
        return false;
    };
    db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pending_ops
            WHERE account_id=?1
              AND op_type IN ('create_cipher', 'create_org_cipher', 'create_folder')
              AND attempts > 0
              AND (last_error IS NULL OR last_error LIKE 'UNCONFIRMED_CREATE:%')
        )",
        params![account_id],
        |r| r.get::<_, bool>(0),
    )
    .unwrap_or(false)
}

pub fn get_pending_op(account_id: &str, seq: i64) -> Result<Option<PendingOpRecord>> {
    if account_id.is_empty() {
        return Ok(None);
    }
    let db = open_db().map_err(Error::other)?;
    db.query_row(
        "SELECT seq, account_id, op_type, target_id, payload_json, created_at, attempts, last_error
         FROM pending_ops WHERE account_id=?1 AND seq=?2",
        params![account_id, seq],
        |r| {
            Ok(PendingOpRecord {
                seq: r.get(0)?,
                account_id: r.get(1)?,
                op_type: r.get(2)?,
                target_id: r.get(3)?,
                payload_json: r.get(4)?,
                created_at: r.get(5)?,
                attempts: r.get(6)?,
                last_error: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(Error::other)
}

pub fn count_dependent_ops(account_id: &str, seq: i64, target_id: &str) -> Result<usize> {
    if account_id.is_empty() || target_id.is_empty() {
        return Ok(0);
    }
    let db = open_db().map_err(Error::other)?;
    count_dependent_ops_conn(&db, account_id, seq, target_id)
}

fn count_dependent_ops_conn(
    conn: &Connection,
    account_id: &str,
    seq: i64,
    target_id: &str,
) -> Result<usize> {
    if target_id.is_empty() {
        return Ok(0);
    }
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pending_ops
             WHERE account_id=?1 AND seq != ?2
               AND (target_id = ?3 OR instr(payload_json, ?3) > 0)",
            params![account_id, seq, target_id],
            |r| r.get(0),
        )
        .map_err(Error::other)?;
    Ok(n.max(0) as usize)
}

pub fn list_unconfirmed_creates(account_id: &str) -> Result<Vec<UnconfirmedPendingOp>> {
    if account_id.is_empty() {
        return Ok(Vec::new());
    }
    let db = open_db().map_err(Error::other)?;
    let mut stmt = db
        .prepare(
            "SELECT seq, op_type, target_id, created_at, attempts, last_error
             FROM pending_ops
             WHERE account_id=?1
               AND op_type IN ('create_cipher', 'create_org_cipher', 'create_folder')
               AND attempts > 0
               AND (last_error IS NULL OR last_error LIKE 'UNCONFIRMED_CREATE:%')
             ORDER BY seq ASC",
        )
        .map_err(Error::other)?;
    let rows: Vec<(i64, String, Option<String>, i64, i64, Option<String>)> = stmt
        .query_map(params![account_id], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .map_err(Error::other)?
        .collect::<std::result::Result<_, _>>()
        .map_err(Error::other)?;
    drop(stmt);

    let mut out = Vec::with_capacity(rows.len());
    for (seq, op_type, target_id, created_at, attempts, last_error) in rows {
        if !is_create_op(&op_type) {
            continue;
        }
        let dependent_edit_count = match target_id.as_deref() {
            Some(tid) if !tid.is_empty() => {
                count_dependent_ops_conn(&db, account_id, seq, tid)?
            }
            _ => 0,
        };
        out.push(UnconfirmedPendingOp {
            seq,
            op_type,
            target_id,
            item_name: None,
            dependent_edit_count,
            created_at,
            attempts,
            last_error: last_error.unwrap_or_else(|| UNCONFIRMED_CREATE_DISPATCHED_MSG.to_owned()),
        });
    }
    Ok(out)
}

/// Inspect any existing `"update_cipher"` row(s) in `pending_ops` for `(account_id, target_id)`
/// (ordered by `seq ASC`) and extract the earliest `"lastKnownRevisionDate"` string from its
/// `payload_json`. Preserves the true server baseline revision across consecutive offline edits.
pub fn pending_server_revision(account_id: &str, target_id: &str) -> Result<Option<String>> {
    if account_id.is_empty() || target_id.is_empty() {
        return Ok(None);
    }
    let db = open_db().map_err(Error::other)?;
    let mut stmt = db
        .prepare(
            "SELECT payload_json FROM pending_ops
             WHERE account_id=?1 AND target_id=?2 AND op_type='update_cipher'
             ORDER BY seq ASC",
        )
        .map_err(Error::other)?;
    let rows = stmt
        .query_map(params![account_id, target_id], |r| r.get::<_, String>(0))
        .map_err(Error::other)?;
    for row in rows {
        let raw = row.map_err(Error::other)?;
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(rev) = val
                .get("lastKnownRevisionDate")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Ok(Some(rev.to_owned()));
            }
        }
    }
    Ok(None)
}

pub fn resolve_unconfirmed_op(account_id: &str, seq: i64, discard: bool) -> Result<()> {
    resolve_unconfirmed_op_with_remap(account_id, seq, discard, None, None, None).map(|_| ())
}

pub fn resolve_unconfirmed_op_with_remap(
    account_id: &str,
    seq: i64,
    discard: bool,
    matched_remote_id: Option<&str>,
    matched_remote_revision: Option<&str>,
    expected_attempts: Option<i64>,
) -> Result<ResolvedUnconfirmedOp> {
    let mut db = open_db().map_err(Error::other)?;
    let tx = db.transaction().map_err(Error::other)?;
    let row: Option<(String, Option<String>, i64, Option<String>)> = tx
        .query_row(
            "SELECT op_type, target_id, attempts, last_error FROM pending_ops WHERE account_id=?1 AND seq=?2",
            params![account_id, seq],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(Error::other)?;
    let Some((op_type, target_id, attempts, last_error)) = row else {
        return Err(Error::other(
            "Stale decision: operation is no longer awaiting confirmation",
        ));
    };
    let still_unconfirmed = is_create_op(&op_type)
        && attempts > 0
        && last_error
            .as_deref()
            .is_none_or(|e| e.starts_with(UNCONFIRMED_CREATE_PREFIX));
    if !still_unconfirmed {
        return Err(Error::other(
            "Stale decision: operation is no longer awaiting confirmation",
        ));
    }
    if let Some(exp) = expected_attempts {
        if attempts != exp {
            return Err(Error::other(
                "Stale decision: operation state changed; please refresh",
            ));
        }
    }

    if !discard {
        tx.execute(
            "UPDATE pending_ops SET attempts=0, last_error=NULL WHERE account_id=?1 AND seq=?2",
            params![account_id, seq],
        )
        .map_err(Error::other)?;
        tx.commit().map_err(Error::other)?;
        return Ok(ResolvedUnconfirmedOp {
            op_type,
            target_id,
            discarded: false,
            remapped_to: None,
        });
    }

    tx.execute(
        "DELETE FROM pending_ops WHERE account_id=?1 AND seq=?2",
        params![account_id, seq],
    )
    .map_err(Error::other)?;

    let matched = matched_remote_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let matched_rev = matched_remote_revision
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(temp_id) = target_id.as_deref().filter(|s| !s.is_empty()) {
        if let Some(real_id) = matched.as_deref() {
            remap(&tx, account_id, temp_id, real_id)?;
            if op_type == "create_folder" {
                update_snapshot_folder_tx(&tx, account_id, temp_id, Some(real_id))?;
            } else {
                let old_in_snapshot: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM accounts, json_each(accounts.sync_json, '$.ciphers')
                         WHERE accounts.id=?1 AND json_extract(value, '$.id')=?2)",
                        params![account_id, temp_id],
                        |r| r.get(0),
                    )
                    .map_err(Error::other)?;
                if old_in_snapshot {
                    let has_new_delta: bool = tx
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM account_cipher_deltas WHERE account_id=?1 AND cipher_id=?2)",
                            params![account_id, real_id],
                            |r| r.get(0),
                        )
                        .map_err(Error::other)?;
                    if !has_new_delta {
                        let snap_cipher: Option<String> = tx
                            .query_row(
                                "SELECT value FROM accounts, json_each(accounts.sync_json, '$.ciphers')
                                 WHERE accounts.id=?1 AND json_extract(value, '$.id')=?2 LIMIT 1",
                                params![account_id, temp_id],
                                |r| r.get(0),
                            )
                            .optional()
                            .map_err(Error::other)?;
                        if let Some(raw) = snap_cipher {
                            if let Ok(mut body) = serde_json::from_str::<Value>(&raw) {
                                body["id"] = Value::from(real_id);
                                tx.execute(
                                    "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
                                     VALUES (?1, ?2, ?3, ?4)",
                                    params![account_id, real_id, body.to_string(), Utc::now().timestamp()],
                                )
                                .map_err(Error::other)?;
                            }
                        }
                    }
                    tx.execute(
                        "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
                         VALUES (?1, ?2, NULL, ?3)
                         ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                             cipher_json = NULL,
                             updated_at = excluded.updated_at",
                        params![account_id, temp_id, Utc::now().timestamp()],
                    )
                    .map_err(Error::other)?;
                }
                if let Some(rev) = matched_rev.as_deref() {
                    propagate_server_revision_tx(&tx, account_id, real_id, rev)?;
                }
            }
        } else {
            // Discard unpublished temp ID and clean up dependent pending ops & local delta entries.
            tx.execute(
                "DELETE FROM pending_ops WHERE account_id=?1 AND target_id=?2",
                params![account_id, temp_id],
            )
            .map_err(Error::other)?;

            let mut stmt = tx
                .prepare(
                    "SELECT seq, payload_json FROM pending_ops
                     WHERE account_id=?1 AND instr(payload_json, ?2) > 0",
                )
                .map_err(Error::other)?;
            let refs: Vec<(i64, String)> = stmt
                .query_map(params![account_id, temp_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(Error::other)?
                .collect::<std::result::Result<_, _>>()
                .map_err(Error::other)?;
            drop(stmt);

            for (dep_seq, raw) in refs {
                if let Ok(mut body) = serde_json::from_str::<Value>(&raw) {
                    let mut delete_dep = false;
                    let mut changed = false;
                    for path in ["/folderId", "/cipher/folderId"] {
                        if let Some(v) = body.pointer_mut(path) {
                            if v.as_str() == Some(temp_id) {
                                *v = Value::Null;
                                changed = true;
                            }
                        }
                    }
                    if let Some(ids) = body.get_mut("ids").and_then(Value::as_array_mut) {
                        let before = ids.len();
                        ids.retain(|v| v.as_str() != Some(temp_id));
                        if ids.len() != before {
                            changed = true;
                            if ids.is_empty() {
                                delete_dep = true;
                            }
                        }
                    }
                    if delete_dep {
                        tx.execute(
                            "DELETE FROM pending_ops WHERE account_id=?1 AND seq=?2",
                            params![account_id, dep_seq],
                        )
                        .map_err(Error::other)?;
                    } else if changed {
                        tx.execute(
                            "UPDATE pending_ops SET payload_json=?1 WHERE seq=?2",
                            params![body.to_string(), dep_seq],
                        )
                        .map_err(Error::other)?;
                    }
                }
            }

            if op_type == "create_folder" {
                update_snapshot_folder_tx(&tx, account_id, temp_id, None)?;
                let mut stmt = tx
                    .prepare(
                        "SELECT cipher_id, cipher_json FROM account_cipher_deltas
                         WHERE account_id=?1 AND cipher_json IS NOT NULL AND instr(cipher_json, ?2) > 0",
                    )
                    .map_err(Error::other)?;
                let folder_rows: Vec<(String, String)> = stmt
                    .query_map(params![account_id, temp_id], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(Error::other)?
                    .collect::<std::result::Result<_, _>>()
                    .map_err(Error::other)?;
                drop(stmt);
                for (cid, raw) in folder_rows {
                    if let Ok(mut body) = serde_json::from_str::<Value>(&raw) {
                        if body.get("folderId").and_then(Value::as_str) == Some(temp_id) {
                            body["folderId"] = Value::Null;
                            tx.execute(
                                "UPDATE account_cipher_deltas SET cipher_json=?1, updated_at=?2
                                 WHERE account_id=?3 AND cipher_id=?4",
                                params![body.to_string(), Utc::now().timestamp(), account_id, cid],
                            )
                            .map_err(Error::other)?;
                        }
                    }
                }
            } else {
                let old_in_snapshot: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM accounts, json_each(accounts.sync_json, '$.ciphers')
                         WHERE accounts.id=?1 AND json_extract(value, '$.id')=?2)",
                        params![account_id, temp_id],
                        |r| r.get(0),
                    )
                    .map_err(Error::other)?;
                if old_in_snapshot {
                    tx.execute(
                        "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
                         VALUES (?1, ?2, NULL, ?3)
                         ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                             cipher_json = NULL,
                             updated_at = excluded.updated_at",
                        params![account_id, temp_id, Utc::now().timestamp()],
                    )
                    .map_err(Error::other)?;
                } else {
                    tx.execute(
                        "DELETE FROM account_cipher_deltas WHERE account_id=?1 AND cipher_id=?2",
                        params![account_id, temp_id],
                    )
                    .map_err(Error::other)?;
                }
            }
        }
    }

    tx.commit().map_err(Error::other)?;
    Ok(ResolvedUnconfirmedOp {
        op_type,
        target_id,
        discarded: true,
        remapped_to: matched,
    })
}

fn update_snapshot_folder_tx(
    tx: &Connection,
    account_id: &str,
    temp_id: &str,
    real_id: Option<&str>,
) -> Result<()> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT sync_json FROM accounts WHERE id=?1",
            params![account_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Error::other)?;
    let Some(raw) = raw else {
        return Ok(());
    };
    let mut sync: SyncResponse = serde_json::from_str(&raw)?;
    let mut changed = false;
    match real_id {
        Some(new_id) => {
            for f in &mut sync.folders {
                if f.id == temp_id {
                    f.id = new_id.to_owned();
                    changed = true;
                }
            }
            for c in &mut sync.ciphers {
                if c.folder_id.as_deref() == Some(temp_id) {
                    c.folder_id = Some(new_id.to_owned());
                    changed = true;
                }
            }
        }
        None => {
            let before = sync.folders.len();
            sync.folders.retain(|f| f.id != temp_id);
            if sync.folders.len() != before {
                changed = true;
            }
            for c in &mut sync.ciphers {
                if c.folder_id.as_deref() == Some(temp_id) {
                    c.folder_id = None;
                    changed = true;
                }
            }
        }
    }
    if changed {
        let updated = serde_json::to_string(&sync)?;
        tx.execute(
            "UPDATE accounts SET sync_json=?1, updated_at=?2 WHERE id=?3",
            params![updated, Utc::now().timestamp(), account_id],
        )
        .map_err(Error::other)?;
    }
    Ok(())
}

fn write_snapshot(tx: &Connection, id: &str, sync: &SyncResponse) -> Result<()> {
    let data = serde_json::to_string(sync)?;
    let n = tx
        .execute(
            "UPDATE accounts SET sync_json=?1, updated_at=?2 WHERE id=?3",
            params![data, Utc::now().timestamp(), id],
        )
        .map_err(Error::other)?;
    if n != 1 {
        return Err(Error::other("Account no longer exists"));
    }
    tx.execute(
        "DELETE FROM account_cipher_deltas WHERE account_id=?1",
        params![id],
    )
    .map_err(Error::other)?;
    Ok(())
}

/// Atomically persist a single cipher upsert (`Some`) or permanent-delete tombstone (`None`)
/// into `account_cipher_deltas` and enqueue/coalesce the pending outbox op in ONE SQLite
/// transaction without rewriting the full `accounts.sync_json` snapshot.
pub fn commit_cipher_delta(
    account_id: &str,
    cipher_id: &str,
    cipher: Option<&crate::types::RawCipher>,
    op_kind: &str,
    target: Option<&str>,
    payload: &str,
) -> Result<()> {
    let cipher_json = cipher.map(serde_json::to_string).transpose()?;
    let now = Utc::now().timestamp();
    let mut db = open_db().map_err(Error::other)?;
    let tx = db.transaction().map_err(Error::other)?;
    let is_demo: Option<i64> = tx
        .query_row(
            "SELECT is_demo FROM accounts WHERE id=?1",
            params![account_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Error::other)?;
    let Some(is_demo) = is_demo else {
        return Err(Error::other("Account no longer exists"));
    };
    tx.execute(
        "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(account_id, cipher_id) DO UPDATE SET
             cipher_json = excluded.cipher_json,
             updated_at = excluded.updated_at",
        params![account_id, cipher_id, cipher_json, now],
    )
    .map_err(Error::other)?;
    if is_demo == 0 {
        enqueue(&tx, account_id, op_kind, target, payload).map_err(Error::other)?;
    }
    tx.commit().map_err(Error::other)?;
    Ok(())
}

// Persist only the changed cipher delta on the hot save path without rewriting `accounts.sync_json`.
pub fn save_cipher(
    rec: &mut StoredAccountRecord,
    raw: crate::types::RawCipher,
    kind: &str,
    payload: &str,
) -> Result<()> {
    let id = raw.id.clone();
    commit_cipher_delta(&rec.id, &id, Some(&raw), kind, Some(&id), payload)?;
    let rows = &mut rec.encrypted_sync.ciphers;
    if let Some(index) = rows.iter().position(|c| c.id == id) {
        rows[index] = raw;
    } else {
        rows.push(raw);
    }
    Ok(())
}

pub fn commit(
    rec: &mut StoredAccountRecord,
    sync: SyncResponse,
    kind: &str,
    target: Option<&str>,
    payload: &str,
) -> Result<()> {
    write_change(rec, &sync, kind, target, payload)?;
    rec.encrypted_sync = sync;
    Ok(())
}

fn write_change(
    rec: &StoredAccountRecord,
    sync: &SyncResponse,
    kind: &str,
    target: Option<&str>,
    payload: &str,
) -> Result<()> {
    let mut db = open_db().map_err(Error::other)?;
    let tx = db.transaction().map_err(Error::other)?;
    write_snapshot(&tx, &rec.id, sync)?;
    if !rec.account.is_demo {
        enqueue(&tx, &rec.id, kind, target, payload).map_err(Error::other)?;
    }
    tx.commit().map_err(Error::other)?;
    Ok(())
}

fn merge_cipher_update_payload(prev_op: &str, prev_payload: &str, new_payload: &str) -> String {
    let Ok(mut new_val) = serde_json::from_str::<Value>(new_payload) else {
        return new_payload.to_owned();
    };
    if prev_op == "create_cipher" {
        if let Some(obj) = new_val.as_object_mut() {
            obj.remove("lastKnownRevisionDate");
        }
        return new_val.to_string();
    }
    if let Ok(prev_val) = serde_json::from_str::<Value>(prev_payload) {
        if let Some(prev_rev) = prev_val
            .get("lastKnownRevisionDate")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            new_val["lastKnownRevisionDate"] = Value::String(prev_rev.to_owned());
        }
    }
    new_val.to_string()
}

// Only compact adjacent writes. A move, share or a folder creation between two
// edits can introduce dependencies that must keep their position in the FIFO.
fn enqueue(
    tx: &Connection,
    id: &str,
    kind: &str,
    target: Option<&str>,
    payload: &str,
) -> rusqlite::Result<()> {
    if let Some(key) = target {
        let last = tx.query_row(
            "SELECT seq,op_type,target_id,attempts,payload_json FROM pending_ops WHERE account_id=?1 ORDER BY seq DESC LIMIT 1",
            [id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?;
        if let Some((seq, prev, Some(old), 0, prev_payload)) = last {
            if old == key {
                match (prev.as_str(), kind) {
                    ("create_cipher" | "update_cipher", "update_cipher") => {
                        let merged = merge_cipher_update_payload(prev.as_str(), &prev_payload, payload);
                        tx.execute(
                            "UPDATE pending_ops SET payload_json=?1 WHERE seq=?2",
                            params![merged, seq],
                        )?;
                        return Ok(());
                    }
                    ("create_folder" | "rename_folder", "rename_folder") => {
                        tx.execute(
                            "UPDATE pending_ops SET payload_json=?1 WHERE seq=?2",
                            params![payload, seq],
                        )?;
                        return Ok(());
                    }
                    ("create_cipher", "permanent_delete_cipher")
                    | ("soft_delete_cipher", "restore_cipher") => {
                        tx.execute("DELETE FROM pending_ops WHERE seq=?1", [seq])?;
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }
    tx.execute("INSERT INTO pending_ops(account_id,op_type,target_id,payload_json,created_at) VALUES(?1,?2,?3,?4,?5)",params![id,kind,target,payload,Utc::now().timestamp()])?;
    Ok(())
}

pub fn next(id: &str) -> Result<Option<PendingOpRecord>> {
    let db = open_db().map_err(Error::other)?;
    db.query_row(
        "SELECT seq,op_type,target_id,payload_json,created_at,attempts,last_error
        FROM pending_ops WHERE account_id=?1 ORDER BY seq LIMIT 1",
        [id],
        |r| {
            Ok(PendingOpRecord {
                seq: r.get(0)?,
                account_id: id.to_owned(),
                op_type: r.get(1)?,
                target_id: r.get(2)?,
                payload_json: r.get(3)?,
                created_at: r.get(4)?,
                attempts: r.get(5)?,
                last_error: r.get(6)?,
            })
        },
    )
    .optional()
    .map_err(Error::other)
}

// Freeze the payload before releasing the vault mutex for a request. Later
// edits must queue behind this operation instead of replacing its payload.
// For create operations, durably record the UNCONFIRMED_CREATE marker BEFORE
// any network request is sent so a crash mid-flight never blindly re-POSTs (B04).
pub fn claim(op: &PendingOpRecord) -> Result<()> {
    let db = open_db().map_err(Error::other)?;
    let changed = if is_create_op(&op.op_type) {
        db.execute(
            "UPDATE pending_ops SET attempts=attempts+1, last_error=?4 WHERE seq=?1 AND attempts=?2 AND payload_json=?3",
            params![op.seq, op.attempts, op.payload_json, UNCONFIRMED_CREATE_DISPATCHED_MSG],
        )
        .map_err(Error::other)?
    } else {
        db.execute(
            "UPDATE pending_ops SET attempts=attempts+1 WHERE seq=?1 AND attempts=?2 AND payload_json=?3",
            params![op.seq, op.attempts, op.payload_json],
        )
        .map_err(Error::other)?
    };
    if changed != 1 {
        return Err(Error::other("Pending operation changed"));
    }
    Ok(())
}

fn remap(tx: &Connection, account: &str, old: &str, new: &str) -> Result<()> {
    // Legacy queues can contain several creates for a single temporary ID.
    tx.execute(
        "UPDATE pending_ops SET target_id=?3,
        op_type=CASE op_type WHEN 'create_cipher' THEN 'update_cipher' ELSE op_type END
        WHERE account_id=?1 AND target_id=?2",
        params![account, old, new],
    )
    .map_err(Error::other)?;
    let mut stmt=tx.prepare("SELECT seq,payload_json FROM pending_ops WHERE account_id=?1 AND instr(payload_json,?2)>0").map_err(Error::other)?;
    let rows = stmt
        .query_map(params![account, old], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(Error::other)?;
    for row in rows {
        let (seq, raw) = row.map_err(Error::other)?;
        let mut body: Value = serde_json::from_str(&raw)?;
        for path in ["/folderId", "/cipher/folderId"] {
            if let Some(v) = body.pointer_mut(path) {
                if v.as_str() == Some(old) {
                    *v = Value::from(new);
                }
            }
        }
        if let Some(ids) = body.get_mut("ids").and_then(Value::as_array_mut) {
            for v in ids {
                if v.as_str() == Some(old) {
                    *v = Value::from(new);
                }
            }
        }
        tx.execute(
            "UPDATE pending_ops SET payload_json=?1 WHERE seq=?2",
            params![body.to_string(), seq],
        )
        .map_err(Error::other)?;
    }
    remap_cipher_deltas(tx, account, old, new)?;
    Ok(())
}

fn remap_cipher_deltas(tx: &Connection, account: &str, old: &str, new: &str) -> Result<()> {
    let existing: Option<Option<String>> = tx
        .query_row(
            "SELECT cipher_json FROM account_cipher_deltas WHERE account_id=?1 AND cipher_id=?2",
            params![account, old],
            |r| r.get(0),
        )
        .optional()
        .map_err(Error::other)?;
    if let Some(cipher_json) = existing {
        let updated_json = match cipher_json {
            Some(raw) => {
                let mut body: Value = serde_json::from_str(&raw)?;
                body["id"] = Value::from(new);
                Some(body.to_string())
            }
            None => None,
        };
        tx.execute(
            "DELETE FROM account_cipher_deltas WHERE account_id=?1 AND cipher_id=?2",
            params![account, old],
        )
        .map_err(Error::other)?;
        tx.execute(
            "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                 cipher_json = excluded.cipher_json,
                 updated_at = excluded.updated_at",
            params![account, new, updated_json, Utc::now().timestamp()],
        )
        .map_err(Error::other)?;
    }
    let mut stmt = tx
        .prepare(
            "SELECT cipher_id, cipher_json FROM account_cipher_deltas
             WHERE account_id=?1 AND cipher_json IS NOT NULL AND instr(cipher_json, ?2) > 0",
        )
        .map_err(Error::other)?;
    let folder_rows: Vec<(String, String)> = stmt
        .query_map(params![account, old], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(Error::other)?
        .collect::<std::result::Result<_, _>>()
        .map_err(Error::other)?;
    drop(stmt);
    for (cid, raw) in folder_rows {
        let mut body: Value = serde_json::from_str(&raw)?;
        if body.get("folderId").and_then(Value::as_str) == Some(old) {
            body["folderId"] = Value::from(new);
            tx.execute(
                "UPDATE account_cipher_deltas SET cipher_json=?1, updated_at=?2
                 WHERE account_id=?3 AND cipher_id=?4",
                params![body.to_string(), Utc::now().timestamp(), account, cid],
            )
            .map_err(Error::other)?;
        }
    }
    Ok(())
}

fn propagate_server_revision_tx(
    tx: &Connection,
    account_id: &str,
    cipher_id: &str,
    server_revision: &str,
) -> Result<()> {
    let rev = server_revision.trim();
    if rev.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare(
            "SELECT seq, payload_json FROM pending_ops
             WHERE account_id=?1 AND target_id=?2 AND op_type='update_cipher'
             ORDER BY seq ASC",
        )
        .map_err(Error::other)?;
    let rows: Vec<(i64, String)> = stmt
        .query_map(params![account_id, cipher_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(Error::other)?
        .collect::<std::result::Result<_, _>>()
        .map_err(Error::other)?;
    drop(stmt);

    for (seq, raw) in rows {
        if let Ok(mut body) = serde_json::from_str::<Value>(&raw) {
            body["lastKnownRevisionDate"] = Value::String(rev.to_owned());
            tx.execute(
                "UPDATE pending_ops SET payload_json=?1 WHERE seq=?2",
                params![body.to_string(), seq],
            )
            .map_err(Error::other)?;
        }
    }

    let delta_json: Option<Option<String>> = tx
        .query_row(
            "SELECT cipher_json FROM account_cipher_deltas WHERE account_id=?1 AND cipher_id=?2",
            params![account_id, cipher_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Error::other)?;
    if let Some(Some(raw)) = delta_json {
        if let Ok(mut body) = serde_json::from_str::<Value>(&raw) {
            body["revisionDate"] = Value::String(rev.to_owned());
            tx.execute(
                "UPDATE account_cipher_deltas SET cipher_json=?1, updated_at=?2
                 WHERE account_id=?3 AND cipher_id=?4",
                params![body.to_string(), Utc::now().timestamp(), account_id, cipher_id],
            )
            .map_err(Error::other)?;
        }
    }
    Ok(())
}

/// Acknowledge a completed `create_cipher` / `create_org_cipher` operation and atomically remap
/// `old -> new` in `pending_ops` and `account_cipher_deltas` without rewriting `accounts.sync_json`,
/// propagating any server-confirmed `revision_date` to subsequent queued updates and deltas.
pub fn acknowledge_cipher_remap(
    op: &PendingOpRecord,
    old: &str,
    new: &str,
    remapped_cipher: Option<&crate::types::RawCipher>,
    server_revision: Option<&str>,
) -> Result<()> {
    let mut db = open_db().map_err(Error::other)?;
    let tx = db.transaction().map_err(Error::other)?;
    let n = tx
        .execute(
            "DELETE FROM pending_ops WHERE account_id=?1 AND seq=?2",
            params![op.account_id, op.seq],
        )
        .map_err(Error::other)?;
    if n != 1 {
        return Err(Error::other("Queue changed during sync"));
    }
    remap(&tx, &op.account_id, old, new)?;
    let old_in_snapshot: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts, json_each(accounts.sync_json, '$.ciphers')
             WHERE accounts.id=?1 AND json_extract(value, '$.id')=?2)",
            params![op.account_id, old],
            |r| r.get(0),
        )
        .map_err(Error::other)?;
    if old_in_snapshot {
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
             VALUES (?1, ?2, NULL, ?3)
             ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                 cipher_json = NULL,
                 updated_at = excluded.updated_at",
            params![op.account_id, old, now],
        )
        .map_err(Error::other)?;
        if let Some(cipher) = remapped_cipher {
            let cipher_json = serde_json::to_string(cipher)?;
            tx.execute(
                "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                     cipher_json = excluded.cipher_json,
                     updated_at = excluded.updated_at",
                params![op.account_id, new, cipher_json, now],
            )
            .map_err(Error::other)?;
        }
    }
    if let Some(rev) = server_revision.map(str::trim).filter(|s| !s.is_empty()) {
        propagate_server_revision_tx(&tx, &op.account_id, new, rev)?;
    }
    tx.commit().map_err(Error::other)
}

/// Acknowledge a completed `update_cipher` operation and atomically propagate the server-confirmed
/// revision date to remaining queued `update_cipher` ops for `(account_id, cipher_id)` and to
/// `account_cipher_deltas` so subsequent edits after queue drain never fall back to local timestamps (B03).
pub fn acknowledge_update(
    op: &PendingOpRecord,
    cipher_id: &str,
    server_revision: Option<&str>,
    fallback_cipher: Option<&crate::types::RawCipher>,
) -> Result<()> {
    let mut db = open_db().map_err(Error::other)?;
    let tx = db.transaction().map_err(Error::other)?;
    let n = tx
        .execute(
            "DELETE FROM pending_ops WHERE account_id=?1 AND seq=?2",
            params![op.account_id, op.seq],
        )
        .map_err(Error::other)?;
    if n != 1 {
        return Err(Error::other("Queue changed during sync"));
    }
    if let Some(rev) = server_revision.map(str::trim).filter(|s| !s.is_empty()) {
        propagate_server_revision_tx(&tx, &op.account_id, cipher_id, rev)?;
        let has_delta: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM account_cipher_deltas WHERE account_id=?1 AND cipher_id=?2)",
                params![op.account_id, cipher_id],
                |r| r.get(0),
            )
            .map_err(Error::other)?;
        if !has_delta {
            if let Some(cipher) = fallback_cipher {
                let mut updated = cipher.clone();
                updated.revision_date = Some(rev.to_owned());
                let json = serde_json::to_string(&updated)?;
                tx.execute(
                    "INSERT INTO account_cipher_deltas (account_id, cipher_id, cipher_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![op.account_id, cipher_id, json, Utc::now().timestamp()],
                )
                .map_err(Error::other)?;
            }
        }
    }
    tx.commit().map_err(Error::other)
}

pub fn acknowledge(
    op: &PendingOpRecord,
    change: Option<(&str, &str, &SyncResponse)>,
) -> Result<()> {
    let mut db = open_db().map_err(Error::other)?;
    let tx = db.transaction().map_err(Error::other)?;
    let n = tx
        .execute(
            "DELETE FROM pending_ops WHERE account_id=?1 AND seq=?2",
            params![op.account_id, op.seq],
        )
        .map_err(Error::other)?;
    if n != 1 {
        return Err(Error::other("Queue changed during sync"));
    }
    if let Some((old, new, sync)) = change {
        remap(&tx, &op.account_id, old, new)?;
        write_snapshot(&tx, &op.account_id, sync)?;
    }
    tx.commit().map_err(Error::other)
}
