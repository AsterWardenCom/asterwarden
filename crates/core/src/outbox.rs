//! Transactions for the encrypted local snapshot and its ordered write queue.
use crate::db::{PendingOpRecord, StoredAccountRecord, open_db};
use crate::types::SyncResponse;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::io::{Error, Result};

pub const UNCONFIRMED_CREATE_PREFIX: &str = "UNCONFIRMED_CREATE:";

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
            .is_some_and(|e| e.starts_with(UNCONFIRMED_CREATE_PREFIX))
}

pub fn resolve_unconfirmed_op(account_id: &str, seq: i64, discard: bool) -> Result<()> {
    let db = open_db().map_err(Error::other)?;
    let changed = if discard {
        db.execute(
            "DELETE FROM pending_ops WHERE account_id=?1 AND seq=?2",
            params![account_id, seq],
        )
        .map_err(Error::other)?
    } else {
        db.execute(
            "UPDATE pending_ops SET attempts=0, last_error=NULL WHERE account_id=?1 AND seq=?2",
            params![account_id, seq],
        )
        .map_err(Error::other)?
    };
    if changed != 1 {
        return Err(Error::other("Pending operation not found"));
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
    Ok(())
}

// Stage only the changed cipher on the hot save path, and restore it on error.
pub fn save_cipher(
    rec: &mut StoredAccountRecord,
    raw: crate::types::RawCipher,
    kind: &str,
    payload: &str,
) -> Result<()> {
    let id = raw.id.clone();
    let rows = &mut rec.encrypted_sync.ciphers;
    let previous = if let Some(index) = rows.iter().position(|c| c.id == id) {
        Some((index, std::mem::replace(&mut rows[index], raw)))
    } else {
        rows.push(raw);
        None
    };
    let result = write_change(rec, &rec.encrypted_sync, kind, Some(&id), payload);
    if result.is_err() {
        if let Some((index, old)) = previous {
            rec.encrypted_sync.ciphers[index] = old;
        } else {
            rec.encrypted_sync.ciphers.pop();
        }
    }
    result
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
        let last = tx.query_row("SELECT seq,op_type,target_id,attempts FROM pending_ops WHERE account_id=?1 ORDER BY seq DESC LIMIT 1",
            [id], |r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?))).optional()?;
        if let Some((seq, prev, Some(old), 0)) = last {
            if old == key {
                match (prev.as_str(), kind) {
                    ("create_cipher" | "update_cipher", "update_cipher")
                    | ("create_folder" | "rename_folder", "rename_folder") => {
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
pub fn claim(op: &PendingOpRecord) -> Result<()> {
    let db = open_db().map_err(Error::other)?;
    let changed=db.execute("UPDATE pending_ops SET attempts=attempts+1 WHERE seq=?1 AND attempts=?2 AND payload_json=?3",
        params![op.seq,op.attempts,op.payload_json]).map_err(Error::other)?;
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
    Ok(())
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
