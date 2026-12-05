//! Durable store for signed run receipts (the kernel's audit records).
//!
//! Rows hold the canonical signed envelope exactly as exported, plus the
//! index columns needed to list and chain them. Verification never trusts the
//! index: it re-checks the envelope itself.

use super::*;
use crate::receipt::{ReceiptListEntry, ReceiptRange, SignedReceipt};

const MAX_LISTED_RECEIPTS: u32 = 1000;

fn failed(error: impl std::fmt::Display) -> ContextError {
    ContextError::PersistenceFailed(error.to_string())
}

/// Head of one agent's receipt chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunReceiptLink {
    pub receipt_id: String,
    pub sequence: u64,
    pub receipt_hash: String,
}

pub(super) fn init_schema(conn: &Connection) -> Result<(), ContextError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS run_receipts (
             receipt_id TEXT PRIMARY KEY,
             agent_id TEXT NOT NULL,
             tenant_id TEXT NOT NULL,
             request_id TEXT NOT NULL,
             sequence INTEGER NOT NULL CHECK(sequence > 0),
             started_at TEXT NOT NULL,
             ended_at TEXT NOT NULL,
             stop_reason TEXT NOT NULL,
             key_id TEXT NOT NULL,
             receipt_hash TEXT NOT NULL,
             envelope_json TEXT NOT NULL,
             UNIQUE(agent_id, sequence)
         );
         CREATE INDEX IF NOT EXISTS idx_run_receipts_agent_request
             ON run_receipts(agent_id, request_id, sequence);
         CREATE INDEX IF NOT EXISTS idx_run_receipts_tenant
             ON run_receipts(tenant_id);
         CREATE TABLE IF NOT EXISTS receipt_signing_keys (
             key_id TEXT PRIMARY KEY,
             public_key_hex TEXT NOT NULL,
             source TEXT NOT NULL,
             first_active_at TEXT NOT NULL,
             last_active_at TEXT NOT NULL
         );",
    )
    .map_err(|error| ContextError::StorageError(error.to_string()))
}

fn envelope(text: Option<String>) -> Option<Vec<u8>> {
    text.map(String::into_bytes)
}

impl SqliteContextManager {
    /// Directory holding the database file; `None` for an in-memory store.
    pub(crate) fn database_directory(&self) -> Option<std::path::PathBuf> {
        let conn = self.locked_conn();
        let path = conn.path().filter(|path| !path.is_empty())?;
        Path::new(path).parent().map(Path::to_path_buf)
    }

    /// The agent this one was cloned from, if any.
    pub(crate) fn agent_clone_parent(
        &self,
        agent: AgentId,
    ) -> Result<Option<AgentId>, ContextError> {
        let parent: Option<Option<String>> = self
            .locked_conn()
            .query_row(
                "SELECT clone_parent_id FROM agents WHERE id = ?1",
                [agent.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(parent
            .flatten()
            .and_then(|parent| uuid::Uuid::parse_str(&parent).ok()))
    }

    pub(crate) fn last_run_receipt_link(
        &self,
        agent: AgentId,
    ) -> Result<Option<RunReceiptLink>, ContextError> {
        self.locked_conn()
            .query_row(
                "SELECT receipt_id, sequence, receipt_hash FROM run_receipts
                 WHERE agent_id = ?1 ORDER BY sequence DESC LIMIT 1",
                [agent.to_string()],
                |row| {
                    Ok(RunReceiptLink {
                        receipt_id: row.get(0)?,
                        sequence: row.get::<_, i64>(1)?.max(0) as u64,
                        receipt_hash: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(failed)
    }

    /// Record that `key` signs receipts from now on. A key seen before keeps
    /// its first activation time; its last activation time moves.
    pub(crate) fn record_receipt_signing_key(
        &self,
        key: &crate::receipt::TrustedReceiptKey,
        source: &str,
    ) -> Result<(), ContextError> {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.locked_conn()
            .execute(
                "INSERT INTO receipt_signing_keys
                     (key_id, public_key_hex, source, first_active_at, last_active_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(key_id) DO UPDATE SET
                     source = excluded.source,
                     last_active_at = excluded.last_active_at",
                params![
                    key.key_id(),
                    crate::storage::hex_encode(key.public_key()),
                    source,
                    now,
                ],
            )
            .map_err(failed)?;
        Ok(())
    }

    /// Every key recorded as having signed receipts here, oldest first.
    pub(crate) fn receipt_signing_keys(
        &self,
    ) -> Result<Vec<crate::receipt::ReceiptKeyRecord>, ContextError> {
        let conn = self.locked_conn();
        let mut statement = conn
            .prepare(
                "SELECT public_key_hex, source, first_active_at, last_active_at
                 FROM receipt_signing_keys ORDER BY rowid",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(failed)?;
        let mut keys = Vec::new();
        for row in rows {
            let (public_key_hex, source, first_active_at, last_active_at) = row.map_err(failed)?;
            let public_key = crate::storage::hex_decode(&public_key_hex)
                .ok_or_else(|| failed("stored receipt public key is not hex"))?;
            let key =
                crate::receipt::TrustedReceiptKey::from_public_key(&public_key).map_err(failed)?;
            keys.push(crate::receipt::ReceiptKeyRecord {
                key,
                source,
                first_active_at,
                last_active_at,
            });
        }
        Ok(keys)
    }

    pub(crate) fn insert_run_receipt(
        &self,
        agent: AgentId,
        key_id: &str,
        signed: &SignedReceipt,
    ) -> Result<(), ContextError> {
        let envelope = std::str::from_utf8(&signed.bytes).map_err(failed)?;
        let sequence = i64::try_from(signed.receipt.sequence).map_err(failed)?;
        let conn = self.locked_conn();
        let tenant = Self::agent_tenant_locked(&conn, agent)?;
        conn.execute(
            "INSERT INTO run_receipts
                 (receipt_id, agent_id, tenant_id, request_id, sequence, started_at,
                  ended_at, stop_reason, key_id, receipt_hash, envelope_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                signed.receipt.receipt_id,
                agent.to_string(),
                tenant,
                signed.receipt.request_id,
                sequence,
                signed.receipt.started_at,
                signed.receipt.ended_at,
                signed.receipt.stop.reason,
                key_id,
                signed.receipt_hash,
                envelope,
            ],
        )
        .map_err(failed)?;
        Ok(())
    }

    pub(crate) fn run_receipt_for_request(
        &self,
        agent: AgentId,
        request_id: &str,
    ) -> Result<Option<Vec<u8>>, ContextError> {
        self.locked_conn()
            .query_row(
                "SELECT envelope_json FROM run_receipts
                 WHERE agent_id = ?1 AND request_id = ?2 ORDER BY sequence DESC LIMIT 1",
                params![agent.to_string(), request_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(envelope)
            .map_err(failed)
    }

    pub(crate) fn run_receipt_envelope(
        &self,
        receipt_id: &str,
    ) -> Result<Option<Vec<u8>>, ContextError> {
        self.locked_conn()
            .query_row(
                "SELECT envelope_json FROM run_receipts WHERE receipt_id = ?1",
                [receipt_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(envelope)
            .map_err(failed)
    }

    pub(crate) fn run_receipt_agent(
        &self,
        receipt_id: &str,
    ) -> Result<Option<AgentId>, ContextError> {
        let agent: Option<String> = self
            .locked_conn()
            .query_row(
                "SELECT agent_id FROM run_receipts WHERE receipt_id = ?1",
                [receipt_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(agent.and_then(|agent| uuid::Uuid::parse_str(&agent).ok()))
    }

    /// Every stored envelope of one agent in chain order.
    pub(crate) fn run_receipt_envelopes(
        &self,
        agent: AgentId,
    ) -> Result<Vec<Vec<u8>>, ContextError> {
        let conn = self.locked_conn();
        let mut statement = conn
            .prepare("SELECT envelope_json FROM run_receipts WHERE agent_id = ?1 ORDER BY sequence")
            .map_err(failed)?;
        let rows = statement
            .query_map([agent.to_string()], |row| row.get::<_, String>(0))
            .map_err(failed)?;
        rows.map(|row| row.map(String::into_bytes).map_err(failed))
            .collect()
    }

    pub(crate) fn list_run_receipts(
        &self,
        agent: AgentId,
        range: &ReceiptRange,
    ) -> Result<Vec<ReceiptListEntry>, ContextError> {
        let format =
            |time: &DateTime<Utc>| time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        // Timestamps are fixed-width UTC strings, so text order is time order.
        let since = range.since.as_ref().map(format).unwrap_or_default();
        let until = range
            .until
            .as_ref()
            .map(format)
            .unwrap_or_else(|| "9999".to_string());
        let limit = range
            .limit
            .unwrap_or(MAX_LISTED_RECEIPTS)
            .min(MAX_LISTED_RECEIPTS);
        let conn = self.locked_conn();
        let mut statement = conn
            .prepare(
                "SELECT receipt_id, agent_id, request_id, sequence, started_at, ended_at,
                        stop_reason, key_id, receipt_hash
                 FROM run_receipts
                 WHERE agent_id = ?1 AND ended_at >= ?2 AND ended_at <= ?3
                 ORDER BY sequence LIMIT ?4",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map(params![agent.to_string(), since, until, limit], |row| {
                Ok(ReceiptListEntry {
                    receipt_id: row.get(0)?,
                    agent_id: row.get(1)?,
                    request_id: row.get(2)?,
                    sequence: row.get::<_, i64>(3)?.max(0) as u64,
                    started_at: row.get(4)?,
                    ended_at: row.get(5)?,
                    stop_reason: row.get(6)?,
                    key_id: row.get(7)?,
                    receipt_hash: row.get(8)?,
                })
            })
            .map_err(failed)?;
        rows.map(|row| row.map_err(failed)).collect()
    }
}
