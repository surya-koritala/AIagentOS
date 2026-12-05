//! Durable record of session-scoped approval rules.
//!
//! The syscall gate holds the live rules in memory; these rows are the audit
//! record behind the `session_rule:<id>` approval source in run receipts.
//! A row is never read back into the gate: approvals do not survive a
//! restart, so a kernel that starts its runtime marks every row still live as
//! revoked (`revoked_reason = 'restart'`). The creator is stored only as a
//! pseudonymous digest, so user erasure leaves nothing identifying here;
//! rows are erased with their agent or tenant.

use super::*;
use crate::syscall_gate::ApprovalRule;

fn failed(error: impl std::fmt::Display) -> ContextError {
    ContextError::PersistenceFailed(error.to_string())
}

/// One stored rule row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRuleRecord {
    /// Rule id.
    pub rule_id: String,
    /// The thread (agent).
    pub agent_id: String,
    /// The tenant.
    pub tenant_id: String,
    /// The tool.
    pub tool: String,
    /// The matcher as JSON.
    pub matcher_json: String,
    /// When the rule was created (RFC 3339).
    pub created_at: String,
    /// When it was revoked, if it was.
    pub revoked_at: Option<String>,
    /// Why: `revoked`, `thread_ended` or `restart`.
    pub revoked_reason: Option<String>,
}

pub(super) fn init_schema(conn: &Connection) -> Result<(), ContextError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS approval_rules (
             rule_id TEXT PRIMARY KEY,
             agent_id TEXT NOT NULL,
             tenant_id TEXT NOT NULL,
             tool TEXT NOT NULL,
             matcher_json TEXT NOT NULL,
             level TEXT NOT NULL,
             created_by_digest TEXT NOT NULL,
             created_at TEXT NOT NULL,
             expires_at TEXT,
             revoked_at TEXT,
             revoked_reason TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_approval_rules_agent
             ON approval_rules(agent_id);
         CREATE INDEX IF NOT EXISTS idx_approval_rules_tenant
             ON approval_rules(tenant_id);",
    )
    .map_err(|error| ContextError::StorageError(error.to_string()))
}

impl SqliteContextManager {
    /// Record a newly created rule.
    pub(crate) fn insert_approval_rule(&self, rule: &ApprovalRule) -> Result<(), ContextError> {
        let matcher = serde_json::to_string(&rule.matcher).map_err(failed)?;
        self.locked_conn()
            .execute(
                "INSERT INTO approval_rules
                     (rule_id, agent_id, tenant_id, tool, matcher_json, level,
                      created_by_digest, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    rule.id,
                    rule.thread_id,
                    rule.tenant_id,
                    rule.tool,
                    matcher,
                    rule.level,
                    crate::resources::opaque_identity(rule.created_by.as_bytes()),
                    rule.created_at,
                    rule.expires_at,
                ],
            )
            .map_err(failed)?;
        Ok(())
    }

    /// Mark the listed rules revoked with `reason` (if still live).
    pub(crate) fn revoke_approval_rule_records(
        &self,
        rule_ids: &[String],
        reason: &str,
    ) -> Result<usize, ContextError> {
        let conn = self.locked_conn();
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut changed = 0;
        for id in rule_ids {
            changed += conn
                .execute(
                    "UPDATE approval_rules SET revoked_at = ?2, revoked_reason = ?3
                     WHERE rule_id = ?1 AND revoked_at IS NULL",
                    params![id, now, reason],
                )
                .map_err(failed)?;
        }
        Ok(changed)
    }

    /// Mark every live rule revoked: a starting runtime holds no rules.
    pub(crate) fn revoke_all_live_approval_rules(
        &self,
        reason: &str,
    ) -> Result<usize, ContextError> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.locked_conn()
            .execute(
                "UPDATE approval_rules SET revoked_at = ?1, revoked_reason = ?2
                 WHERE revoked_at IS NULL",
                params![now, reason],
            )
            .map_err(failed)
    }

    /// Stored rule rows of one agent, oldest first.
    pub fn approval_rule_records(
        &self,
        agent_id: AgentId,
    ) -> Result<Vec<ApprovalRuleRecord>, ContextError> {
        let conn = self.locked_conn();
        let mut statement = conn
            .prepare(
                "SELECT rule_id, agent_id, tenant_id, tool, matcher_json, created_at,
                        revoked_at, revoked_reason
                 FROM approval_rules WHERE agent_id = ?1 ORDER BY created_at, rule_id",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map([agent_id.to_string()], |row| {
                Ok(ApprovalRuleRecord {
                    rule_id: row.get(0)?,
                    agent_id: row.get(1)?,
                    tenant_id: row.get(2)?,
                    tool: row.get(3)?,
                    matcher_json: row.get(4)?,
                    created_at: row.get(5)?,
                    revoked_at: row.get(6)?,
                    revoked_reason: row.get(7)?,
                })
            })
            .map_err(failed)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(failed)
    }
}
