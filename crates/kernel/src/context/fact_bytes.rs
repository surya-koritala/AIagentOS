//! Remembered long-term-memory byte totals for storage-quota checks.
//!
//! Linux analogue: the per-superblock block counters a filesystem keeps so a
//! quota check is a comparison, not a walk over every inode.
//!
//! A quota check needs the bytes of memory each agent holds. Summing them
//! from the `facts` table reads every row, and the check runs inside every
//! memory write while the shared connection is held, so one writer with a
//! large store stalled every other reader and writer for the length of that
//! scan. The totals are remembered here per agent instead.
//!
//! A remembered total is used only while it is provably current:
//!
//! - every insert, delete and byte-changing update of `facts` advances the
//!   owner's row in `fact_index_generations` through triggers whose
//!   definitions are verified when the store opens, so a total recorded at
//!   one generation is exact for as long as that generation is the stored
//!   one;
//! - a rolled-back transaction can put an old generation number back in
//!   front of different content, so the connection's rollback hook advances
//!   an epoch and every total recorded before it is discarded.
//!
//! Anything else — an agent never seen, a generation that moved without the
//! write path carrying the total forward — falls back to the exact scan and
//! records its result. The scan stays the definition of the number; this
//! only avoids repeating it.

use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

/// Stored bytes of one `facts` row, as the quota counts them.
pub(super) const ROW_BYTES: &str = "LENGTH(CAST(content AS BLOB)) \
     + COALESCE(LENGTH(CAST(embedding_json AS BLOB)), 0) \
     + COALESCE(LENGTH(embedding_blob), 0)";

fn failed(error: impl ToString) -> ContextError {
    ContextError::StorageError(error.to_string())
}

struct Remembered {
    generation: i64,
    bytes: i64,
}

#[derive(Default)]
struct State {
    /// Rollback epoch the totals below were recorded in.
    epoch: u64,
    agents: HashMap<String, Remembered>,
}

/// Memory bytes held by one agent, by its tenant, and by everyone.
pub(super) struct FactBytes {
    pub agent: i64,
    pub tenant: i64,
    pub global: i64,
}

/// Per-agent memory byte totals, valid for one stored generation each.
pub(super) struct FactBytesMemo {
    rollbacks: Arc<AtomicU64>,
    state: Mutex<State>,
    /// Whole-store scans performed, so tests can prove writes avoid them.
    #[cfg(test)]
    scans: AtomicU64,
}

impl FactBytesMemo {
    /// Create the memo for `conn` and register the rollback hook that
    /// invalidates it. The memo must only ever be used with this connection.
    pub(super) fn install(conn: &mut Connection) -> Result<Self, ContextError> {
        let rollbacks = Arc::new(AtomicU64::new(0));
        let hook = Arc::clone(&rollbacks);
        // Without the hook a rolled-back write could leave a stale total
        // behind, so a store whose hook cannot be registered does not open.
        conn.rollback_hook(Some(move || {
            hook.fetch_add(1, Ordering::SeqCst);
        }))
        .map_err(failed)?;
        Ok(Self {
            rollbacks,
            state: Mutex::new(State::default()),
            #[cfg(test)]
            scans: AtomicU64::new(0),
        })
    }

    /// The state with every total from before the latest rollback dropped.
    fn current(&self) -> MutexGuard<'_, State> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let epoch = self.rollbacks.load(Ordering::SeqCst);
        if state.epoch != epoch {
            state.epoch = epoch;
            state.agents.clear();
        }
        state
    }

    fn scan(conn: &Connection, agent_id: &str) -> Result<i64, ContextError> {
        conn.query_row(
            &format!("SELECT COALESCE(SUM({ROW_BYTES}), 0) FROM facts WHERE agent_id = ?1"),
            [agent_id],
            |row| row.get(0),
        )
        .map_err(failed)
    }

    /// Memory bytes for `agent_id`, for `tenant_id`, and in total, as stored
    /// on `conn` right now (including the caller's open transaction).
    pub(super) fn usage(
        &self,
        conn: &Connection,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<FactBytes, ContextError> {
        let mut state = self.current();
        // Every agent that has ever held a fact has a generation row: the
        // insert trigger creates it and opening the store backfills it.
        let owners = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT g.agent_id, g.generation,
                            COALESCE((SELECT tenant_id FROM agents WHERE id = g.agent_id), 'default')
                     FROM fact_index_generations g",
                )
                .map_err(failed)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(failed)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(failed)?
        };
        let mut totals = FactBytes {
            agent: 0,
            tenant: 0,
            global: 0,
        };
        let mut present = HashSet::with_capacity(owners.len());
        for (owner, generation, tenant) in owners {
            let bytes = match state.agents.get(&owner) {
                Some(remembered) if remembered.generation == generation => remembered.bytes,
                _ => {
                    let bytes = Self::scan(conn, &owner)?;
                    #[cfg(test)]
                    self.scans.fetch_add(1, Ordering::SeqCst);
                    state
                        .agents
                        .insert(owner.clone(), Remembered { generation, bytes });
                    bytes
                }
            };
            if owner == agent_id {
                totals.agent = totals.agent.saturating_add(bytes);
            }
            if tenant == tenant_id {
                totals.tenant = totals.tenant.saturating_add(bytes);
            }
            totals.global = totals.global.saturating_add(bytes);
            present.insert(owner);
        }
        // Erased agents no longer have a generation row; forget them too.
        state.agents.retain(|owner, _| present.contains(owner));
        // Every unit test that reaches a quota check also proves the
        // remembered totals equal the scan they stand in for.
        #[cfg(test)]
        {
            let exact: (i64, i64, i64) = conn
                .query_row(
                    &format!(
                        "SELECT COALESCE(SUM(CASE WHEN agent_id = ?1 THEN bytes ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN COALESCE(
                                    (SELECT tenant_id FROM agents WHERE id = f.agent_id),
                                    'default'
                                ) = ?2 THEN bytes ELSE 0 END), 0),
                                COALESCE(SUM(bytes), 0)
                         FROM (SELECT agent_id, {ROW_BYTES} AS bytes FROM facts) f"
                    ),
                    [agent_id, tenant_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(failed)?;
            assert_eq!(
                (totals.agent, totals.tenant, totals.global),
                exact,
                "remembered memory bytes diverged from the stored rows"
            );
        }
        Ok(totals)
    }

    /// Carry `agent`'s total across a write this caller just made to its
    /// facts on `conn`, so the next quota check does not rescan the store.
    ///
    /// `previous_generation` is the stored generation read before the write
    /// and `delta` the exact change in stored bytes. The total is kept only
    /// if it was current at `previous_generation`; otherwise something else
    /// changed the store and the total is dropped for the scan to rebuild.
    pub(super) fn carry(
        &self,
        conn: &Connection,
        agent: AgentId,
        previous_generation: i64,
        delta: i64,
    ) -> Result<(), ContextError> {
        let mut state = self.current();
        let owner = agent.to_string();
        let Some(mut remembered) = state.agents.remove(&owner) else {
            return Ok(());
        };
        if remembered.generation != previous_generation {
            return Ok(());
        }
        remembered.generation = fact_index::generation(conn, agent)?;
        remembered.bytes = remembered.bytes.saturating_add(delta);
        state.agents.insert(owner, remembered);
        Ok(())
    }

    /// [`FactBytesMemo::carry`] for a write to the single row `fact_id` that
    /// held `replaced_bytes` before it (zero for a new row).
    pub(super) fn carry_row(
        &self,
        conn: &Connection,
        agent: AgentId,
        previous_generation: i64,
        fact_id: uuid::Uuid,
        replaced_bytes: i64,
    ) -> Result<(), ContextError> {
        let stored: Option<i64> = conn
            .query_row(
                &format!("SELECT {ROW_BYTES} FROM facts WHERE id = ?1"),
                [fact_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        let delta = stored.unwrap_or(0).saturating_sub(replaced_bytes);
        self.carry(conn, agent, previous_generation, delta)
    }

    /// Whether a total is remembered for `agent` in the current epoch.
    #[cfg(test)]
    pub(super) fn remembers(&self, agent: AgentId) -> bool {
        self.current().agents.contains_key(&agent.to_string())
    }

    /// Whole-store scans performed so far.
    #[cfg(test)]
    fn scans(&self) -> u64 {
        self.scans.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(id: u128, content: &str) -> Fact {
        let now = DateTime::parse_from_rfc3339("2026-10-08T01:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        Fact {
            id: uuid::Uuid::from_u128(id),
            content: content.into(),
            category: FactCategory::Fact,
            created_at: now,
            last_accessed_at: now,
            embedding: None,
            ..Fact::default()
        }
    }

    /// A manager whose quota checks are live but far from any limit. Every
    /// check also asserts the remembered totals equal the stored rows (see
    /// `FactBytesMemo::usage`).
    fn metered() -> SqliteContextManager {
        let manager = SqliteContextManager::in_memory().unwrap();
        manager
            .set_context_storage_limits(ContextStorageLimits {
                per_agent_bytes: 1 << 30,
                per_tenant_bytes: 1 << 30,
                global_bytes: 1 << 30,
                spill_retention_seconds: 60,
            })
            .unwrap();
        manager
    }

    fn stored_bytes(manager: &SqliteContextManager, owner: AgentId) -> u64 {
        let conn = manager.locked_conn();
        let tenant = SqliteContextManager::agent_tenant_locked(&conn, owner).unwrap();
        manager
            .context_storage_usage_locked(&conn, owner, &tenant)
            .unwrap()
            .agent_bytes
    }

    #[tokio::test]
    async fn ordinary_writes_and_reads_do_not_rescan_the_store() {
        let manager = metered();
        let owner = uuid::Uuid::new_v4();
        let other = uuid::Uuid::new_v4();
        for id in 1..=70 {
            manager
                .store_fact(owner, fact(id, &format!("service incident {id}")))
                .await
                .unwrap();
        }
        // An agent is counted once, the first time a check sees its rows.
        for id in 1000..=1001 {
            manager
                .store_fact(other, fact(id, "a different agent"))
                .await
                .unwrap();
        }
        let scans = manager.fact_bytes.scans();

        // Updates, replacements, new rows and retrievals (which record use
        // on every hit) all carry the totals forward.
        assert!(manager
            .update_fact(
                owner,
                uuid::Uuid::from_u128(3),
                "a much longer remediation note"
            )
            .unwrap());
        manager.query_memory(owner, "incident").await.unwrap();
        manager
            .store_fact(owner, fact(71, "unique cobalt repair"))
            .await
            .unwrap();
        manager.store_fact(owner, fact(3, "short")).await.unwrap();
        manager.query_memory(owner, "repair").await.unwrap();
        assert!(manager
            .update_fact(owner, uuid::Uuid::from_u128(71), "cobalt")
            .unwrap());
        manager
            .store_fact(other, fact(1002, "still another agent"))
            .await
            .unwrap();
        let after = stored_bytes(&manager, owner);
        assert!(after > 0);
        assert_eq!(
            manager.fact_bytes.scans(),
            scans,
            "ordinary memory traffic must not rescan the store"
        );
        assert!(manager.fact_bytes.remembers(owner));
        assert!(manager.fact_bytes.remembers(other));
    }

    #[tokio::test]
    async fn a_rolled_back_write_discards_the_remembered_totals() {
        let manager = metered();
        let owner = uuid::Uuid::new_v4();
        manager
            .store_fact(owner, fact(1, "original"))
            .await
            .unwrap();
        let before = stored_bytes(&manager, owner);
        assert!(manager.fact_bytes.remembers(owner));
        // The update passes its quota check and writes the row, then the
        // commit is refused and the whole transaction rolls back.
        manager
            .locked_conn()
            .execute_batch(
                "CREATE TABLE commit_parent(id INTEGER PRIMARY KEY);
                 CREATE TABLE commit_guard(id INTEGER, FOREIGN KEY(id)
                     REFERENCES commit_parent(id) DEFERRABLE INITIALLY DEFERRED);
                 CREATE TRIGGER reject_fact_commit AFTER UPDATE ON facts
                     WHEN NEW.content LIKE 'blocked%'
                     BEGIN INSERT INTO commit_guard VALUES(1); END;",
            )
            .unwrap();
        assert!(manager
            .update_fact(
                owner,
                uuid::Uuid::from_u128(1),
                "blocked and considerably longer than the original"
            )
            .is_err());
        assert!(
            !manager.fact_bytes.remembers(owner),
            "a total staged by a rolled-back write must not survive it"
        );
        assert_eq!(stored_bytes(&manager, owner), before);
        // The next successful write is counted from the real rows.
        assert!(manager
            .update_fact(owner, uuid::Uuid::from_u128(1), "revised")
            .unwrap());
        assert_eq!(
            stored_bytes(&manager, owner),
            before - "original".len() as u64 + "revised".len() as u64
        );
    }

    #[tokio::test]
    async fn a_change_made_outside_the_write_paths_is_recounted() {
        let manager = metered();
        let owner = uuid::Uuid::new_v4();
        let gone = uuid::Uuid::new_v4();
        manager.store_fact(owner, fact(1, "seed")).await.unwrap();
        manager.store_fact(owner, fact(2, "second")).await.unwrap();
        manager.store_fact(gone, fact(3, "leaving")).await.unwrap();
        let before = stored_bytes(&manager, owner);
        let scans = manager.fact_bytes.scans();
        {
            let conn = manager.locked_conn();
            conn.execute(
                "UPDATE facts SET content = 'seed grown by twenty bytes..' WHERE id = ?1",
                [uuid::Uuid::from_u128(1).to_string()],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM facts WHERE id = ?1",
                [uuid::Uuid::from_u128(2).to_string()],
            )
            .unwrap();
            conn.execute("DELETE FROM facts WHERE agent_id = ?1", [gone.to_string()])
                .unwrap();
            conn.execute(
                "DELETE FROM fact_index_generations WHERE agent_id = ?1",
                [gone.to_string()],
            )
            .unwrap();
        }
        let after = stored_bytes(&manager, owner);
        let row: u64 = manager
            .locked_conn()
            .query_row(
                &format!("SELECT {ROW_BYTES} FROM facts WHERE id = ?1"),
                [uuid::Uuid::from_u128(1).to_string()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after, row);
        assert_ne!(after, before);
        assert_eq!(manager.fact_bytes.scans(), scans + 1);
        assert!(!manager.fact_bytes.remembers(gone));
    }

    #[tokio::test]
    async fn the_limit_is_enforced_from_carried_totals() {
        let manager = SqliteContextManager::in_memory().unwrap();
        let owner = uuid::Uuid::new_v4();
        let vector = fact_index::encode(&manager.embedder.embed("seed").unwrap())
            .unwrap()
            .len() as u64;
        // Room for exactly three short facts.
        let limit = 3 * (vector + 8);
        manager
            .set_context_storage_limits(ContextStorageLimits {
                per_agent_bytes: limit,
                per_tenant_bytes: limit,
                global_bytes: limit,
                spill_retention_seconds: 60,
            })
            .unwrap();
        for id in 1..=3 {
            manager
                .store_fact(owner, fact(id, &format!("fact {id}")))
                .await
                .unwrap();
        }
        let scans = manager.fact_bytes.scans();
        let refused = manager.store_fact(owner, fact(4, "fact 4")).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.to_string().contains("context storage pressure")),
            "{refused:?}"
        );
        // Growing one row past the limit is refused; shrinking it is not.
        assert!(manager
            .update_fact(owner, uuid::Uuid::from_u128(1), &"x".repeat(64))
            .is_err());
        assert!(manager
            .update_fact(owner, uuid::Uuid::from_u128(1), "f")
            .unwrap());
        assert_eq!(manager.fact_bytes.scans(), scans + 2);
    }
}
