//! Memory consolidation: merge duplicates, flag contradictions, age unused
//! entries, and propose procedures.
//!
//! Linux analogue: KSM (kernel samepage merging) for the duplicate merge and
//! the page-reclaim aging scan for staleness. Like both, a pass is a
//! background scan that never changes what memory *means*: it produces a plan,
//! applies only the small changes automatically (merging exact duplicates,
//! lowering the confidence of unused entries), and records everything else as
//! a proposal the user applies or rejects. Every applied change archives what
//! it replaced, so it can be reverted.
//!
//! A model is consulted only through [`ConsolidationJudge`], and only to say
//! whether two similar entries contradict each other. The judge's answer
//! never applies a change by itself.

use super::memory_store::{similarity_permille, StoredEntry};
use super::*;

/// What a judge says about two similar entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeVerdict {
    /// The entries agree or are unrelated.
    Consistent,
    /// The entries cannot both be true.
    Contradiction,
    /// The judge cannot tell.
    Unsure,
}

/// Decides whether two similar entries contradict each other. Production
/// callers may back this with a model; tests use a scripted judge.
#[async_trait::async_trait]
pub trait ConsolidationJudge: Send + Sync {
    /// Compare two entries of the same scope.
    async fn compare(&self, first: &Fact, second: &Fact) -> JudgeVerdict;
}

/// A judge that never finds a contradiction. With it a pass is fully
/// deterministic and only merges, ages and proposes promotions.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoJudge;

#[async_trait::async_trait]
impl ConsolidationJudge for NoJudge {
    async fn compare(&self, _first: &Fact, _second: &Fact) -> JudgeVerdict {
        JudgeVerdict::Unsure
    }
}

/// Settings of one consolidation pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsolidationOptions {
    /// Compute and report the plan without changing anything.
    pub dry_run: bool,
    /// Similarity (0 to 1000) at or above which two entries of the same kind
    /// and scope are near-duplicates.
    pub near_duplicate_permille: u32,
    /// Similarity at or above which two entries of the same scope are shown
    /// to the judge.
    pub contradiction_candidate_permille: u32,
    /// Most judge comparisons in one pass.
    pub max_judge_calls: usize,
    /// Days without use after which an unconfirmed entry loses confidence.
    pub stale_after_days: u32,
    /// Confidence removed from a stale entry per pass.
    pub decay_step: u8,
    /// Confidence below which a stale untrusted entry is proposed for
    /// retraction instead of decayed further.
    pub retract_floor: u8,
    /// Similarity at or above which lessons count as the same lesson.
    pub promotion_permille: u32,
    /// Occurrences of a lesson needed to propose a procedure.
    pub promotion_min_occurrences: u32,
    /// Most entries examined in one pass.
    pub max_entries: usize,
    /// Apply exact-duplicate merges without asking.
    pub auto_merge_exact_duplicates: bool,
    /// Apply confidence decay without asking.
    pub auto_decay: bool,
    /// Clock override for deterministic tests.
    pub now: Option<DateTime<Utc>>,
}

impl Default for ConsolidationOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            near_duplicate_permille: 950,
            contradiction_candidate_permille: 600,
            max_judge_calls: 200,
            stale_after_days: 90,
            decay_step: 10,
            retract_floor: 10,
            promotion_permille: 800,
            promotion_min_occurrences: 3,
            max_entries: 1000,
            auto_merge_exact_duplicates: true,
            auto_decay: true,
            now: None,
        }
    }
}

/// Kind of change a proposal asks the user to decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    /// Merge entries that say nearly the same thing.
    MergeNearDuplicates,
    /// Two entries contradict; a resolution is suggested.
    ResolveContradiction,
    /// Two entries contradict and the pass will not choose between them.
    FlagContradiction,
    /// Retract an unused, low-confidence, untrusted entry.
    RetractStale,
    /// Create a procedure from a repeated lesson.
    PromoteProcedure,
}

impl ProposalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::MergeNearDuplicates => "merge_near_duplicates",
            Self::ResolveContradiction => "resolve_contradiction",
            Self::FlagContradiction => "flag_contradiction",
            Self::RetractStale => "retract_stale",
            Self::PromoteProcedure => "promote_procedure",
        }
    }
}

/// Whether a proposal has been decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    /// Waiting for the user.
    Pending,
    /// Applied by the user.
    Applied,
    /// Rejected by the user. The same proposal is not made again.
    Rejected,
}

impl ProposalStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Rejected => "rejected",
        }
    }

    fn from_column(value: &str) -> Self {
        match value {
            "applied" => Self::Applied,
            "rejected" => Self::Rejected,
            _ => Self::Pending,
        }
    }
}

/// A change a pass recorded for the user to decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryProposal {
    /// Proposal identifier.
    pub id: uuid::Uuid,
    /// Pass that made it.
    pub run_id: uuid::Uuid,
    /// What is proposed.
    pub kind: ProposalKind,
    /// Entries involved.
    pub entries: Vec<uuid::Uuid>,
    /// Versions of those entries when the proposal was made. A proposal whose
    /// entries have changed since cannot be applied.
    pub versions: Vec<u32>,
    /// Entry the pass suggests keeping, when it has a suggestion.
    pub suggested_keep: Option<uuid::Uuid>,
    /// Human-readable description.
    pub description: String,
    /// Whether it has been decided.
    pub status: ProposalStatus,
    /// When it was made.
    pub created_at: DateTime<Utc>,
    /// Change identifier once applied; pass it to
    /// [`SqliteContextManager::revert_memory_change`] to undo.
    pub change_id: Option<String>,
}

/// A change a pass applied (or, in a dry run, would apply) without asking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedChange {
    /// Identifier to revert the change with. Empty in a dry run.
    pub change_id: String,
    /// `merge_exact_duplicates`, `decay`, or a proposal kind.
    pub kind: String,
    /// Entries the change touched.
    pub entries: Vec<uuid::Uuid>,
    /// Entry the change created, if any.
    pub result: Option<uuid::Uuid>,
    /// Human-readable description.
    pub description: String,
}

/// Outcome of one consolidation pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationReport {
    /// Pass identifier.
    pub run_id: uuid::Uuid,
    /// Whether this was a dry run. A dry run changes nothing and records
    /// nothing.
    pub dry_run: bool,
    /// Entries examined.
    pub scanned: usize,
    /// Changes applied automatically (planned, in a dry run).
    pub automatic: Vec<AppliedChange>,
    /// Proposals recorded for the user (planned, in a dry run).
    pub proposals: Vec<MemoryProposal>,
    /// Entries left out of similarity checks because they have no usable
    /// embedding yet.
    pub skipped_unindexed: usize,
    /// Human-readable summary of what merged, what was flagged and what
    /// decayed.
    pub summary: String,
}

fn failed(error: impl ToString) -> ContextError {
    ContextError::StorageError(error.to_string())
}

/// Create the proposal and pass-summary tables. Idempotent.
pub(super) fn init_schema(conn: &Connection) -> Result<(), ContextError> {
    crate::schema::add_column_if_missing(conn, "facts", "origin_change", "TEXT")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS memory_proposals (
             id TEXT PRIMARY KEY,
             agent_id TEXT NOT NULL,
             tenant_id TEXT NOT NULL,
             run_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             fingerprint TEXT NOT NULL,
             proposal_json TEXT NOT NULL,
             status TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'rejected')),
             created_at TEXT NOT NULL,
             resolved_at TEXT,
             change_id TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_memory_proposals_tenant
             ON memory_proposals(tenant_id, status);
         CREATE INDEX IF NOT EXISTS idx_memory_proposals_agent ON memory_proposals(agent_id);
         CREATE TABLE IF NOT EXISTS memory_consolidation_runs (
             id TEXT PRIMARY KEY,
             agent_id TEXT NOT NULL,
             tenant_id TEXT NOT NULL,
             created_at TEXT NOT NULL,
             summary TEXT NOT NULL,
             report_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_memory_consolidation_runs_agent
             ON memory_consolidation_runs(agent_id);",
    )
    .map_err(failed)?;
    Ok(())
}

fn normalized(content: &str) -> String {
    content
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn short(content: &str) -> String {
    let flat: String = content.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > 80 {
        let mut cut: String = flat.chars().take(80).collect();
        cut.push('…');
        cut
    } else {
        flat
    }
}

fn fingerprint(kind: ProposalKind, entries: &[uuid::Uuid]) -> String {
    let mut ids: Vec<String> = entries.iter().map(uuid::Uuid::to_string).collect();
    ids.sort();
    format!("{}:{}", kind.as_str(), ids.join(","))
}

/// How many observations an entry stands for: one, or the number of entries
/// an earlier merge folded into it.
fn occurrences(fact: &Fact) -> u32 {
    match &fact.source {
        MemorySource::Consolidation { from } => u32::try_from(from.len().max(1)).unwrap_or(1),
        _ => 1,
    }
}

struct UnionFind(Vec<usize>);

impl UnionFind {
    fn new(size: usize) -> Self {
        Self((0..size).collect())
    }
    fn find(&mut self, mut index: usize) -> usize {
        while self.0[index] != index {
            self.0[index] = self.0[self.0[index]];
            index = self.0[index];
        }
        index
    }
    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            self.0[a.max(b)] = a.min(b);
        }
    }
    fn groups(&mut self) -> Vec<Vec<usize>> {
        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for index in 0..self.0.len() {
            let root = self.find(index);
            groups.entry(root).or_default().push(index);
        }
        groups
            .into_values()
            .filter(|group| group.len() > 1)
            .collect()
    }
}

/// The entry of a group whose content a merge keeps: trusted first, then the
/// highest confidence, then the newest, then the lowest id.
fn representative(group: &[&StoredEntry]) -> uuid::Uuid {
    group
        .iter()
        .max_by(|a, b| {
            (a.fact.trust == MemoryTrust::Trusted)
                .cmp(&(b.fact.trust == MemoryTrust::Trusted))
                .then_with(|| a.fact.confidence.cmp(&b.fact.confidence))
                .then_with(|| a.fact.updated_at.cmp(&b.fact.updated_at))
                .then_with(|| b.fact.id.cmp(&a.fact.id))
        })
        .map(|entry| entry.fact.id)
        .unwrap_or_default()
}

struct PlannedProposal {
    kind: ProposalKind,
    entries: Vec<uuid::Uuid>,
    versions: Vec<u32>,
    suggested_keep: Option<uuid::Uuid>,
    description: String,
}

impl SqliteContextManager {
    /// Run one consolidation pass over the entries `agent_id` can see,
    /// optionally limited to one scope.
    ///
    /// The pass (a) merges exact duplicates, (b) proposes merges of
    /// near-duplicates, (c) asks `judge` about similar entries and records
    /// contradictions as proposals without resolving them, (d) lowers the
    /// confidence of unconfirmed entries unused for
    /// `options.stale_after_days` and proposes retracting untrusted ones that
    /// fall below the floor, and (e) proposes a procedure for a lesson seen
    /// `options.promotion_min_occurrences` times. With `options.dry_run`
    /// nothing is written.
    pub async fn consolidate_memory(
        &self,
        agent_id: AgentId,
        scope: Option<MemoryScope>,
        options: &ConsolidationOptions,
        judge: &dyn ConsolidationJudge,
    ) -> Result<ConsolidationReport, ContextError> {
        let run_id = uuid::Uuid::new_v4();
        let now = options.now.unwrap_or_else(Utc::now);
        let filter = MemoryListFilter {
            kinds: Vec::new(),
            scopes: scope.map(|scope| vec![scope]),
            limit: options.max_entries.clamp(1, memory_store::MAX_LIST_LIMIT),
        };
        let mut entries = {
            let conn = self.locked_conn();
            Self::visible_entries_locked(&conn, agent_id, &filter)?
        };
        // Oldest first, then id, so every later choice is deterministic.
        entries.sort_by(|a, b| {
            a.fact
                .created_at
                .cmp(&b.fact.created_at)
                .then_with(|| a.fact.id.cmp(&b.fact.id))
        });
        let scanned = entries.len();
        let mut automatic = Vec::new();
        let mut summary_lines = Vec::new();

        // (a) Exact duplicates: same normalized text, kind and scope.
        let mut exact: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
        for (index, entry) in entries.iter().enumerate() {
            exact
                .entry((
                    normalized(&entry.fact.content),
                    entry.fact.category.label().to_string(),
                    entry.fact.scope.label(),
                ))
                .or_default()
                .push(index);
        }
        let mut removed = BTreeSet::new();
        let mut merged_entries = Vec::new();
        if options.auto_merge_exact_duplicates {
            for group in exact.values().filter(|group| group.len() > 1) {
                let members: Vec<&StoredEntry> =
                    group.iter().map(|index| &entries[*index]).collect();
                let ids: Vec<uuid::Uuid> = members.iter().map(|entry| entry.fact.id).collect();
                let keep = representative(&members);
                let description = format!(
                    "merged {} exact duplicates of \"{}\"",
                    ids.len(),
                    short(&members[0].fact.content)
                );
                let mut change = AppliedChange {
                    change_id: String::new(),
                    kind: "merge_exact_duplicates".into(),
                    entries: ids.clone(),
                    result: None,
                    description: description.clone(),
                };
                if options.dry_run {
                    removed.extend(group.iter().skip(1).copied());
                } else {
                    let change_id = uuid::Uuid::new_v4().to_string();
                    let merged = self
                        .merge_entries(agent_id, &ids, keep, None, &change_id)
                        .await?;
                    change.change_id = change_id;
                    change.result = Some(merged.fact.id);
                    removed.extend(group.iter().copied());
                    merged_entries.push(merged);
                }
                summary_lines.push(description);
                automatic.push(change);
            }
        }
        let mut working: Vec<StoredEntry> = entries
            .into_iter()
            .enumerate()
            .filter(|(index, _)| !removed.contains(index))
            .map(|(_, entry)| entry)
            .collect();
        working.extend(merged_entries);

        // Vectors for the similarity steps.
        let mut vectors: Vec<Option<Vec<f32>>> = Vec::with_capacity(working.len());
        let mut skipped_unindexed = 0;
        for entry in &working {
            let vector = self.entry_vector(entry)?;
            if vector.is_none() {
                skipped_unindexed += 1;
            }
            vectors.push(vector);
        }
        let mut pairs: Vec<(usize, usize, u32)> = Vec::new();
        for first in 0..working.len() {
            let Some(first_vector) = &vectors[first] else {
                continue;
            };
            for second in first + 1..working.len() {
                if working[first].fact.scope != working[second].fact.scope {
                    continue;
                }
                let Some(second_vector) = &vectors[second] else {
                    continue;
                };
                let similarity = similarity_permille(first_vector, second_vector);
                if similarity
                    >= options
                        .contradiction_candidate_permille
                        .min(options.near_duplicate_permille)
                        .min(options.promotion_permille)
                {
                    pairs.push((first, second, similarity));
                }
            }
        }
        // Most similar first, so the judge budget goes to the likeliest pairs.
        pairs.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| (a.0, a.1).cmp(&(b.0, b.1))));

        let mut planned: Vec<PlannedProposal> = Vec::new();

        // (c) Contradictions. Checked before near-duplicate merging because
        // two contradicting statements are usually very similar.
        let mut contradicting = BTreeSet::new();
        let mut judge_calls = 0;
        for &(first, second, similarity) in &pairs {
            if similarity < options.contradiction_candidate_permille
                || judge_calls >= options.max_judge_calls
            {
                continue;
            }
            judge_calls += 1;
            let (a, b) = (&working[first].fact, &working[second].fact);
            if judge.compare(a, b).await != JudgeVerdict::Contradiction {
                continue;
            }
            contradicting.insert((first, second));
            let both_trusted = a.trust == MemoryTrust::Trusted && b.trust == MemoryTrust::Trusted;
            // Prefer a newer user-backed entry over an older unconfirmed one.
            // Nothing else is chosen for the user.
            let suggested_keep = if both_trusted {
                None
            } else if a.is_user_backed() && a.updated_at >= b.updated_at {
                Some(a.id)
            } else if b.is_user_backed() && b.updated_at >= a.updated_at {
                Some(b.id)
            } else {
                None
            };
            let (kind, description) = match suggested_keep {
                Some(keep) => (
                    ProposalKind::ResolveContradiction,
                    format!(
                        "\"{}\" contradicts \"{}\"; suggest keeping the newer user-backed entry {keep}",
                        short(&a.content),
                        short(&b.content)
                    ),
                ),
                None => (
                    ProposalKind::FlagContradiction,
                    format!(
                        "\"{}\" contradicts \"{}\"; {}",
                        short(&a.content),
                        short(&b.content),
                        if both_trusted {
                            "both are trusted, so the user must choose"
                        } else {
                            "no user-backed newer entry, so the user must choose"
                        }
                    ),
                ),
            };
            planned.push(PlannedProposal {
                kind,
                entries: vec![a.id, b.id],
                versions: vec![a.version, b.version],
                suggested_keep,
                description,
            });
        }

        // (b) Near-duplicates of the same kind.
        let mut near = UnionFind::new(working.len());
        for &(first, second, similarity) in &pairs {
            if similarity >= options.near_duplicate_permille
                && working[first].fact.category == working[second].fact.category
                && !contradicting.contains(&(first, second))
            {
                near.union(first, second);
            }
        }
        for group in near.groups() {
            let members: Vec<&StoredEntry> = group.iter().map(|index| &working[*index]).collect();
            let keep = representative(&members);
            planned.push(PlannedProposal {
                kind: ProposalKind::MergeNearDuplicates,
                entries: members.iter().map(|entry| entry.fact.id).collect(),
                versions: members.iter().map(|entry| entry.fact.version).collect(),
                suggested_keep: Some(keep),
                description: format!(
                    "{} near-duplicates of \"{}\"; merge keeping the text of {keep}",
                    members.len(),
                    short(&members[0].fact.content)
                ),
            });
        }

        // (d) Staleness.
        for entry in &working {
            let fact = &entry.fact;
            if fact.confirmed_at.is_some() || options.stale_after_days == 0 {
                continue;
            }
            let reference = fact
                .last_used_at
                .map_or(fact.updated_at, |used| used.max(fact.updated_at));
            if (now - reference).num_days() < i64::from(options.stale_after_days) {
                continue;
            }
            let decayed = fact.confidence.saturating_sub(options.decay_step);
            if fact.trust == MemoryTrust::Untrusted && decayed < options.retract_floor {
                planned.push(PlannedProposal {
                    kind: ProposalKind::RetractStale,
                    entries: vec![fact.id],
                    versions: vec![fact.version],
                    suggested_keep: None,
                    description: format!(
                        "\"{}\" is untrusted, unused for {} days and at confidence {}; retract",
                        short(&fact.content),
                        (now - reference).num_days(),
                        fact.confidence
                    ),
                });
            } else if decayed != fact.confidence && options.auto_decay {
                let description = format!(
                    "confidence of \"{}\" lowered from {} to {decayed} (unused for {} days)",
                    short(&fact.content),
                    fact.confidence,
                    (now - reference).num_days()
                );
                let mut change = AppliedChange {
                    change_id: String::new(),
                    kind: "decay".into(),
                    entries: vec![fact.id],
                    result: None,
                    description: description.clone(),
                };
                if !options.dry_run {
                    let change_id = uuid::Uuid::new_v4().to_string();
                    self.revise_memory_inner(
                        agent_id,
                        fact.id,
                        &MemoryRevision {
                            content: None,
                            confidence: Some(decayed),
                        },
                        &MemoryActor::Consolidation,
                        false,
                        "decay",
                        Some(&change_id),
                    )?;
                    change.change_id = change_id;
                }
                summary_lines.push(description);
                automatic.push(change);
            }
        }

        // (e) Promotion of repeated lessons.
        let is_lesson = |fact: &Fact| {
            matches!(
                fact.category,
                FactCategory::Lesson | FactCategory::LearnedPattern
            )
        };
        let mut lessons = UnionFind::new(working.len());
        for &(first, second, similarity) in &pairs {
            if similarity >= options.promotion_permille
                && is_lesson(&working[first].fact)
                && is_lesson(&working[second].fact)
            {
                lessons.union(first, second);
            }
        }
        let mut lesson_groups = lessons.groups();
        for (index, entry) in working.iter().enumerate() {
            // A single entry that already stands for several merged lessons.
            if is_lesson(&entry.fact)
                && occurrences(&entry.fact) > 1
                && !lesson_groups.iter().any(|group| group.contains(&index))
            {
                lesson_groups.push(vec![index]);
            }
        }
        for group in lesson_groups {
            let members: Vec<&StoredEntry> = group.iter().map(|index| &working[*index]).collect();
            let seen: u32 = members.iter().map(|entry| occurrences(&entry.fact)).sum();
            if seen < options.promotion_min_occurrences {
                continue;
            }
            let keep = representative(&members);
            let keep_index = group
                .iter()
                .copied()
                .find(|index| working[*index].fact.id == keep)
                .unwrap_or(group[0]);
            let already_a_procedure = working.iter().enumerate().any(|(index, entry)| {
                entry.fact.category == FactCategory::Procedure
                    && entry.fact.scope == working[keep_index].fact.scope
                    && match (&vectors[index], &vectors[keep_index]) {
                        (Some(a), Some(b)) => {
                            similarity_permille(a, b) >= options.promotion_permille
                        }
                        _ => {
                            normalized(&entry.fact.content)
                                == normalized(&working[keep_index].fact.content)
                        }
                    }
            });
            if already_a_procedure {
                continue;
            }
            planned.push(PlannedProposal {
                kind: ProposalKind::PromoteProcedure,
                entries: members.iter().map(|entry| entry.fact.id).collect(),
                versions: members.iter().map(|entry| entry.fact.version).collect(),
                suggested_keep: Some(keep),
                description: format!(
                    "lesson \"{}\" was recorded {seen} times; create a procedure from it",
                    short(&working[keep_index].fact.content)
                ),
            });
        }

        // Record proposals, skipping any already pending or rejected.
        let mut proposals = Vec::new();
        let tenant = {
            let conn = self.locked_conn();
            Self::agent_tenant_locked(&conn, agent_id)?
        };
        for plan in planned {
            let proposal = MemoryProposal {
                id: uuid::Uuid::new_v4(),
                run_id,
                kind: plan.kind,
                entries: plan.entries,
                versions: plan.versions,
                suggested_keep: plan.suggested_keep,
                description: plan.description,
                status: ProposalStatus::Pending,
                created_at: now,
                change_id: None,
            };
            let key = fingerprint(proposal.kind, &proposal.entries);
            let conn = self.locked_conn();
            let known = conn
                .query_row(
                    "SELECT 1 FROM memory_proposals
                     WHERE tenant_id = ?1 AND fingerprint = ?2
                           AND status IN ('pending', 'rejected')",
                    params![tenant, key],
                    |_| Ok(()),
                )
                .optional()
                .map_err(failed)?
                .is_some();
            if known {
                continue;
            }
            if !options.dry_run {
                conn.execute(
                    "INSERT INTO memory_proposals
                         (id, agent_id, tenant_id, run_id, kind, fingerprint, proposal_json,
                          status, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
                    params![
                        proposal.id.to_string(),
                        agent_id.to_string(),
                        tenant,
                        run_id.to_string(),
                        proposal.kind.as_str(),
                        key,
                        serde_json::to_string(&proposal).map_err(failed)?,
                        now.to_rfc3339(),
                    ],
                )
                .map_err(failed)?;
            }
            summary_lines.push(format!("proposed: {}", proposal.description));
            proposals.push(proposal);
        }

        let merged = automatic
            .iter()
            .filter(|change| change.kind == "merge_exact_duplicates")
            .count();
        let decayed = automatic
            .iter()
            .filter(|change| change.kind == "decay")
            .count();
        let flagged = proposals
            .iter()
            .filter(|proposal| {
                matches!(
                    proposal.kind,
                    ProposalKind::FlagContradiction | ProposalKind::ResolveContradiction
                )
            })
            .count();
        let mut summary =
            format!(
            "Memory consolidation{}: examined {scanned} entries; merged {merged} groups of exact \
             duplicates; lowered the confidence of {decayed} unused entries; flagged {flagged} \
             contradictions; recorded {} proposals for review.",
            if options.dry_run { " (dry run, nothing changed)" } else { "" },
            proposals.len()
        );
        for line in &summary_lines {
            summary.push_str("\n- ");
            summary.push_str(line);
        }
        let report = ConsolidationReport {
            run_id,
            dry_run: options.dry_run,
            scanned,
            automatic,
            proposals,
            skipped_unindexed,
            summary,
        };
        if !options.dry_run {
            self.locked_conn()
                .execute(
                    "INSERT INTO memory_consolidation_runs
                         (id, agent_id, tenant_id, created_at, summary, report_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        run_id.to_string(),
                        agent_id.to_string(),
                        tenant,
                        now.to_rfc3339(),
                        report.summary,
                        serde_json::to_string(&report).map_err(failed)?,
                    ],
                )
                .map_err(failed)?;
        }
        Ok(report)
    }

    /// The stored vector of an entry, or a freshly computed one when the
    /// embedder is local. `None` when a remote embedder has not indexed it.
    fn entry_vector(&self, entry: &StoredEntry) -> Result<Option<Vec<f32>>, ContextError> {
        let stored = self
            .locked_conn()
            .query_row(
                "SELECT embedding_blob, embedding_model, embedding_version, embedding_dim
                 FROM facts WHERE id = ?1",
                [entry.fact.id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, Option<Vec<u8>>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(failed)?;
        if let Some((blob, model, version, dim)) = stored {
            if model == self.embedder.model_id()
                && version == i64::from(self.embedder.version())
                && dim == self.embedder.dim() as i64
            {
                if let Some(vector) = blob.as_deref().and_then(fact_index::decode) {
                    return Ok(Some(vector));
                }
            }
        }
        if self.embedder.is_remote() {
            return Ok(None);
        }
        Ok(self.embedder.embed_checked(&entry.fact.content).ok())
    }

    /// Replace `ids` with one entry whose text is that of `keep` (or
    /// `category` when a different kind is wanted). The result is trusted only
    /// when every input was, takes the lowest input confidence, and records
    /// its inputs as its source. The inputs are archived as superseded by it.
    async fn merge_entries(
        &self,
        agent_id: AgentId,
        ids: &[uuid::Uuid],
        keep: uuid::Uuid,
        category: Option<FactCategory>,
        change_id: &str,
    ) -> Result<StoredEntry, ContextError> {
        let sources = self.load_visible(agent_id, ids)?;
        let kept = sources
            .iter()
            .find(|entry| entry.fact.id == keep)
            .ok_or_else(|| failed("the entry to keep is not part of the merge"))?;
        let merged = self.combined_entry(agent_id, &sources, kept, category);
        let merged_id = merged.id;
        self.store_fact_with_change(agent_id, merged, "merge", "consolidation", Some(change_id))
            .await?;
        for source in &sources {
            self.archive_and_remove(
                agent_id,
                source.fact.id,
                MemoryStatus::Superseded { by: merged_id },
                &MemoryActor::Consolidation,
                false,
                "merge",
                Some(change_id),
            )?;
        }
        memory_store::load_entry(&self.locked_conn(), merged_id)?
            .ok_or_else(|| failed("merged memory entry vanished"))
    }

    fn load_visible(
        &self,
        agent_id: AgentId,
        ids: &[uuid::Uuid],
    ) -> Result<Vec<StoredEntry>, ContextError> {
        let conn = self.locked_conn();
        ids.iter()
            .map(|id| {
                Self::visible_entry_locked(&conn, agent_id, *id)?
                    .ok_or_else(|| failed(format!("memory entry {id} is no longer available")))
            })
            .collect()
    }

    fn combined_entry(
        &self,
        agent_id: AgentId,
        sources: &[StoredEntry],
        kept: &StoredEntry,
        category: Option<FactCategory>,
    ) -> Fact {
        let now = Utc::now();
        let all_trusted = sources
            .iter()
            .all(|entry| entry.fact.trust == MemoryTrust::Trusted);
        Fact {
            id: uuid::Uuid::new_v4(),
            content: kept.fact.content.clone(),
            category: category.unwrap_or_else(|| kept.fact.category.clone()),
            created_at: sources
                .iter()
                .map(|entry| entry.fact.created_at)
                .min()
                .unwrap_or(now),
            last_accessed_at: now,
            embedding: None,
            scope: kept.fact.scope.clone(),
            source: MemorySource::Consolidation {
                from: sources.iter().map(|entry| entry.fact.id).collect(),
            },
            source_session: None,
            source_agent: Some(agent_id),
            updated_at: now,
            // Conservative: a merge is never more certain than its least
            // certain input, and never more trusted than its least trusted.
            confidence: sources
                .iter()
                .map(|entry| entry.fact.confidence)
                .min()
                .unwrap_or(0),
            trust: if all_trusted {
                MemoryTrust::Trusted
            } else {
                MemoryTrust::Untrusted
            },
            status: MemoryStatus::Active,
            supersedes: None,
            use_count: sources.iter().map(|entry| entry.fact.use_count).sum(),
            last_used_at: sources
                .iter()
                .filter_map(|entry| entry.fact.last_used_at)
                .max(),
            confirmed_at: all_trusted.then_some(now),
            version: 1,
        }
    }

    /// Proposals of the agent's tenant, newest first. `status` filters by
    /// state; `None` lists all.
    pub fn list_memory_proposals(
        &self,
        agent_id: AgentId,
        status: Option<ProposalStatus>,
    ) -> Result<Vec<MemoryProposal>, ContextError> {
        let conn = self.locked_conn();
        let tenant = Self::agent_tenant_locked(&conn, agent_id)?;
        let mut statement = conn
            .prepare(
                "SELECT proposal_json, status, change_id FROM memory_proposals
                 WHERE tenant_id = ?1 ORDER BY created_at DESC, id ASC",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map([tenant], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(failed)?;
        let mut proposals = Vec::new();
        for row in rows {
            let (json, row_status, change_id) = row.map_err(failed)?;
            let mut proposal: MemoryProposal = serde_json::from_str(&json).map_err(failed)?;
            proposal.status = ProposalStatus::from_column(&row_status);
            proposal.change_id = change_id;
            if status.is_none_or(|wanted| wanted == proposal.status) {
                proposals.push(proposal);
            }
        }
        Ok(proposals)
    }

    fn pending_proposal(
        &self,
        agent_id: AgentId,
        proposal_id: uuid::Uuid,
    ) -> Result<MemoryProposal, ContextError> {
        self.list_memory_proposals(agent_id, None)?
            .into_iter()
            .find(|proposal| proposal.id == proposal_id)
            .ok_or_else(|| failed("memory proposal not found"))
            .and_then(|proposal| {
                if proposal.status == ProposalStatus::Pending {
                    Ok(proposal)
                } else {
                    Err(failed("memory proposal was already decided"))
                }
            })
    }

    fn resolve_proposal(
        &self,
        proposal_id: uuid::Uuid,
        status: ProposalStatus,
        change_id: Option<&str>,
    ) -> Result<(), ContextError> {
        self.locked_conn()
            .execute(
                "UPDATE memory_proposals SET status = ?1, resolved_at = ?2, change_id = ?3
                 WHERE id = ?4",
                params![
                    status.as_str(),
                    Utc::now().to_rfc3339(),
                    change_id,
                    proposal_id.to_string()
                ],
            )
            .map_err(failed)?;
        Ok(())
    }

    /// Reject a pending proposal. Nothing changes, and the same proposal is
    /// not made again by later passes.
    pub fn reject_memory_proposal(
        &self,
        agent_id: AgentId,
        proposal_id: uuid::Uuid,
    ) -> Result<(), ContextError> {
        self.pending_proposal(agent_id, proposal_id)?;
        self.resolve_proposal(proposal_id, ProposalStatus::Rejected, None)
    }

    /// Apply a pending proposal on the user's decision. `keep` chooses the
    /// entry to keep for a contradiction or a merge; it is required when the
    /// proposal has no suggestion. Fails without changing anything when an
    /// involved entry changed or disappeared since the proposal was made.
    pub async fn apply_memory_proposal(
        &self,
        agent_id: AgentId,
        proposal_id: uuid::Uuid,
        keep: Option<uuid::Uuid>,
    ) -> Result<AppliedChange, ContextError> {
        let proposal = self.pending_proposal(agent_id, proposal_id)?;
        let sources = self.load_visible(agent_id, &proposal.entries)?;
        if sources
            .iter()
            .zip(&proposal.versions)
            .any(|(entry, version)| entry.fact.version != *version)
        {
            return Err(failed(
                "memory proposal is out of date: an entry changed since it was made",
            ));
        }
        let keep = keep.or(proposal.suggested_keep);
        if let Some(keep) = keep {
            if !proposal.entries.contains(&keep) {
                return Err(failed("the entry to keep is not part of the proposal"));
            }
        }
        let change_id = uuid::Uuid::new_v4().to_string();
        let mut result = None;
        match proposal.kind {
            ProposalKind::MergeNearDuplicates => {
                let keep = keep.ok_or_else(|| failed("choose the entry whose text to keep"))?;
                let merged = self
                    .merge_entries(agent_id, &proposal.entries, keep, None, &change_id)
                    .await?;
                result = Some(merged.fact.id);
            }
            ProposalKind::ResolveContradiction | ProposalKind::FlagContradiction => {
                let keep = keep.ok_or_else(|| {
                    failed(
                        "this contradiction has no suggested resolution: choose the entry to keep",
                    )
                })?;
                for entry in sources.iter().filter(|entry| entry.fact.id != keep) {
                    self.archive_and_remove(
                        agent_id,
                        entry.fact.id,
                        MemoryStatus::Superseded { by: keep },
                        &MemoryActor::Consolidation,
                        false,
                        "resolve",
                        Some(&change_id),
                    )?;
                    self.locked_conn()
                        .execute(
                            "UPDATE facts SET supersedes = ?1 WHERE id = ?2",
                            params![entry.fact.id.to_string(), keep.to_string()],
                        )
                        .map_err(failed)?;
                }
                result = Some(keep);
            }
            ProposalKind::RetractStale => {
                for entry in &sources {
                    self.retract_memory_inner(
                        agent_id,
                        entry.fact.id,
                        "stale: unused and below the confidence floor",
                        &MemoryActor::Consolidation,
                        false,
                        "retract",
                        Some(&change_id),
                    )?;
                }
            }
            ProposalKind::PromoteProcedure => {
                let keep = keep.ok_or_else(|| failed("choose the lesson to promote"))?;
                let kept = sources
                    .iter()
                    .find(|entry| entry.fact.id == keep)
                    .ok_or_else(|| failed("the lesson to promote is not part of the proposal"))?;
                let procedure =
                    self.combined_entry(agent_id, &sources, kept, Some(FactCategory::Procedure));
                result = Some(procedure.id);
                self.store_fact_with_change(
                    agent_id,
                    procedure,
                    "promote",
                    "consolidation",
                    Some(&change_id),
                )
                .await?;
            }
        }
        self.resolve_proposal(proposal_id, ProposalStatus::Applied, Some(&change_id))?;
        Ok(AppliedChange {
            change_id,
            kind: proposal.kind.as_str().into(),
            entries: proposal.entries,
            result,
            description: proposal.description,
        })
    }

    /// Undo one applied consolidation change: entries it archived come back
    /// as they were, and entries it created are retracted. Returns the number
    /// of entries restored.
    pub async fn revert_memory_change(
        &self,
        agent_id: AgentId,
        change_id: &str,
    ) -> Result<usize, ContextError> {
        let (created, archived) = {
            let conn = self.locked_conn();
            let tenant = Self::agent_tenant_locked(&conn, agent_id)?;
            let mut statement = conn
                .prepare("SELECT id FROM facts WHERE origin_change = ?1 AND tenant_id = ?2")
                .map_err(failed)?;
            let created = statement
                .query_map(params![change_id, tenant], |row| row.get::<_, String>(0))
                .map_err(failed)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(failed)?;
            // The first version each entry had when the change archived it.
            let mut statement = conn
                .prepare(
                    "SELECT MIN(history_id) FROM fact_history
                     WHERE change_id = ?1 AND tenant_id = ?2 GROUP BY fact_id",
                )
                .map_err(failed)?;
            let archived = statement
                .query_map(params![change_id, tenant], |row| row.get::<_, i64>(0))
                .map_err(failed)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(failed)?;
            (created, archived)
        };
        if created.is_empty() && archived.is_empty() {
            return Err(failed("no applied memory change has that identifier"));
        }
        for id in created {
            let id: uuid::Uuid = id.parse().map_err(failed)?;
            self.retract_memory_inner(
                agent_id,
                id,
                "reverted consolidation change",
                &MemoryActor::Consolidation,
                false,
                "revert",
                None,
            )?;
        }
        let mut restored = 0;
        for history_id in archived {
            if let Some(fact) = self
                .restore_memory_inner(agent_id, history_id, "revert", None)
                .await?
            {
                self.locked_conn()
                    .execute(
                        "UPDATE facts SET supersedes = NULL WHERE supersedes = ?1",
                        [fact.id.to_string()],
                    )
                    .map_err(failed)?;
                restored += 1;
            }
        }
        Ok(restored)
    }

    /// Summaries of past consolidation passes of the agent's tenant, newest
    /// first, as `(run id, time, summary)`.
    pub fn memory_consolidation_summaries(
        &self,
        agent_id: AgentId,
        limit: usize,
    ) -> Result<Vec<(uuid::Uuid, DateTime<Utc>, String)>, ContextError> {
        let conn = self.locked_conn();
        let tenant = Self::agent_tenant_locked(&conn, agent_id)?;
        let mut statement = conn
            .prepare(
                "SELECT id, created_at, summary FROM memory_consolidation_runs
                 WHERE tenant_id = ?1 ORDER BY created_at DESC, id ASC LIMIT ?2",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map(
                params![tenant, i64::try_from(limit.clamp(1, 100)).unwrap_or(100)],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .map_err(failed)?;
        let mut summaries = Vec::new();
        for row in rows {
            let (id, created_at, summary) = row.map_err(failed)?;
            summaries.push((
                id.parse().map_err(failed)?,
                DateTime::parse_from_rfc3339(&created_at)
                    .map_err(failed)?
                    .with_timezone(&Utc),
                summary,
            ));
        }
        Ok(summaries)
    }
}

impl crate::AgentKernelImpl {
    /// Run a memory consolidation pass for `agent_id` and record it in the
    /// agent's audit log (action type `memory_consolidation`). See
    /// [`SqliteContextManager::consolidate_memory`].
    pub async fn consolidate_memory(
        &self,
        agent_id: AgentId,
        scope: Option<MemoryScope>,
        options: &ConsolidationOptions,
        judge: &dyn ConsolidationJudge,
    ) -> Result<ConsolidationReport, crate::KernelError> {
        use crate::observability::ObservabilityEngine;
        let report = self
            .context_manager
            .consolidate_memory(agent_id, scope, options, judge)
            .await
            .map_err(crate::KernelError::Context)?;
        self.observability.log_action(
            agent_id,
            crate::observability::AgentAction {
                id: report.run_id,
                action_type: "memory_consolidation".into(),
                description: report
                    .summary
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                resources_accessed: vec!["memory".into()],
                reasoning: None,
                plan_context: None,
                timestamp: Utc::now(),
            },
        );
        Ok(report)
    }
}
