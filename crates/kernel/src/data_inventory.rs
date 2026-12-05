//! Machine-readable inventory of every supported storage boundary.
//!
//! The SQLite catalog is enforced against the live schema by `context` tests.
//! Non-SQLite entries describe the kernel-owned file/process boundaries and
//! the external systems an operator must govern separately. Entries contain
//! policy metadata only; no path, credential, tenant identifier, or content is
//! read from the running system.

use serde::{Deserialize, Serialize};

/// Version of the public inventory document shape.
pub const STORAGE_DATA_INVENTORY_SCHEMA_VERSION: u32 = 1;

/// One static policy record used to build the owned public wire document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticDataInventoryEntry {
    pub id: &'static str,
    pub persistence: &'static str,
    pub owner: &'static str,
    pub tenant_key: &'static str,
    pub sensitivity: &'static str,
    pub retention: &'static str,
    pub encryption: &'static str,
    pub backup: &'static str,
    pub deletion: &'static str,
}

/// One non-secret policy entry returned to trusted system operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataInventoryEntry {
    pub id: String,
    pub persistence: String,
    pub owner: String,
    pub tenant_key: String,
    pub sensitivity: String,
    pub retention: String,
    pub encryption: String,
    pub backup: String,
    pub deletion: String,
}

impl From<&StaticDataInventoryEntry> for DataInventoryEntry {
    fn from(entry: &StaticDataInventoryEntry) -> Self {
        Self {
            id: entry.id.into(),
            persistence: entry.persistence.into(),
            owner: entry.owner.into(),
            tenant_key: entry.tenant_key.into(),
            sensitivity: entry.sensitivity.into(),
            retention: entry.retention.into(),
            encryption: entry.encryption.into(),
            backup: entry.backup.into(),
            deletion: entry.deletion.into(),
        }
    }
}

/// Complete, versioned storage-boundary policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDataInventory {
    pub schema_version: u32,
    pub database_schema_version: i64,
    pub entries: Vec<DataInventoryEntry>,
}

macro_rules! sqlite_entry {
    (
        $table:literal,
        $owner:literal,
        $tenant_key:literal,
        $sensitivity:literal,
        $retention:literal,
        $encryption:literal,
        $deletion:literal
    ) => {
        StaticDataInventoryEntry {
            id: concat!("sqlite/", $table),
            persistence: "durable-sqlite",
            owner: $owner,
            tenant_key: $tenant_key,
            sensitivity: $sensitivity,
            retention: $retention,
            encryption: concat!(
                "SQLCipher whole-database encryption when configured; otherwise ",
                $encryption
            ),
            backup: "included in every verified database backup",
            deletion: $deletion,
        }
    };
}

/// Canonical policy for every logical table or view owned by the kernel.
///
/// A schema-introspection regression compares this catalog with
/// `sqlite_schema`, excluding only SQLite's private FTS5 shadow tables.
pub const SQLITE_DATA_INVENTORY: &[StaticDataInventoryEntry] = &[
    sqlite_entry!(
        "contexts",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential prompt and context content",
        "until agent erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "facts",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential memory content and embeddings",
        "until explicit fact, agent, or tenant deletion",
        "not encrypted; owner-only database file permissions",
        "erase with fact, agent, or tenant and rebuild index"
    ),
    sqlite_entry!(
        "fact_index_generations",
        "agent",
        "agents.tenant_id via agent_id",
        "retrieval cache revision; no fact content",
        "until agent or tenant erasure",
        "same whole-database protection as facts",
        "erase after facts with agent or tenant"
    ),
    sqlite_entry!(
        "fact_history",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential archived memory versions and retraction reasons",
        "until entry erasure, agent erasure, or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with fact, agent, or tenant"
    ),
    sqlite_entry!(
        "memory_proposals",
        "agent",
        "agents.tenant_id via agent_id",
        "pending memory consolidation proposals; may quote memory content",
        "until agent or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "memory_consolidation_runs",
        "agent",
        "agents.tenant_id via agent_id",
        "consolidation pass summaries; may quote memory content",
        "until agent or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "conversations",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential conversation content",
        "until agent erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "conversations_fts",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential searchable conversation content",
        "until source conversation deletion",
        "not encrypted; owner-only database file permissions",
        "erase before source conversation"
    ),
    sqlite_entry!(
        "usage_log",
        "agent",
        "tenant_id and agent_id",
        "tenant metering and model metadata",
        "until agent or tenant erasure",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "erase subject rows; shared quota ledger remains"
    ),
    sqlite_entry!(
        "execution_context_snapshots",
        "tenant and referencing conversation branches",
        "tenant_id",
        "confidential shared execution history",
        "while reachable from at least one conversation branch",
        "not encrypted; owner-only database file permissions",
        "collect after the last reachable branch is erased; erase with tenant"
    ),
    sqlite_entry!(
        "conversation_snapshot_refs",
        "agent and tenant",
        "tenant_id and conversations.agent_id",
        "confidential execution-history ownership references",
        "until conversation, agent or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with conversation, agent or tenant"
    ),
    sqlite_entry!(
        "execution_snapshot_fts",
        "tenant and referencing conversation branches",
        "execution_context_snapshots.tenant_id via snapshot_id",
        "confidential searchable shared execution history",
        "while its immutable snapshot is reachable",
        "not encrypted; owner-only database file permissions",
        "erase with unreachable execution snapshot or tenant"
    ),
    sqlite_entry!(
        "execution_spill_blobs",
        "tenant and reachable snapshot branches",
        "tenant_id",
        "confidential immutable spilled context",
        "while a conversation snapshot or spill dependency remains reachable",
        "not encrypted; owner-only database file permissions",
        "collect after the last reachable branch is erased; erase with tenant"
    ),
    sqlite_entry!(
        "execution_spill_edges",
        "referencing immutable spill",
        "execution_spill_blobs.tenant_id via blob_id",
        "confidential spilled-context ownership references",
        "while its source immutable spill is reachable",
        "not encrypted; owner-only database file permissions",
        "erase with source spill or tenant"
    ),
    sqlite_entry!(
        "execution_snapshot_spills",
        "referencing execution snapshot",
        "execution_context_snapshots.tenant_id via snapshot_id",
        "confidential snapshot spill references",
        "while its execution snapshot is reachable",
        "not encrypted; owner-only database file permissions",
        "erase with execution snapshot or tenant"
    ),
    sqlite_entry!(
        "agent_kv",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential agent key/value content",
        "until key, agent, or tenant deletion",
        "not encrypted; owner-only database file permissions",
        "erase with key, agent, or tenant"
    ),
    sqlite_entry!(
        "context_spills",
        "agent and tenant",
        "tenant_id",
        "confidential spilled context content",
        "bounded per-agent retention, then agent or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "context_pressure",
        "agent",
        "agents.tenant_id via agent_id",
        "operational counters and last-error class",
        "until agent erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "context_snapshots",
        "agent",
        "agents.tenant_id via agent_id",
        "confidential context snapshot content",
        "until explicit snapshot, agent, or tenant deletion",
        "not encrypted; owner-only database file permissions",
        "erase with snapshot, agent, or tenant"
    ),
    sqlite_entry!(
        "generation_checkpoints",
        "agent and tenant",
        "tenant_id",
        "confidential prompts, partial output, and tool state",
        "bounded per-agent retention, then completion or erasure",
        "not encrypted; owner-only database file permissions",
        "erase with checkpoint, agent, or tenant"
    ),
    sqlite_entry!(
        "agents",
        "agent and tenant",
        "tenant_id",
        "agent identity, task, provider, clone lineage, and captured policy metadata",
        "until agent or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase last after owned child rows"
    ),
    sqlite_entry!(
        "loaded_package_instances",
        "agent and tenant",
        "tenant_id",
        "package identity and live instance metadata",
        "until agent, package, or tenant removal",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "package_trust_keys",
        "tenant",
        "tenant_id",
        "public package verification keys and validity metadata",
        "until revocation or tenant erasure",
        "public verification material; integrity protected by database",
        "erase with tenant"
    ),
    sqlite_entry!(
        "package_artifacts",
        "tenant",
        "tenant_id",
        "signed package archive, manifest, and publisher metadata",
        "until yank plus policy removal or tenant erasure",
        "signed but not confidential; database file permissions apply",
        "erase with tenant"
    ),
    sqlite_entry!(
        "package_installations",
        "tenant",
        "tenant_id",
        "installed package lock and dependency metadata",
        "until uninstall or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with tenant"
    ),
    sqlite_entry!(
        "package_install_history",
        "tenant",
        "tenant_id",
        "package transition history",
        "until tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with tenant"
    ),
    sqlite_entry!(
        "package_rate_limits",
        "tenant and user actor",
        "tenant_id",
        "pseudonymous actor rate-limit state",
        "until tenant erasure or user-actor deletion",
        "not encrypted; owner-only database file permissions",
        "erase tenant rows and erased user actor limiter"
    ),
    sqlite_entry!(
        "package_transparency",
        "tenant; user actor becomes pseudonymous after user erasure",
        "tenant_id",
        "signed package transparency metadata",
        "until tenant erasure",
        "hash chained but not confidential",
        "erase with tenant; retain pseudonymous actor on user erasure"
    ),
    sqlite_entry!(
        "package_audit",
        "tenant; user actor becomes pseudonymous after user erasure",
        "tenant_id",
        "package security audit metadata",
        "until tenant erasure",
        "hash chained but not confidential",
        "erase with tenant; retain pseudonymous actor on user erasure"
    ),
    sqlite_entry!(
        "operator_tunables",
        "system",
        "none",
        "global operational configuration",
        "until superseded; current record retained",
        "not confidential; database integrity and file permissions",
        "retain on tenant, user, and agent erasure"
    ),
    sqlite_entry!(
        "operator_tunable_audit",
        "system",
        "none",
        "global operator mutation audit",
        "indefinite until a future explicit audit-retention policy",
        "not confidential; database integrity and file permissions",
        "retain on tenant, user, and agent erasure"
    ),
    sqlite_entry!(
        "service_runtime",
        "system with optional agent reference",
        "none; optional agent reference",
        "service desired state and bounded failure metadata",
        "while service definition is managed",
        "not encrypted; owner-only database file permissions",
        "clear erased agent reference; retain system service state"
    ),
    sqlite_entry!(
        "service_history",
        "system with optional agent reference",
        "none; optional agent reference",
        "service transition and failure metadata",
        "bounded per-service history",
        "not encrypted; owner-only database file permissions",
        "clear erased agent reference; retain system history"
    ),
    sqlite_entry!(
        "tenants",
        "tenant",
        "tenant_id",
        "tenant identity metadata",
        "until tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase last after tenant-owned rows"
    ),
    sqlite_entry!(
        "users",
        "user and tenant",
        "tenant_id",
        "user identity and role metadata",
        "until user or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with user or tenant"
    ),
    sqlite_entry!(
        "api_keys",
        "user and tenant",
        "tenant_id",
        "credential digest and identity binding",
        "until revocation, user erasure, or tenant erasure",
        "one-way SHA-256 digest; database file otherwise not encrypted",
        "erase with revocation, user, or tenant"
    ),
    sqlite_entry!(
        "sessions",
        "user and tenant",
        "tenant_id",
        "session credential digest and identity binding",
        "until expiry, revocation, user erasure, or tenant erasure",
        "one-way SHA-256 digest; database file otherwise not encrypted",
        "erase with expiry/revocation, user, or tenant"
    ),
    sqlite_entry!(
        "quota_epoch_floor",
        "system",
        "none",
        "global accounting epoch metadata",
        "indefinite enforcement floor",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "retain"
    ),
    sqlite_entry!(
        "quota_epochs",
        "system plus tenant and agent scopes",
        "scope_key contains stable tenant/cgroup scope",
        "resource usage and quota aggregates",
        "indefinite until a future accounting-retention policy",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "erase subject cgroup scopes; retain shared scopes"
    ),
    sqlite_entry!(
        "quota_receipts",
        "system",
        "scope links carry tenant and agent ownership",
        "provider usage, cost, model, and idempotency metadata",
        "indefinite enforcement and reconciliation record",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "retain non-content accounting receipt"
    ),
    sqlite_entry!(
        "quota_receipt_scopes",
        "system plus tenant and agent scopes",
        "scope_key contains stable tenant/cgroup scope",
        "resource-accounting scope linkage",
        "with referenced quota receipt",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "erase subject cgroup scopes"
    ),
    sqlite_entry!(
        "quota_refunded_receipts",
        "system",
        "none",
        "non-content accounting idempotency tombstone",
        "indefinite to prevent duplicate refunds",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "retain"
    ),
    sqlite_entry!(
        "quota_migration_fence",
        "system",
        "none",
        "schema migration fence metadata",
        "indefinite",
        "HMAC-authenticated; plaintext mode exposes the integrity secret",
        "retain"
    ),
    sqlite_entry!(
        "accounting_integrity",
        "system",
        "none",
        "secret HMAC key and authenticated enforcement-state root",
        "for database lifetime",
        "plaintext mode exposes the secret and detects corruption only",
        "retain with the protected accounting rows"
    ),
    sqlite_entry!(
        "accounting_events",
        "system; record keys are keyed pseudonymous digests",
        "none",
        "append-only authenticated usage and quota mutation digests",
        "for database lifetime",
        "HMAC-authenticated pseudonymous digests; plaintext mode exposes the integrity secret",
        "retain non-identifying integrity chain"
    ),
    sqlite_entry!(
        "cluster_node_identity",
        "system",
        "none",
        "node Ed25519 private key and identity metadata",
        "for installation lifetime or explicit node re-provisioning",
        "not encrypted; owner-only database file permissions",
        "retain; rotate only through explicit recovery procedure"
    ),
    sqlite_entry!(
        "cluster_node_control",
        "system",
        "none",
        "node availability and profile metadata",
        "current state for installation lifetime",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "cluster_node_control_audit",
        "system",
        "none",
        "node-control audit metadata",
        "indefinite until an explicit audit-retention policy",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "cluster_membership_authority",
        "system",
        "none",
        "membership authority public verification key",
        "for authority lifetime and verification history",
        "public verification material; integrity protected by database",
        "retain"
    ),
    sqlite_entry!(
        "cluster_join_challenges",
        "system",
        "none",
        "short-lived authentication challenge material",
        "until expiry or successful reconciliation",
        "not encrypted; owner-only database file permissions",
        "expire and remove during reconciliation"
    ),
    sqlite_entry!(
        "cluster_members",
        "system",
        "none",
        "node public identity, profile, and membership state",
        "until membership removal or authority reset",
        "public identity metadata; integrity protected by database",
        "retain until explicit membership removal"
    ),
    sqlite_entry!(
        "cluster_membership_audit",
        "system",
        "none",
        "cluster membership audit metadata",
        "indefinite until an explicit audit-retention policy",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "cluster_agent_ownership",
        "system",
        "agent UUID and durable node UUID",
        "current ownership lease, monotonically increasing fencing token, and release tombstone",
        "for cluster lifetime",
        "not confidential; database integrity and file permissions",
        "retain fencing tombstone until cluster retirement"
    ),
    sqlite_entry!(
        "cluster_agent_ownership_audit",
        "system",
        "agent UUID and durable node UUID",
        "ownership claim, transfer, renewal, and release audit metadata",
        "indefinite until an explicit audit-retention policy",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "cluster_agent_mutation_fences",
        "system",
        "agent UUID and durable node UUID",
        "destination-enforced highest accepted ownership token and retirement tombstone",
        "for cluster lifetime",
        "not confidential; database integrity and file permissions",
        "retain fencing tombstone until cluster retirement"
    ),
    sqlite_entry!(
        "cluster_agent_mutation_fence_audit",
        "system",
        "agent UUID and durable node UUID",
        "destination fence installation and retirement audit metadata",
        "indefinite until an explicit audit-retention policy",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "cluster_raft_meta",
        "system",
        "none",
        "consensus vote, committed pointer, and purged-log pointer",
        "for cluster lifetime",
        "not confidential; consensus integrity protected by database durability",
        "retain consensus safety state"
    ),
    sqlite_entry!(
        "cluster_raft_log",
        "system",
        "none",
        "serialized consensus membership and authority commands",
        "until quorum-safe snapshot compaction",
        "may contain cluster identity and routing metadata; database confidentiality and integrity apply",
        "purge only after durable snapshot compaction"
    ),
    sqlite_entry!(
        "cluster_raft_state",
        "system",
        "none",
        "last applied consensus identity, membership, sequencing state, and idempotency receipts",
        "for cluster lifetime",
        "may contain cluster identity and routing metadata; database confidentiality and integrity apply",
        "retain applied consensus state"
    ),
    sqlite_entry!(
        "cluster_raft_snapshot",
        "system",
        "none",
        "complete serialized consensus state-machine snapshot",
        "current snapshot until atomically superseded",
        "may contain cluster identity and routing metadata; database confidentiality and integrity apply",
        "replace atomically after snapshot installation"
    ),
    sqlite_entry!(
        "storage_meta",
        "system",
        "none",
        "installation identity and schema compatibility metadata",
        "for database lifetime",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "schema_migrations",
        "system",
        "none",
        "applied migration ledger",
        "for database lifetime",
        "not confidential; database integrity and file permissions",
        "retain"
    ),
    sqlite_entry!(
        "run_receipts",
        "agent+tenant",
        "tenant_id; agents.tenant_id via agent_id",
        "signed run audit records: agent identity, tool names, gate reasons and content digests; redacted content previews only when receipts.include_content is enabled",
        "until agent or tenant erasure",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "receipt_signing_keys",
        "system",
        "none",
        "public halves of the keys that have signed run receipts, with where each was held and when it was active",
        "for database lifetime",
        "not confidential; public keys only",
        "retain"
    ),
    sqlite_entry!(
        "approval_rules",
        "agent+tenant",
        "tenant_id; agents.tenant_id via agent_id",
        "session approval rules: tool name, argument matcher (command prefix, path prefix or contract digest) and a pseudonymous creator digest",
        "until agent or tenant erasure; revoked when the thread ends or the runtime restarts",
        "not encrypted; owner-only database file permissions",
        "erase with agent or tenant"
    ),
    sqlite_entry!(
        "deletion_receipts",
        "system",
        "none; receipts intentionally omit subject identifiers",
        "privacy-safe deletion proof and per-table counts",
        "indefinite until an explicit receipt-retention policy",
        "not confidential; no subject or content identifiers",
        "retain non-identifying proof"
    ),
];

macro_rules! boundary_entry {
    (
        $id:literal,
        $persistence:literal,
        $owner:literal,
        $tenant_key:literal,
        $sensitivity:literal,
        $retention:literal,
        $encryption:literal,
        $backup:literal,
        $deletion:literal
    ) => {
        StaticDataInventoryEntry {
            id: $id,
            persistence: $persistence,
            owner: $owner,
            tenant_key: $tenant_key,
            sensitivity: $sensitivity,
            retention: $retention,
            encryption: $encryption,
            backup: $backup,
            deletion: $deletion,
        }
    };
}

/// File, process-memory, and external boundaries outside logical SQLite rows.
pub const NON_SQLITE_DATA_INVENTORY: &[StaticDataInventoryEntry] = &[
    boundary_entry!(
        "file/sqlite-wal-and-shm",
        "durable-file-sidecar",
        "system",
        "same mixed tenancy as database",
        "may contain any recently committed database page",
        "for active database lifetime; checkpointed by SQLite",
        "encrypted with the database by SQLCipher when configured; otherwise owner-only file permissions",
        "not copied directly; online backup consolidates committed state",
        "removed only with an offline database retirement"
    ),
    boundary_entry!(
        "file/storage-encryption-key",
        "durable-file",
        "system operator",
        "none",
        "cryptographic secret protecting database, WAL, and encrypted backups",
        "retain through database and dependent-backup lifetime",
        "owner-only Unix permissions; raw key bytes never enter SQL text",
        "never embedded in or copied with database backups",
        "rotate offline; retire only after every dependent backup expires"
    ),
    boundary_entry!(
        "file/receipt-signing-key",
        "durable-file",
        "system",
        "none",
        "Ed25519 private key that signs run receipts for this installation",
        "for installation lifetime; receipts signed by a lost key stay verifiable with its exported public key",
        "owner-only Unix permissions; never serialized over the wire",
        "not copied with database backups; export the public key to verify receipts elsewhere",
        "removing it starts a new signing identity on next use"
    ),
    boundary_entry!(
        "file/checkpoints",
        "durable-file",
        "agent",
        "none",
        "prior content of workspace files an agent changed or deleted, plus step metadata",
        "until evicted by the store or record limits, or erased with the agent or tenant",
        "not encrypted; owner-only Unix permissions under the data directory",
        "not copied with database backups",
        "removed by agent or tenant erasure; bounded by oldest-first eviction"
    ),
    boundary_entry!(
        "file/operator-configuration",
        "durable-file",
        "system operator",
        "none",
        "may contain cleartext provider API keys and policy paths",
        "until operator replacement or decommissioning",
        "not application-encrypted; operator must enforce owner-only storage",
        "excluded from database backup; recover separately",
        "operator-owned secure deletion"
    ),
    boundary_entry!(
        "file/tls-private-key",
        "durable-file",
        "system operator",
        "none",
        "cryptographic secret",
        "until certificate rotation or decommissioning",
        "not application-encrypted; operator secret-store responsibility",
        "excluded from database backup; recover separately",
        "operator rotation and secure deletion"
    ),
    boundary_entry!(
        "file/backup-signing-private-key",
        "durable-file",
        "system operator",
        "none",
        "cryptographic secret",
        "until signer rotation or decommissioning",
        "owner-only Unix permissions; not otherwise encrypted",
        "never embedded in or copied with a backup",
        "operator rotation and secure deletion after recovery window"
    ),
    boundary_entry!(
        "file/backup-public-trust-root",
        "durable-file",
        "independent recovery operator",
        "none",
        "public verification key and key identifier",
        "retain for every backup signed by the key",
        "public material; integrity and independent custody required",
        "retained separately from the backup failure domain",
        "remove only after every dependent backup expires"
    ),
    boundary_entry!(
        "file/backup-recovery-anchor",
        "durable-file",
        "independent recovery operator",
        "none",
        "public exact backup identity, timestamp, size, hashes, and signing-key identity",
        "retain for every recovery point the operator intends to preserve",
        "public material; integrity, ordering, and independent custody required",
        "must be retained outside the pinned backup failure domain",
        "replace or remove only under the independent recovery-point retention policy"
    ),
    boundary_entry!(
        "file/published-database-backups",
        "durable-file",
        "system operator",
        "same mixed tenancy as database snapshot",
        "contains all database sensitivity classes",
        "configured keep-latest and maximum-age policy",
        "inherits SQLCipher encryption and key id from encrypted source; optional Ed25519 authenticity is independent",
        "is the local backup artifact",
        "confirmed retention or fail-closed complete managed-root purge before subject erasure; remote copies are separate"
    ),
    boundary_entry!(
        "file/corrupt-recovery-journal-and-quarantine",
        "durable-file-and-directory",
        "system operator",
        "same mixed tenancy as database and SQLite sidecars",
        "the journal contains non-secret recovery identity and hashes; quarantine may contain every database sensitivity class",
        "journal until qualified recovery or completed rollback; quarantine until independent operator acceptance",
        "owner-only permissions; quarantined files inherit source SQLCipher encryption when configured, otherwise may be plaintext",
        "not automatically backed up; quarantine is forensic recovery evidence",
        "operator-owned secure deletion after recovered state and evidence are independently accepted"
    ),
    boundary_entry!(
        "file/portable-storage-transfer-bundles",
        "durable-file",
        "system operator",
        "same mixed tenancy as complete database",
        "contains every database sensitivity class and database-resident integrity secret",
        "temporary operator-controlled transfer lifetime",
        "intentionally plaintext with owner-only permissions; operator must use encrypted media and trusted transport",
        "not automatically backed up; this is a full-installation transfer artifact",
        "operator-owned secure deletion after verified import; storage media may retain blocks"
    ),
    boundary_entry!(
        "file/service-definitions",
        "durable-file",
        "system operator",
        "none",
        "service task and policy configuration",
        "while service is configured",
        "not application-encrypted; operator file permissions",
        "excluded from database backup; recover separately",
        "operator-owned deletion"
    ),
    boundary_entry!(
        "file/managed-agent-workspaces",
        "durable-file",
        "agent and tenant",
        "workspace assignment derived from agent tenant",
        "potentially confidential tool input and output",
        "sandbox/workspace policy; no kernel-wide retention guarantee",
        "host or rootless-container isolation; not application-encrypted",
        "excluded from database backup",
        "sandbox cleanup or explicit external workspace policy"
    ),
    boundary_entry!(
        "file/on-device-models",
        "durable-file",
        "system operator",
        "none",
        "operator-provisioned model artifacts",
        "until model replacement or decommissioning",
        "not confidential by kernel policy; digest/format validation applies",
        "excluded from database backup",
        "operator-owned deletion"
    ),
    boundary_entry!(
        "ephemeral/agent-runtime",
        "ephemeral-memory",
        "agent and tenant",
        "live agent tenant binding",
        "tasks, active context, outputs, and lifecycle state",
        "until coordinated stop/erasure or process exit",
        "process memory only; no application memory encryption",
        "not backed up directly; committed state is in SQLite",
        "coordinated lifecycle cleanup or process exit"
    ),
    boundary_entry!(
        "ephemeral/fact-index-cache",
        "ephemeral-memory",
        "agent and tenant",
        "durable agent fact revision",
        "confidential fact content, embeddings and last-access metadata",
        "bounded 16-agent/512 MiB cache; eviction, fact deletion, subject erasure or exit",
        "process memory only; no application memory encryption",
        "not backed up; authoritative rows remain in SQLite",
        "drop on fact deletion and successful subject erasure; warm after revision change"
    ),
    boundary_entry!(
        "ephemeral/scheduler-and-admission",
        "ephemeral-memory",
        "system with tenant and agent scopes",
        "live scope and agent identifiers",
        "queue positions, permits, usage estimates, and cancellation state",
        "until request completion/cancellation or process exit",
        "process memory only",
        "not backed up; durable quota receipts cover committed accounting",
        "RAII release, coordinated cleanup, or process exit"
    ),
    boundary_entry!(
        "ephemeral/credential-leases-and-auth-cache",
        "ephemeral-memory",
        "user and tenant",
        "credential-bound principal",
        "credential digests, principal identity, leases, and revocation state",
        "until lease drain, revocation, erasure, or process exit",
        "process memory only; raw presented secret is not retained",
        "not backed up",
        "credential drain/eviction or process exit"
    ),
    boundary_entry!(
        "ephemeral/provider-routing-state",
        "ephemeral-memory",
        "system with tenant request association",
        "request tenant while in flight",
        "health, circuit, retry, failover, request, and usage state",
        "until bounded health window/request completion or process exit",
        "process memory only; diagnostics are redacted",
        "not backed up; reconciled accounting is durable",
        "request completion, circuit reset, or process exit"
    ),
    boundary_entry!(
        "ephemeral/observability",
        "ephemeral-memory",
        "system",
        "bounded labels omit tenant and content identifiers",
        "metrics counters, bounded diagnostics, and audit broadcast events",
        "process lifetime unless an operator exports them",
        "process memory only; redaction and bounded-cardinality policy",
        "not backed up by Starlings",
        "process exit; exported copies follow sink policy"
    ),
    boundary_entry!(
        "ephemeral/stream-and-cancellation-buffers",
        "ephemeral-memory",
        "agent and tenant request",
        "authenticated request binding",
        "partial model output, tool events, request ids, and cancellation handles",
        "until terminal frame, cancellation, timeout, or disconnect",
        "process memory and encrypted transport when TLS is configured",
        "not backed up; explicit checkpoints are durable",
        "terminal cleanup or process exit"
    ),
    boundary_entry!(
        "ephemeral/sandbox-runtime",
        "ephemeral-process",
        "agent and tenant",
        "sandbox owner agent tenant",
        "process metadata, namespaces, cgroups, mounts, and tool I/O",
        "until coordinated agent/tool cleanup or process exit",
        "rootless-container isolation; host memory is not encrypted",
        "not backed up",
        "forced cleanup on cancellation/stop/erasure or process exit"
    ),
    boundary_entry!(
        "external/workspace-copies-and-mounts",
        "external-system",
        "external storage operator and requesting tenant",
        "external workspace policy and requesting tenant",
        "tool inputs, outputs, repository content, and generated artifacts",
        "external workspace retention policy",
        "external transport and storage policy; outside kernel control",
        "excluded from Starlings backup",
        "external workspace deletion policy; not erased by local hot-delete"
    ),
    boundary_entry!(
        "external/provider-request-and-retention",
        "external-system",
        "provider account and requesting tenant",
        "provider policy and request tenant",
        "prompts, tool schemas, model outputs, and provider metadata",
        "provider contract and account policy",
        "provider transport/storage policy; outside kernel control",
        "excluded from Starlings backup",
        "provider-side deletion/export policy; not erased by local hot-delete"
    ),
    boundary_entry!(
        "external/remote-backup-copies",
        "external-system",
        "recovery operator",
        "same mixed tenancy as database snapshot",
        "contains all database sensitivity classes",
        "operator object-store lifecycle policy; CLI publication requires versioned COMPLIANCE retention",
        "source SQLCipher policy plus TLS; independently trusted signed manifest proves authenticity",
        "external disaster-recovery copy",
        "external lifecycle/deletion policy; exact-version receipt supports recovery but copies are not erased locally"
    ),
    boundary_entry!(
        "external/log-metric-and-trace-sinks",
        "external-system",
        "system operator",
        "export configuration; kernel labels are tenant-safe by contract",
        "redacted operational telemetry",
        "external sink retention policy",
        "transport and storage policy of external sink",
        "excluded from Starlings backup",
        "external sink deletion policy"
    ),
    boundary_entry!(
        "external/container-model-and-package-registries",
        "external-system",
        "system operator or publisher",
        "none unless external registry adds tenancy",
        "images, models, packages, signatures, and provenance",
        "external registry policy",
        "registry policy; signed/digest-pinned artifacts where supported",
        "excluded from database backup",
        "external registry lifecycle policy"
    ),
    boundary_entry!(
        "external/browser-peripheral-and-tool-services",
        "external-system",
        "external service account and requesting tenant",
        "external integration policy",
        "tool inputs, outputs, sessions, cookies, and device state",
        "external integration policy",
        "external transport/storage policy",
        "excluded from Starlings backup",
        "external integration deletion policy; not erased locally"
    ),
];

/// Build the stable, owned public document without inspecting runtime content.
pub fn storage_data_inventory() -> StorageDataInventory {
    StorageDataInventory {
        schema_version: STORAGE_DATA_INVENTORY_SCHEMA_VERSION,
        database_schema_version: crate::schema::CURRENT_SCHEMA_VERSION,
        entries: SQLITE_DATA_INVENTORY
            .iter()
            .chain(NON_SQLITE_DATA_INVENTORY.iter())
            .map(DataInventoryEntry::from)
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn inventory_is_unique_complete_bounded_and_json_roundtrips() {
        let inventory = storage_data_inventory();
        assert_eq!(
            inventory.schema_version,
            STORAGE_DATA_INVENTORY_SCHEMA_VERSION
        );
        assert_eq!(
            inventory.database_schema_version,
            crate::schema::CURRENT_SCHEMA_VERSION
        );

        let mut ids = BTreeSet::new();
        for entry in &inventory.entries {
            assert!(ids.insert(entry.id.as_str()), "duplicate id {}", entry.id);
            assert!(entry.id.len() <= 96, "{} id is unbounded", entry.id);
            for (field, value) in [
                ("persistence", &entry.persistence),
                ("owner", &entry.owner),
                ("tenant_key", &entry.tenant_key),
                ("sensitivity", &entry.sensitivity),
                ("retention", &entry.retention),
                ("encryption", &entry.encryption),
                ("backup", &entry.backup),
                ("deletion", &entry.deletion),
            ] {
                assert!(!value.trim().is_empty(), "{} has no {field}", entry.id);
                assert!(
                    value.len() <= 192,
                    "{} {field} exceeds the public bound",
                    entry.id
                );
            }
        }
        for persistence in [
            "durable-sqlite",
            "durable-file",
            "ephemeral-memory",
            "ephemeral-process",
            "external-system",
        ] {
            assert!(
                inventory
                    .entries
                    .iter()
                    .any(|entry| entry.persistence == persistence),
                "missing {persistence} boundary"
            );
        }
        assert!(
            inventory
                .entries
                .iter()
                .any(|entry| entry.encryption.contains("not encrypted")),
            "the inventory must expose unresolved encryption boundaries"
        );

        let encoded = serde_json::to_vec(&inventory).unwrap();
        assert!(encoded.len() < 128 * 1024);
        let decoded: StorageDataInventory = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, inventory);
    }

    #[test]
    fn external_boundary_qualification_contract_matches_inventory() {
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../../../config/external-data-boundaries.json"
        ))
        .unwrap();
        assert_eq!(contract["schema_version"], 1);
        assert_eq!(
            contract["profile_id"],
            "single-node-linux-rootless-container-cli"
        );
        let contract_ids: BTreeSet<&str> = contract["boundaries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["boundary_id"].as_str().unwrap())
            .collect();
        let inventory = storage_data_inventory();
        let inventory_ids: BTreeSet<&str> = inventory
            .entries
            .iter()
            .filter(|entry| entry.persistence == "external-system")
            .map(|entry| entry.id.as_str())
            .collect();
        assert_eq!(
            contract_ids, inventory_ids,
            "every external data boundary must have one qualification disposition"
        );
    }
}
