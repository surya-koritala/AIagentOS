# Migrating from AI Agent OS to Starlings

The project was renamed from AI Agent OS to Starlings. This page lists every
name that changed and what an existing installation has to do.

## What changed

| Before | After |
|---|---|
| `agent` | `starlings` |
| `agentctl` | `starlingsctl` |
| `agent-server` | `starlings-server` |
| `agent-tui` | `starlings-tui` |
| `agent-code` | `starlings-code` |
| `AGENT_SERVER_*`, `AGENT_LOG_FORMAT` | `STARLINGS_SERVER_*`, `STARLINGS_LOG_FORMAT` |
| `AGENTOS_*` | `STARLINGS_*` |
| `agentos_*` metrics, `AgentOS*` alerts | `starlings_*`, `Starlings*` |
| `agentos::*` log targets | `starlings::*` |
| container user, volumes and paths named `agentos` | `starlings` |
| crates `agent-cli`, `agent-sdk`, `agent-tui`, `kernel`, `adapters`, `resources` | `starlings-cli`, `starlings-sdk`, `starlings-tui`, `starlings-kernel`, `starlings-adapters`, `starlings-resources` |
| desktop identifier `com.agentos.desktop` | `com.starlings.desktop` |
| MCP method `agentos/authenticate` | `starlings/authenticate` |
| repository `surya-koritala/AIagentOS` | `surya-koritala/starlings` |
| database file `agent_os.db` (with its `-wal`/`-shm`, `.lock` and recovery companions) | `starlings.db` |
| backup format 2: `agent_os.db` snapshot, `AIAGENTOS-BACKUP-MANIFEST-V1/V2` signing domains | backup format 3: `starlings.db` snapshot, `STARLINGS-BACKUP-MANIFEST-V3` signing domain |
| backup-root lock `.agentos-backup.lock` | `.starlings-backup.lock` |
| remote object metadata key `x-amz-meta-agentos-sha256` | `x-amz-meta-starlings-sha256` |
| delegated-authority proof version 1, domain `AIagentOS delegated authority command v1` | version 2, domain `Starlings delegated authority command v2` |
| join-challenge derivation prefix `AIagentOS replicated join challenge v1` | `Starlings replicated join challenge v1` |

The old metric names and binary names are not emitted or installed any more.
Update dashboards, alert rules and scripts when you upgrade. `AGENT_ID` and
other variables that describe an agent rather than the product keep their
names.

### Old environment variable names (deprecated, still read)

Operator-facing environment variables are still read under their old names,
so an existing service file keeps working after the upgrade. When only the old
name is set its value is used and the process prints one warning per variable
to standard error (`warning: environment variable AGENTOS_ADDR is deprecated;
rename it to STARLINGS_ADDR …`). When both names are set the `STARLINGS_*`
value is used and the warning says the old one is ignored. Rename them at your
convenience; the old names will be removed in a future release.

| Read by | New name | Old name still accepted |
|---|---|---|
| `starlings-server` | `STARLINGS_SERVER_UNIX`, `_TOKEN`, `_TLS_CERT`, `_TLS_KEY`, `_TLS_CLIENT_CA`, `_TLS_CLIENT_CRL`, `_TLS_RELOAD_TRIGGER`, `_TLS_RELOAD_INTERVAL_SECONDS`, `_ALLOW_INSECURE_REMOTE`, `_CONFIG`, `_METRICS_ADDR` | `AGENT_SERVER_*` with the same suffix |
| `starlingsctl`, `starlings-tui` | `STARLINGS_SERVER_TOKEN` | `AGENT_SERVER_TOKEN` |
| `starlings`, `starlings-server` logging | `STARLINGS_LOG_FORMAT` | `AGENT_LOG_FORMAT` |
| SDK clients | `STARLINGS_ADDR`, `STARLINGS_CONNECT_TIMEOUT_MS`, `STARLINGS_TLS_CA`, `STARLINGS_TLS_SERVER_NAME` | `AGENTOS_*` with the same suffix |
| on-device provider | `STARLINGS_GGUF_MODEL`, `_TOKENIZER`, `_PROVIDER_ID`, `_MODEL_ID`, `_MAX_NEW_TOKENS`, `_TEMPERATURE`, `_MAX_CONTEXT_TOKENS`, `_MAX_MODEL_BYTES`, `_CHAT_TEMPLATE` | `AGENTOS_*` with the same suffix |
| container entrypoint | `STARLINGS_LLM_PROVIDER`, `STARLINGS_MODEL`, `STARLINGS_BACKUP_*`, `STARLINGS_STORAGE_*` | `AGENTOS_*` with the same suffix |
| `scripts/quickstart.sh` | `STARLINGS_SERVER_PORT` | `AGENTOS_SERVER_PORT` |

The full list for the Rust binaries is `LEGACY_ENV_ALIASES` in
`crates/kernel/src/config/legacy_env.rs`. Variables that only drive this
repository's own tests, crash harnesses and qualification workflows
(`STARLINGS_TEST_*`, `STARLINGS_*_QUALIFICATION_*`, `STARLINGS_NETWORK_*` and
similar) have no old-name fallback: nothing outside the repository sets them.

## What still works without changes

- **Configuration and data directories.** An installation that only has the
  old `ai-agent-os` directory under the platform config or data root keeps
  using it. New installations use `starlings`.
- **Signed `.agent` packages** written before the rename still verify. New
  packages are written with the Starlings archive magic and signing domain; the
  two cannot be swapped without invalidating the signature.
- **Managed sandbox workspaces** marked by an older build stay recognised.
- **MCP clients** that still call `agentos/authenticate` are accepted.

### Stored and signed formats: write new, read old

Everything a current build writes uses the Starlings names. Data written by
an older build keeps loading and verifying, and is never rewritten in place.

- **Existing databases.** A data directory that contains `agent_os.db` and no
  `starlings.db` keeps using `agent_os.db` where it is, together with its
  `-wal`/`-shm` sidecars, its `agent_os.db.lock` lease and its corrupt-recovery
  journal, staging and quarantine names. The file is not moved or copied:
  renaming a live WAL database is not atomic across its sidecars. New data
  directories get `starlings.db`. If both files exist, `starlings.db` is used
  and `agent_os.db` is ignored. To adopt the new name on an existing
  installation, stop the server, checkpoint, and rename the database (and any
  remaining sidecars) yourself; this is optional. Commands that take a
  database path (`storage-encrypt`, `storage-key-rotate`,
  `storage-portable-export`, …) work on whichever file you name.
- **Existing backups.** Backups of formats 1 and 2 (the `agent_os.db` snapshot
  and the `AIAGENTOS-BACKUP-MANIFEST-V1`/`-V2` signing domains) still verify,
  produce and match recovery anchors, restore, recover a corrupt database and
  expire under retention or erasure. New backups are format 3. A backup's
  format version is part of its signed manifest and alone decides both the
  snapshot filename and the signing domain, so a manifest cannot be
  re-labelled from one format to another without invalidating its signature,
  and no signature is ever tried under a second domain. This build does not
  write formats 1 or 2. **Builds older than this one cannot read format 3
  backups**; keep that in mind before rolling back.
- **Existing backup roots.** A root that still holds `.agentos-backup.lock`
  is handled normally. The current build takes `.starlings-backup.lock` and,
  when the old lock file is present, that one too, so an older binary pointed
  at the same root is still excluded. The old lock file is never created and
  may be deleted once no older binary uses the root.
- **Existing remote recovery points.** Object-locked versions uploaded by an
  older build keep their `agent_os.db` object key and carry only
  `x-amz-meta-agentos-sha256`; they are still inspected and fetched, and their
  publication receipts still load. Uploads send only
  `x-amz-meta-starlings-sha256`. When an object carries both keys, both must
  match the independently verified digest.
- **Cluster delegation proofs.** These are short-lived (30 seconds) and never
  persisted. An upgraded leader accepts version 1 proofs from followers that
  have not been upgraded yet; the proof's signed version selects the domain.
  An older leader rejects version 2 proofs, so during a rolling upgrade,
  commands delegated by an already-upgraded follower fail until the leader is
  upgraded. Upgrade the leader first, or expect those calls to be retried.

## What deliberately did not change

- **The SQLite `application_id` (`0x41494f53`).** It is a number stored in
  every database header and checked on open. It has no separate version field
  to dispatch on, so changing it would make every existing database
  unreadable; it stays as it is.
- **The Raft transport-catalog and voter-set digest prefixes**
  (`AIagentOS OpenRaft transport catalog v1`,
  `AIagentOS OpenRaft transport trust epoch v2`,
  `AIagentOS OpenRaft voter set v1`). These digests are replicated inside
  Raft membership and compared for equality with the digest each node derives
  from its own configuration. A stored digest does not record which prefix
  produced it, and nodes running different builds must agree on it during a
  rolling upgrade, so a renamed prefix would make an upgraded node reject its
  own existing cluster. Renaming them needs a versioned membership-metadata
  migration and is tracked separately. They are the only place a current
  build still writes the old name.

## Hard renames

- **The replicated join-challenge prefix** changed outright. It only feeds a
  hash that derives a fresh challenge value from the operation id; nothing
  recomputes or verifies it later, so there is no old data to read. The one
  observable effect: a join-challenge request retried with the same operation
  id across the upgrade derives a different challenge and is refused as a
  conflicting replay. Issue a new challenge.

## Not carried over

- The desktop application's identifier changed, so the operating system
  treats it as a new application: settings and provider credentials stored by
  a pre-rename desktop build are not picked up.
- Containers and volumes created from the old compose file keep their old
  names; recreate them or copy the data across.
