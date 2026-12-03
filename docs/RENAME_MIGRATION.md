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

The old environment variables, metric names and binary names are not read or
installed any more. Update service files, dashboards, alert rules and scripts
when you upgrade. `AGENT_ID` and other variables that describe an agent rather
than the product keep their names.

## What still works without changes

- **Configuration and data directories.** An installation that only has the
  old `ai-agent-os` directory under the platform config or data root keeps
  using it. New installations use `starlings`.
- **Signed `.agent` packages** written before the rename still verify. New
  packages are written with the Starlings archive magic and signing domain; the
  two cannot be swapped without invalidating the signature.
- **Managed sandbox workspaces** marked by an older build stay recognised.
- **MCP clients** that still call `agentos/authenticate` are accepted.

## What deliberately did not change

These identifiers are part of on-disk or signed formats. They keep their
bytes so existing databases, backups and cluster state remain valid:

- the database filename `agent_os.db` and the SQLite `application_id`;
- backup manifest signing domains for backup formats 1 and 2, the backup lock
  filename and the `x-amz-meta-agentos-sha256` object metadata key;
- cluster signature domains.

Renaming them needs new format versions and is tracked separately.

## Not carried over

- The desktop application's identifier changed, so the operating system
  treats it as a new application: settings and provider credentials stored by
  a pre-rename desktop build are not picked up.
- Containers and volumes created from the old compose file keep their old
  names; recreate them or copy the data across.
