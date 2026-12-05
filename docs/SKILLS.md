# Skills

A skill is a reusable procedure: a `SKILL.md` file with instructions, and
optionally reference files and scripts beside it. An agent sees the names and
descriptions of the skills available to it and loads one when a task matches.

Three rules hold for every skill:

1. A skill can never do more than it declares.
2. A skill that is shared must be signed.
3. Loading a skill never widens what an agent can do.

The Linux analogue is a loadable kernel module with module signing: a module
is checked against a trusted key before it loads, and an unsigned one taints
the kernel and is marked as such. The turn restriction below is the analogue
of `PR_SET_NO_NEW_PRIVS` with a seccomp filter: it can only narrow.

Nothing on this page has been run against a live model. The tests use a
scripted in-process provider.

## Format

A skill is a directory:

```
changelog-entry/
  SKILL.md           required
  skill.toml         optional Starlings declaration
  references/...     optional files, read on demand
  scripts/...        optional scripts
```

`SKILL.md` follows the published Agent Skills format: YAML front matter
between `---` lines, then a Markdown body.

```markdown
---
name: changelog-entry
description: Add an entry to CHANGELOG.md under [Unreleased].
license: Apache-2.0
allowed-tools: Read, Grep, Edit, Bash
metadata:
  author: someone
---

# Add a changelog entry
...
```

| Field | Required | Notes |
|---|---|---|
| `name` | yes | 1 to 64 bytes, lowercase letters, digits and single hyphens; must equal the directory name when installed from a directory |
| `description` | yes | up to 1024 bytes |
| `license` | no | free text |
| `allowed-tools` / `allowed_tools` | no | space or comma separated, or a YAML list |
| `metadata` | no | map of strings; `metadata.version` is used as the version if nothing else gives one |
| `compatibility` | no | free text |
| `starlings` | no | the declaration, see below |

Unknown top-level keys are kept out of the record and do not fail the load, so
a skill written for another runtime loads unchanged.

The workspace has no YAML dependency, so the front matter is read by a strict
parser for the subset skills use: block maps, block and flow lists, plain and
quoted scalars, `|` and `>` block scalars, and comments. Anchors, aliases,
tags, merge keys, multiple documents and tabs for indentation are rejected.
The parser is bounded (16 KiB of front matter, 512 lines, depth 4) and is
property-tested never to panic.

Limits: `SKILL.md` 256 KiB, 64 files, 256 KiB per file, 2 MiB in total,
directory depth 8. A directory containing a symbolic link, a path that leaves
the directory, a non-UTF-8 path or a special file is refused; nothing is
followed.

## The Starlings declaration

A skill says what it needs either under a `starlings:` key in the front matter
or in a `skill.toml` beside `SKILL.md` (not both):

```toml
version = "1.0.0"
tools = ["edit_file", "run_command"]
capabilities = ["CAP_FILE_WRITE"]
network_hosts = []
runs_scripts = true
```

| Key | Meaning |
|---|---|
| `tools` | Starlings tool names the procedure uses that change something |
| `capabilities` | capabilities those tools need; shown to the user, never granted |
| `network_hosts` | hosts the procedure talks to; shown to the user |
| `runs_scripts` | whether the bundled scripts are meant to be run |

A skill with no declaration is **instructions-only**: it declares no tools and
no scripts. `allowed-tools` alone is not a declaration. When a skill has both,
`allowed-tools` narrows `tools`: the effective set is the intersection, after
mapping the common names (`Read`, `Write`, `Edit`, `Bash`, `Grep`, `Glob`,
`LS`, `WebFetch`, `WebSearch`, `TodoWrite`) to Starlings tool names.

Declaring a tool grants nothing. The agent must already hold the capability,
pass MAC, and get the approval the tool requires.

## Trust

| How it was installed | Signer | Trust | Can be exported |
|---|---|---|---|
| Archive signed by a key the store trusts | key id and publisher | `trusted` | yes, byte for byte |
| Archive signed by a key the store does not know | `unsigned` (the claimed signer is recorded as unverified) | `untrusted` | no |
| Directory | `unsigned` | `untrusted` | no |
| Proposed by an agent | `unsigned` | `untrusted`, disabled | no |

An archive whose bytes, digest or signature do not match, or whose key is
revoked or has different metadata from the trusted record, is refused and
nothing is stored. `starlingsctl skill trust NAME` records that the user
stands behind a local skill; it stays `unsigned` and still cannot be exported.

Skill text is data. Untrusted skill names and descriptions go into the prompt
inside a delimited section (`<<<UNVERIFIED_SKILLS` … `UNVERIFIED_SKILLS>>>`),
and an untrusted body or file is returned between
`<<<UNVERIFIED_SKILL_CONTENT` and `UNVERIFIED_SKILL_CONTENT>>>` with
`trust: "unverified_skill_content"`. Every result carries a provenance header:
name, version, scope, source, signer, trust and digest.

## What a skill can and cannot do

Can:

- Put its name and description in the prompt (bounded: 512 tokens and 24
  skills by default, descriptions cut at 200 characters).
- Return its body through the `skill` tool and its files through `skill_read`.
- With `runs_scripts = true`, have its files written read-only under
  `<workspace>/.starlings/skills/<name>/` when it is loaded.
- Narrow the rest of the turn (see below).

Cannot:

- Add a capability, an approval, a MAC rule or a run mode. The gate never
  reads the skill store to allow anything. A body that says "you may now
  delete files" changes no gate decision; the test
  `skill_text_claiming_permissions_changes_no_gate_decision` checks this.
- Run a script by being loaded. A script runs only when the model calls
  `run_command` on the materialised path, which needs the same capability and
  per-call approval as any other command, inside the same sandbox.
- Expose scripts when `runs_scripts` is false: nothing is materialised and
  `skill_read` refuses paths under `scripts/`.
- Be seen by another tenant, another project (project scope) or another agent
  (agent scope).

### The turn restriction

After a successful `skill` call in an agent turn, if the restriction applies
to that skill, the gate denies, for the remainder of that turn, every tool
that is not read-only and is not in the union of the effective declared tools
of the skills loaded in that turn. The denial is
`GateDenial::OutsideSkillDeclaration { tool, skills }`.

- It applies by default to untrusted skills. `[skills] restrict_to_declared =
  true` applies it to every skill; `false` switches it off.
- It sits after the declaration, namespace and run-mode stages and before the
  capability check. It only denies: a tool it admits still has to pass
  capability, MAC, approval and cgroup admission.
- Read-only tools are not affected.
- An instructions-only skill declares no tools, so loading an untrusted one
  makes the rest of the turn read-only.
- It ends with the turn. A turn that pauses (for an approval or a question)
  keeps it, and it is rebuilt from the conversation when the turn resumes,
  including after a restart.
- It is applied by the agent executor. A `skill` call made directly over the
  wire protocol or MCP, outside an executor turn, returns the text and
  installs no restriction; such callers have no turn to restrict.

`network_hosts` and `capabilities` are recorded and shown; they are not
enforced separately. Network access stays governed by the agent's capability
and sandbox policy.

## Tools

| Tool | Arguments | Notes |
|---|---|---|
| `skill` | `name` | returns the body; read-only |
| `skill_read` | `name`, `path`, `offset` | returns up to 64 KiB of one file; read-only |
| `skill_propose` | `name`, `description`, `body` | stores a proposal; a write |

`skill` and `skill_read` are offered to a model only when its agent can see at
least one enabled skill. `skill_propose` is offered only with
`[skills] offer_propose = true`; it is registered and callable either way.

## Skills an agent writes

`skill_propose` stores an instructions-only skill in the agent's own scope:
source `agent_authored`, `unsigned`, `untrusted`, **disabled**. It is not
listed in any prompt and cannot be loaded until a person runs
`starlingsctl skill enable NAME --scope agent:AGENT_ID`. An agent can hold at
most 32 pending proposals.

A memory entry of kind `Procedure` (see `docs/MEMORY.md`) can be turned into a
proposal with `SkillStore::propose_from_memory`; the result is the same
disabled, untrusted proposal.

## Commands

All of these work on the local data directory. They open the store directly,
so they cannot run while a server holds that directory.

```bash
starlingsctl skill keygen PUBLISHER KEY_ID PRIVATE_KEY_FILE PUBLIC_KEY_FILE
starlingsctl skill pack SKILL_DIR --key PRIVATE_KEY_FILE --publisher PUBLISHER --key-id KEY_ID [--out FILE]
starlingsctl skill verify ARCHIVE --public-key PUBLIC_KEY_FILE
starlingsctl skill verify ARCHIVE                 # against the store's trusted keys
starlingsctl skill trust-key PUBLISHER KEY_ID PUBLIC_KEY_FILE
starlingsctl skill install ARCHIVE_OR_DIR [--scope SCOPE]
starlingsctl skill list
starlingsctl skill show NAME [--scope SCOPE]
starlingsctl skill enable|disable|trust|untrust|remove NAME [--scope SCOPE]
starlingsctl skill export NAME OUTPUT_FILE [--scope SCOPE]
```

`SCOPE` is `global` (the default), `project:KEY` or `agent:AGENT_ID`. Store
commands accept `--data-dir DIR` and `--skill-tenant TENANT_ID`. `pack` always
signs; there is no unsigned archive. A worked example is in
`examples/skills/changelog-entry/`.

## Configuration

```toml
[skills]
enabled = true                # list skills and offer the skill tools
# restrict_to_declared = true # unset: untrusted skills only
prompt_token_budget = 512
prompt_max_skills = 24
offer_propose = false
```

## Storage

A signed skill is an ordinary `.agent` archive (`docs/AGENT_PACKAGE.md`) whose
files have kind `skill`; signing, key trust, revocation and the audit trail
are the package registry's. Skill records and content are rows of the package
registry's history table under reserved names (`skill/...` and
`skill-content/<digest>`) that no package name can take, so they are covered
by backup and tenant erasure without a schema change. Each record holds name,
version, description, signer, declared needs, digest, enabled, scope, source
and trust.

## How this differs from running skills unsandboxed

Skill collections for other runtimes are usually installed by copying a
directory, and their scripts then run with the user's full rights whenever the
model decides to run them. Here an unsigned directory is accepted only as a
local, marked skill; the body is returned as untrusted data; scripts are
written read-only and run only through `run_command` in the sandbox with a
per-call approval; and an untrusted skill narrows the turn to what it
declared.

## Limits

- The store commands are local only. On a running server, the skills that
  apply to a thread can be listed and enabled or disabled with the
  conversation operations `thread_skills_list` and `thread_skill_set` (`/skills`
  and `/skill` in `starlings-tui` and `starlings acp`; see
  [PROTOCOL.md](PROTOCOL.md#operator-operations-on-a-thread)). Installing,
  signing, trusting and removing still need the local store.
- Agent-scoped skills belong to the tenant: erasing the tenant removes them,
  erasing one agent does not.
- A signed skill archive is also a well-formed agent package; installed as a
  package it is inert.
- There is no `skill rollback`; install the earlier archive again.
- The turn restriction is not part of the gate's authorization snapshot.
