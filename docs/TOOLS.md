# Built-in tool reference

Every tool an agent can call is a validated `ToolBinding` in the kernel's
`ToolRegistry`, and every call passes the syscall gate
(`ToolRegistry::authorize_and_acquire_call`) before a resource provider runs
it. This page lists the built-in set.

## How to read the table

- **Action** is the declared `SecurityAction`. It decides the MAC action label
  and the mandatory capability.
- **Capability** is what the agent's permission profile must grant.
- **Approval** `user` means each call needs an exact, single-use grant
  (`AgentKernelImpl::approve_tool_call`).
- **Read-only** is `ToolRegistry::is_read_only(name)`: the tool changes nothing
  and consumes nothing. Network reads count as read-only but still need
  `CAP_NET_ACCESS`. `check_inbox` is not read-only because it drains the inbox.
  An orchestrator can use this to decide what may run before a user has
  approved a plan.
- **Core** tools (`tools::CORE_TOOL_NAMES`, 25 of them) are the ones offered to
  a model by default. The others stay registered and callable; they are left
  out of the offered list to keep it small.
  `ToolRegistry::set_offer_all_builtin_tools(true)` offers everything. Tools
  from MCP servers, packages and `tools.toml` are always offered.

The table is generated from the registry. After changing a declaration run:

```bash
UPDATE_TOOL_DOCS=1 cargo test -p starlings-kernel --lib tool_reference_doc
```

<!-- BEGIN GENERATED TOOL TABLE -->
| Tool | Purpose | Action | Capability | Approval | Read-only | Core |
|---|---|---|---|---|---|---|
| `apply_patch` | Change several files at once; if any operation fails nothing is changed | write | CAP_FILE_WRITE | none | no | yes |
| `ask_parent` | Ask the agent that gave you this task one question when you cannot proceed without it | ipc | none | none | yes | no |
| `ask_user` | Ask the user one question when you cannot proceed without their decision | ipc | none | none | yes | yes |
| `browse_url` | Fetch a URL and extract readable text content (HTML stripped) | net | CAP_NET_ACCESS | none | yes | no |
| `browser_back` | Go back one page in the browser history | browser | CAP_NET_ACCESS | none | yes | no |
| `browser_click` | Click the element with the given ref | browser | CAP_NET_ACCESS, CAP_EXEC | none | no | no |
| `browser_navigate` | Open an http(s) URL in the agent's browser | browser | CAP_NET_ACCESS | none | yes | no |
| `browser_press` | Press one key: Enter, Space, Tab, Escape, Backspace, Delete, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, Home, End, PageUp or PageDown | browser | CAP_NET_ACCESS, CAP_EXEC | none | no | no |
| `browser_read` | Read the visible text of the page, or of one element given its ref | browser | CAP_NET_ACCESS | none | yes | no |
| `browser_screenshot` | Save a PNG of the viewport, or of one element given its ref, into the workspace | browser | CAP_NET_ACCESS | none | yes | no |
| `browser_select` | Choose an option, by value or label, in the select element with the given ref | browser | CAP_NET_ACCESS, CAP_EXEC | none | no | no |
| `browser_snapshot` | Read the current page as an accessibility outline: one line per element with its role, name, value, state and a ref such as [ref=e12] | browser | CAP_NET_ACCESS | none | yes | no |
| `browser_type` | Replace the text of the field with the given ref; with submit, then submit its form | browser | CAP_NET_ACCESS, CAP_EXEC | none | no | no |
| `browser_wait` | Wait until text appears on the page, until an element (ref) is present, or for a fixed time in milliseconds | browser | CAP_NET_ACCESS | none | yes | no |
| `check_inbox` | Receive the next pending message from your agent inbox (empty if none) | ipc | none | none | no | yes |
| `complete_delegation` | Mark a task delegated to you (by its task_id) as completed | ipc | none | none | no | yes |
| `create_directory` | Create a directory (and parent directories if needed) | write | CAP_FILE_WRITE | none | no | no |
| `create_file` | Create a new file with the given content | write | CAP_FILE_WRITE | none | no | no |
| `delegate_task` | Delegate a task to another agent by id; returns a task_id you can poll with delegation_status | ipc | none | none | no | yes |
| `delegation_status` | Check a delegated task's status by task_id (pending/in_progress/completed/failed/unknown) | ipc | none | none | yes | yes |
| `delete_file` | Delete a file | delete | CAP_FILE_DELETE | user | no | yes |
| `discover_agents` | List the other agents you can address (name, id, state) so you can send_agent_message or delegate_task to them by name or id | ipc | none | none | yes | yes |
| `edit_file` | Replace exact text in a file | write | CAP_FILE_WRITE | none | no | yes |
| `git_commit` | Commit tracked changes with the given message (git commit -a -m) | exec | CAP_EXEC, CAP_FILE_WRITE | user | no | yes |
| `git_diff` | Show the current git diff (unstaged changes) | exec | CAP_EXEC | none | no | yes |
| `git_status` | Get the git status of a repository | exec | CAP_EXEC | none | no | yes |
| `glob` | Find files under `path` ("." = workspace) by glob, newest first | read | none | none | yes | yes |
| `grep` | Search file contents under `path` ("." = workspace) with a regular expression | read | none | none | yes | yes |
| `http_get` | Make an HTTP GET request to a URL | net | CAP_NET_ACCESS | none | yes | no |
| `ipc_stat` | Inspect your local mailbox depth and capacity | ipc | none | none | yes | no |
| `kv_directory_stat` | Access your agent-owned persistent data using kv_dir_stat | read | none | none | yes | no |
| `kv_get` | Access your agent-owned persistent data using kv_get | read | none | none | yes | no |
| `kv_list` | Access your agent-owned persistent data using kv_list | read | none | none | yes | no |
| `kv_put` | Access your agent-owned persistent data using kv_put | write | CAP_FILE_WRITE | none | no | no |
| `kv_stat` | Access your agent-owned persistent data using kv_stat | read | none | none | yes | no |
| `list_directory` | List files and directories at the given path | read | none | none | yes | yes |
| `memory_confirm` | Mark a memory entry as confirmed by the user, making it trusted | write | CAP_FILE_WRITE | user | no | no |
| `memory_list` | List memory entries, newest first, optionally by kind and scope | read | none | none | yes | no |
| `memory_query` | Search memory | read | none | none | yes | yes |
| `memory_retract` | Withdraw an unverified memory entry, giving the reason | write | CAP_FILE_WRITE | none | no | no |
| `memory_stat` | Access your agent-owned persistent data using stat | read | none | none | yes | no |
| `memory_store` | Save an unverified note to memory | write | CAP_FILE_WRITE | none | no | yes |
| `memory_update` | Correct an unverified memory entry's text or confidence | write | CAP_FILE_WRITE | none | no | no |
| `read_file` | Read a text file | read | none | none | yes | yes |
| `read_file_bytes` | Read a bounded binary file chunk inside your workspace | read | none | none | yes | no |
| `run_command` | Run a program in the sandbox | exec | CAP_EXEC | user | no | yes |
| `search_files` | Search for files matching a pattern recursively in a directory | exec | CAP_EXEC | none | no | no |
| `send_agent_message` | Send a JSON message to another agent by its agent id | ipc | none | none | no | yes |
| `skill` | Read a skill (a reusable procedure) by name | read | none | none | yes | no |
| `skill_propose` | Draft a skill from a procedure that worked | write | CAP_FILE_WRITE | none | no | no |
| `skill_read` | Read one bundled reference file of a skill | read | none | none | yes | no |
| `spawn_agent` | Delegate one self-contained task to a sub-agent and get its result | ipc | none | none | yes | no |
| `stat_path` | Read bounded file or directory metadata inside your workspace | read | none | none | yes | no |
| `todo_read` | Read your todo list | read | none | none | yes | yes |
| `todo_write` | Replace your todo list (your working plan) | write | CAP_FILE_WRITE | none | no | yes |
| `ui_act` | Act on the element with the given ref: press (its default action), set_value (replace its text; needs value), select, focus, expand or scroll | desktop | CAP_EXEC | none | no | no |
| `ui_apps` | List the application windows you may control: window id, application, title, focus and size | desktop | CAP_EXEC | none | yes | no |
| `ui_click_at` | Last resort: click at window-relative pixel coordinates in the focused window | desktop | CAP_EXEC | none | no | no |
| `ui_focus` | Bring a window to the front and give it keyboard focus | desktop | CAP_EXEC | none | no | no |
| `ui_key` | Last resort: press one key or chord in the focused window, for example enter, tab, escape, shift+tab or ctrl+s | desktop | CAP_EXEC | none | no | no |
| `ui_locate` | Find something in a window by description using a vision model, when the accessibility outline does not show it | desktop | CAP_EXEC, CAP_NET_ACCESS | none | yes | no |
| `ui_read` | Read the text of one element given its ref | desktop | CAP_EXEC | none | yes | no |
| `ui_screenshot` | Save a PNG of a window, or of one element given its ref, into the workspace | desktop | CAP_EXEC | none | yes | no |
| `ui_tree` | Read one window as an accessibility outline: one line per element with its role, name, value, state and a ref such as [ref=u12] | desktop | CAP_EXEC | none | yes | no |
| `ui_type_text` | Last resort: type text with the keyboard into whatever has focus in the focused window | desktop | CAP_EXEC | none | no | no |
| `web_fetch` | Fetch a URL | net | CAP_NET_ACCESS | none | yes | yes |
| `web_search` | Search the web | net | CAP_NET_ACCESS | none | yes | yes |
| `write_file` | Write content to a file at the given path | write | CAP_FILE_WRITE | none | no | yes |
| `write_file_bytes` | Atomically replace a workspace file with bounded base64-encoded bytes | write | CAP_FILE_WRITE | none | no | no |
<!-- END GENERATED TOOL TABLE -->

## Result shapes

Tool results are JSON objects with stable field names.

| Tool | Result |
|---|---|
| `read_file` | Without paging arguments: `{content}`. With `offset`, `limit`, `line_numbers` or `max_bytes`: `{path, content, start_line, end_line, total_lines, total_bytes, truncated, line_truncated, next_offset}`. `next_offset` is the `offset` of the next page, or `null` at the end. The default page cap is 64 KiB. |
| `edit_file` | `{edited, path, replacements, diff, diff_truncated}`. `diff` is a unified diff. The edit fails if `search` is absent, or matches more than once without `replace_all: true`. |
| `apply_patch` | `{applied, dry_run, files_changed, files:[{path, action, to?, replacements?}], diff, diff_truncated}`. |
| `grep` | `{pattern, path, match_count, matches:[{path, line, text, before?, after?}], files_searched, files_skipped, truncated}`. |
| `glob` | `{pattern, path, files:[{path, modified}], total_matches, truncated}`, newest first. `modified` is seconds since the Unix epoch. |
| `web_search` | `{query, result_count, results:[{title, url, snippet}], trust}`. |
| `web_fetch` | `{url, final_url, status, content_type, format, content, bytes, total_bytes, truncated, redirects, trust}`. |
| `todo_write`, `todo_read` | `{items:[{id, text, status}], counts:{pending, in_progress, done}}`. |
| `ask_user` | `{answered: true, answer}` or `{answered: false, question, reason: "no_user_available", guidance}`. |
| `run_command` | `{exit_code, stdout, stderr, truncated, duration_ms}`. |

## Workspace search and patch

`grep`, `glob` and `apply_patch` take a required `path`: the file or directory
they work under (`"."` is the workspace root). It is the resource the gate
authorizes. Below it:

- Every file is reached through the sandbox's single-file primitives, so the
  workspace boundary and symlink rules are the same as for `read_file` and
  `write_file`. Walks never follow symlinks.
- Every file is also checked against the MAC policy (`read` for `grep`/`glob`,
  `write` for `apply_patch`). A denied file is skipped by a search and fails a
  patch.
- Walks skip `.git`, `.hg`, `.svn`, `target`, `node_modules`, `.venv` and
  `__pycache__`. There is no `.gitignore` support.
- Walks stop after 20,000 entries or 32 levels, and `grep` after reading
  64 MiB; the result then has `truncated: true`.

### `apply_patch` envelope

```json
{
  "path": ".",
  "operations": [
    {"op": "create", "path": "src/new.rs", "content": "…"},
    {"op": "update", "path": "src/lib.rs",
     "hunks": [{"search": "old text", "replace": "new text"}]},
    {"op": "move", "path": "notes.txt", "to": "docs/notes.txt"}
  ],
  "dry_run": false
}
```

- Operation paths are relative to `path`. Absolute paths and `..` are rejected.
- Each `search` must match exactly once, unless the hunk sets
  `replace_all: true`.
- The whole patch is validated in memory first, then written through
  `editing::EditTransaction`. If a write fails, the files already written are
  restored. Directories created for new files are not removed.
- **Deleting is not supported.** A tool's approval policy is fixed per tool and
  cannot depend on its arguments, so a patch cannot carry the approval that
  `delete_file` requires. A `delete` operation is rejected with a message that
  points to `delete_file`. `move` is allowed with `CAP_FILE_WRITE` because the
  content is kept.

## Web tools

`web_search` and `web_fetch` are network reads. Both need `CAP_NET_ACCESS`, and
every URL they request, including each redirect hop, must be admitted by the
agent's sandbox network allowlist, as for `http_get`. Results carry
`"trust": "untrusted_web_content"`: treat them as data, not instructions.

- `web_search` has no default provider: until one is configured the tool
  returns an error that says how to configure it. See
  [Web search providers](#web-search-providers).
- `web_fetch` converts HTML to text (`as: "text"`, the default) or Markdown
  (`"markdown"`); `"raw"` returns the body unchanged.
- In a confined sandbox (`Filesystem` or `Container` isolation) the sandbox's
  HTTP primitive returns only a status and a body. There `content_type` is
  `null` and a redirect is reported (`redirect_not_followed`) rather than
  followed. Redirect following and `content_type` are available for `Trusted`
  agents.

### Web search providers

The `[web_search]` table in `config.toml` chooses the provider:

| Key | Meaning |
|---|---|
| `provider` | `"searxng"`, `"brave"`, `"tavily"` or `"exa"`. Required. |
| `endpoint` | Endpoint override. Required for `searxng`; the others default to the provider's public API. |
| `api_key_env` | Name of the environment variable that holds the API key. Required for `brave`, `tavily` and `exa`; not accepted for `searxng`. |
| `max_results` | Upper bound on results per search, 1 to 20 (default 20). A call that gives no `max_results` gets 5, or this bound if it is lower. |
| `timeout_secs` | Timeout of one provider request, 1 to 30 seconds (default 20). |

```toml
# Self-hosted SearXNG (or any endpoint that speaks its JSON API)
[web_search]
provider = "searxng"
endpoint = "https://search.example.org/search"   # GET ?q=<query>&format=json

# Brave Search API: GET <endpoint>?q=<query>&count=<n>, header X-Subscription-Token
[web_search]
provider = "brave"
api_key_env = "BRAVE_API_KEY"
# endpoint defaults to https://api.search.brave.com/res/v1/web/search

# Tavily: POST <endpoint> {"query", "max_results", "search_depth": "basic"},
# header Authorization: Bearer <key>
[web_search]
provider = "tavily"
api_key_env = "TAVILY_API_KEY"
# endpoint defaults to https://api.tavily.com/search

# Exa: POST <endpoint> {"query", "numResults", "contents": {"text": ...}},
# header x-api-key
[web_search]
provider = "exa"
api_key_env = "EXA_API_KEY"
max_results = 10
# endpoint defaults to https://api.exa.ai/search
```

(One `[web_search]` table per file; the block above shows the four choices.)

- `web_search_url = "<url>"` still works as the older shorthand for
  `provider = "searxng"` with that endpoint; it may also be a URL template
  containing `{query}`. Setting both `web_search_url` and `[web_search]` is a
  boot error, as is any invalid value in the table.
- The API key is read from the kernel process's environment when a search is
  made. It is not stored in the database, receipts or logs, and it is removed
  from results and errors. A provider's error body is never returned: the tool
  reports the HTTP status (with a hint for 401/403 and 429).
- The endpoint's host is the only destination `web_search` contacts, and it
  must be admitted by the agent's sandbox network allowlist like any other
  URL (`allowed_network_hosts`, for example `api.search.brave.com`). Confined
  sandboxes also apply the sandbox's rules for that request: ports 80/443 only,
  the name is resolved once, every address must be public, and the connection
  is pinned to the checked addresses. Redirects are not followed, so the key is
  only ever sent to the configured host. Agents cannot add headers to any
  request; the key header comes from operator configuration only.
- Results are normalized to `{title, url, snippet}`: entries without an
  http(s) URL or with a URL over 2048 bytes are dropped, titles are cut to 300
  characters and snippets to 500, HTML markup in snippets (Brave) is removed,
  and the response body is capped at 4 MiB. Every result set carries
  `"trust": "untrusted_web_content"`.

## Todo list

`todo_write` replaces the agent's todo list; `todo_read` returns it. The list
is stored in the agent's durable KV data, so it survives a kernel restart and a
resumed session. It is one list per agent, not per conversation. The key is
reserved: `kv_put` and `kv_get` cannot touch it.

## Asking the parent and delegating

`ask_parent { question, context }` and `spawn_agent { task, role, read_only }`
are for agents that run under the orchestrator (`docs/HARNESS.md`). For a
supervised agent the turn pauses at the call and the orchestrator supplies the
result: the parent's answer, or the sub-agent's report. For any other agent
they return at once with a result saying nobody is supervising, and change
nothing. `spawn_agent` is subject to the orchestrator's depth and fan-out
limits; a refused request tells the model to do the task itself.

## Skills

`skill { name }` returns the body of an installed skill and
`skill_read { name, path, offset }` returns one of its files. Both are
read-only and return data with a provenance header; untrusted content is
wrapped in `<<<UNVERIFIED_SKILL_CONTENT` markers. They are offered only when
the agent can see an enabled skill. `skill_propose { name, description, body }`
stores a disabled, untrusted proposal and is offered only with
`[skills] offer_propose = true`. Loading a skill grants nothing and, for an
untrusted skill, narrows the rest of the turn to read-only tools plus the
tools the skill declared. See `docs/SKILLS.md`.

## Asking the user

`ask_user` behaves in one of two ways:

- **Headless** (the default; also `starlings -c` and the wire protocol): the
  tool returns `{answered: false, …}` telling the model to continue with its
  best assumption and state it.
- **Interactive** (`AgentKernelImpl::set_user_interactive(true)`, used by the
  `starlings` REPL): the turn pauses at the tool call. The question is emitted
  as `StreamEvent::UserQuestion { id, question, choices }`, the agent is parked
  in `Paused` with a durable checkpoint, and
  `AgentKernelImpl::pending_user_question(agent_id)` returns the question.
  `AgentKernelImpl::answer_user_question(agent_id, question_id, answer)`
  resumes the turn with the answer as the tool result.

## `run_command`

`run_command` runs a program without a shell in the container sandbox.
`timeout_secs` shortens the 30-second limit; it cannot extend it. A working
directory option, background processes, and process listing or killing are not
available: the process backend takes only a program and its arguments.
