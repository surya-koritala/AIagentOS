# Surface parity

<!-- Generated from each surface's `surface_capabilities()`. Do not edit by hand:
     run `STARLINGS_UPDATE_PARITY=1 cargo test --package integration-tests surface_parity`. -->

What each surface can do. Every column is declared by the surface's own crate and
collected by `tests/src/surface_parity.rs`, which fails when this file is out of date,
when a feature is left undeclared, or when anything short of "yes" has no reason.

`yes` works; `partial` works with the stated gap; `no` is deliberately not offered;
`pending` is not built yet. Features marked † are required of every surface: a surface
without full support must say why. The others are newer kernel features.

None of this has been run against a live model; the declarations rest on the tests
named under each surface.

## Surfaces

- **starlings CLI** (`starlings-cli`): the `starlings` binary (REPL, `-c`, pipe, `--conversation`, `--orchestrate`); covered by `crates/cli/tests/orchestrate.rs`
- **starlings-code** (`coding-agent`): the `starlings-code` batch job runner; it uses the message stream of the kernel client, not threads and turns
- **TUI** (`starlings-tui`): `starlings-tui`, a wire client of `starlings-server`; covered by the reducer tests in `crates/tui/src/conversation.rs` and `crates/harness-server/tests/tui.rs`
- **desktop** (`tauri-app`): the Tauri app; only `DesktopClient` (the library half) is compiled and tested in the default workspace run
- **server / SDK** (`starlings-sdk`): `starlings-server` and the Rust SDK (`ThreadClient`); covered by `crates/harness-server/tests/wire.rs`
- **ACP** (`starlings-cli`): `starlings acp`, an Agent Client Protocol agent on stdio; covered by `crates/cli/tests/acp.rs` in process, not validated against a real ACP client

## Matrix

| Feature | starlings CLI | starlings-code | TUI | desktop | server / SDK | ACP |
|---|---|---|---|---|---|---|
| Streaming † | yes | partial [1] | yes | partial [2] | yes | yes |
| Interrupt † | partial [3] | partial [4] | yes | partial [5] | yes | yes |
| Steering † | no [6] | no [7] | partial [8] | partial [9] | partial [10] | no [11] |
| User questions † | partial [12] | no [13] | yes | partial [14] | yes | no [15] |
| Tool approvals † | partial [16] | partial [17] | yes | partial [18] | yes | yes |
| Plan mode / orchestrator † | yes | no [19] | partial [20] | partial [21] | yes | partial [22] |
| Sub-agent visibility † | yes | no [23] | yes | partial [24] | yes | pending [25] |
| Memory commands † | no [26] | no [27] | pending [28] | pending [29] | yes | no [30] |
| Rewind | partial [31] | no [32] | yes | pending [33] | yes | yes |
| Receipts † | no [34] | no [35] | partial [36] | partial [37] | yes | no [38] |
| Dry-run | yes | no [39] | yes | pending [40] | yes | yes |
| Computer/browser control visibility | partial [41] | pending [42] | pending [43] | pending [44] | pending [45] | partial [46] |
| Skills | partial [47] | no [48] | partial [49] | pending [50] | partial [51] | partial [52] |
| Session approval rules | partial [53] | pending [54] | partial [55] | pending [56] | yes | pending [57] |
| Context compaction | partial [58] | partial [59] | partial [60] | pending [61] | yes | partial [62] |

## Notes

1. **Streaming — starlings-code** (partial): consumes the kernel message stream for its own journal; it does not show typed turn items
2. **Streaming — desktop** (partial): the Rust commands and event forwarding exist, but the desktop shell was not compiled where they were written and the Svelte UI does not call them yet
3. **Interrupt — starlings CLI** (partial): Ctrl-C in the interactive REPL; a headless run is stopped by ending the process
4. **Interrupt — starlings-code** (partial): Ctrl-C cancels the job, and a job can pause at a durable boundary; there is no turn interrupt
5. **Interrupt — desktop** (partial): the Rust commands and event forwarding exist, but the desktop shell was not compiled where they were written and the Svelte UI does not call them yet
6. **Steering — starlings CLI** (no): input is read one line at a time, so nothing can be typed while a turn runs
7. **Steering — starlings-code** (no): a job runs from a fixed task contract and takes no input while it runs
8. **Steering — TUI** (partial): direct turns only, as on the server
9. **Steering — desktop** (partial): the Rust commands and event forwarding exist, but the desktop shell was not compiled where they were written and the Svelte UI does not call them yet
10. **Steering — server / SDK** (partial): direct turns only; an orchestrated turn takes feedback at its plan approval
11. **Steering — ACP** (no): ACP protocol version 1 has no way to add input to a running prompt
12. **User questions — starlings CLI** (partial): interactive REPL only; a headless run declares that nobody can answer and the turn proceeds unanswered
13. **User questions — starlings-code** (no): a batch job has nobody to ask; the task contract is the only input
14. **User questions — desktop** (partial): the Rust commands and event forwarding exist, but the desktop shell was not compiled where they were written and the Svelte UI does not call them yet
15. **User questions — ACP** (no): ACP protocol version 1 has no free-text question to the user; the turn proceeds unanswered
16. **Tool approvals — starlings CLI** (partial): interactive REPL only; a headless run is never asked and the call is refused, as before
17. **Tool approvals — starlings-code** (partial): it grants the approval for its own registered test tool as the operator of the job; other calls that need approval are refused
18. **Tool approvals — desktop** (partial): the Rust commands and event forwarding exist, but the desktop shell was not compiled where they were written and the Svelte UI does not call them yet
19. **Plan mode / orchestrator — starlings-code** (no): it follows its own prepare, candidate and test workflow rather than the orchestrator
20. **Plan mode / orchestrator — TUI** (partial): plans and reports are shown and decided in the conversation view; session files are not browsable
21. **Plan mode / orchestrator — desktop** (partial): the Rust commands and event forwarding exist, but the desktop shell was not compiled where they were written and the Svelte UI does not call them yet
22. **Plan mode / orchestrator — ACP** (partial): a plan can be allowed or rejected through a permission request; asking for changes cannot be expressed
23. **Sub-agent visibility — starlings-code** (no): it creates no sub-agents
24. **Sub-agent visibility — desktop** (partial): sub-agent items are forwarded as turn events; no view renders them yet
25. **Sub-agent visibility — ACP** (pending): sub-agent items are not mapped to session updates yet
26. **Memory commands — starlings CLI** (no): memory is managed with `starlingsctl memory`, not from the conversation client
27. **Memory commands — starlings-code** (no): memory is managed with `starlingsctl memory`
28. **Memory commands — TUI** (pending): no memory view; use `starlingsctl memory`
29. **Memory commands — desktop** (pending): no memory commands in the desktop backend
30. **Memory commands — ACP** (no): ACP has no memory operations; use `starlingsctl memory`
31. **Rewind — starlings CLI** (partial): `/checkpoints`, `/rewind` and `/undo` in the interactive REPL; there is no headless flag
32. **Rewind — starlings-code** (no): a job has no conversation thread to rewind; each candidate is its own branch, kept or discarded by the job's tests
33. **Rewind — desktop** (pending): the conversation protocol has `thread_checkpoints_list`, `thread_rewind` and `thread_undo` and the SDK calls them, but this surface does not yet
34. **Receipts — starlings CLI** (no): receipts are listed and verified with `starlingsctl receipts`; the REPL does not print them
35. **Receipts — starlings-code** (no): receipts are listed and verified with `starlingsctl receipts`
36. **Receipts — TUI** (partial): a turn's receipt id is shown; listing and verifying is `starlingsctl receipts`
37. **Receipts — desktop** (partial): a turn's receipt id is returned to the UI; there is no list or verify view
38. **Receipts — ACP** (no): ACP has no receipt operations; use `starlingsctl receipts`
39. **Dry-run — starlings-code** (no): a job's edits are JSON proposals the job applies itself, not tool calls the gate could judge without running
40. **Dry-run — desktop** (pending): the conversation protocol has `turn_start` with `dry_run` and `thread_dry_run_tool`, but this surface does not call them yet
41. **Computer/browser control visibility — starlings CLI** (partial): in a build with the `browser` feature and `[browser] enabled`, browser tool calls are shown as tool-call lines; the action class, snapshots and screenshots are not shown
42. **Computer/browser control visibility — starlings-code** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
43. **Computer/browser control visibility — TUI** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
44. **Computer/browser control visibility — desktop** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
45. **Computer/browser control visibility — server / SDK** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
46. **Computer/browser control visibility — ACP** (partial): in a build with the `browser` feature and `[browser] enabled`, browser tool calls are sent as tool calls of kind `other`; the action class, snapshots and screenshots are not sent
47. **Skills — starlings CLI** (partial): the model loads enabled skills through the `skill` and `skill_read` tools and the calls are shown like any tool call; listing, installing and enabling are `starlingsctl skill` commands; not exercised through this surface's own tests
48. **Skills — starlings-code** (no): the job refuses any model tool call, so a model cannot load a skill; skills are managed with `starlingsctl skill`
49. **Skills — TUI** (partial): skills that apply to a thread are listed and enabled or disabled over the wire (`thread_skills_list`, `thread_skill_set`), and the model loads enabled ones through the `skill` tools; installing, signing and trusting are `starlingsctl skill` commands on the local store
50. **Skills — desktop** (pending): the conversation protocol has `thread_skills_list` and `thread_skill_set`, but this surface does not call them yet
51. **Skills — server / SDK** (partial): skills that apply to a thread are listed and enabled or disabled over the wire (`thread_skills_list`, `thread_skill_set`), and the model loads enabled ones through the `skill` tools; installing, signing and trusting are `starlingsctl skill` commands on the local store
52. **Skills — ACP** (partial): `/skills` lists the skills that apply to the session and `/skill enable|disable` switches one (announced with `available_commands_update`); the model loads enabled skills through the `skill` tools; installing is `starlingsctl skill`
53. **Session approval rules — starlings CLI** (partial): the approval prompt offers `[s]ession rule` with an editable prefix; listing and revoking rules is a wire operation the REPL does not expose
54. **Session approval rules — starlings-code** (pending): the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once
55. **Session approval rules — TUI** (partial): `s` at an approval prompt installs the rule the server suggests; the prefix cannot be edited and rules are not listed in the TUI
56. **Session approval rules — desktop** (pending): the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once
57. **Session approval rules — ACP** (pending): the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once
58. **Context compaction — starlings CLI** (partial): automatic compaction on every turn and `/compact [focus]` in the interactive REPL; there is no headless flag
59. **Context compaction — starlings-code** (partial): automatic compaction applies to its kernel turns; a batch job has no command to compact by hand
60. **Context compaction — TUI** (partial): automatic compaction is shown as a note in the conversation view; the TUI has no `/compact` command, so compacting by hand is `thread_compact` through the SDK
61. **Context compaction — desktop** (pending): automatic compaction applies to its turns, but no desktop command calls `thread_compact` and no view shows compaction items
62. **Context compaction — ACP** (partial): automatic compaction applies to its turns; `starlings acp` has no `/compact` command, so there is no compacting by hand
