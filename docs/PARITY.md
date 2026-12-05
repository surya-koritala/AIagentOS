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
| Rewind | partial [31] | pending [32] | pending [33] | pending [34] | pending [35] | pending [36] |
| Receipts † | no [37] | no [38] | partial [39] | partial [40] | yes | no [41] |
| Dry-run | yes | pending [42] | pending [43] | pending [44] | pending [45] | pending [46] |
| Computer/browser control visibility | partial [47] | pending [48] | pending [49] | pending [50] | pending [51] | partial [52] |
| Skills | partial [53] | pending [54] | partial [55] | pending [56] | partial [57] | partial [58] |
| Session approval rules | partial [59] | pending [60] | partial [61] | pending [62] | yes | pending [63] |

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
32. **Rewind — starlings-code** (pending): the kernel has file checkpoints and rewind, but the conversation protocol has no rewind operation yet
33. **Rewind — TUI** (pending): the kernel has file checkpoints and rewind, but the conversation protocol has no rewind operation yet
34. **Rewind — desktop** (pending): the kernel has file checkpoints and rewind, but the conversation protocol has no rewind operation yet
35. **Rewind — server / SDK** (pending): the kernel has file checkpoints and rewind, but the conversation protocol has no rewind operation yet
36. **Rewind — ACP** (pending): the kernel has file checkpoints and rewind, but the conversation protocol has no rewind operation yet
37. **Receipts — starlings CLI** (no): receipts are listed and verified with `starlingsctl receipts`; the REPL does not print them
38. **Receipts — starlings-code** (no): receipts are listed and verified with `starlingsctl receipts`
39. **Receipts — TUI** (partial): a turn's receipt id is shown; listing and verifying is `starlingsctl receipts`
40. **Receipts — desktop** (partial): a turn's receipt id is returned to the UI; there is no list or verify view
41. **Receipts — ACP** (no): ACP has no receipt operations; use `starlingsctl receipts`
42. **Dry-run — starlings-code** (pending): the kernel has dry-run turns, but no wire operation switches them on yet
43. **Dry-run — TUI** (pending): the kernel has dry-run turns, but no wire operation switches them on yet
44. **Dry-run — desktop** (pending): the kernel has dry-run turns, but no wire operation switches them on yet
45. **Dry-run — server / SDK** (pending): the kernel has dry-run turns, but no wire operation switches them on yet
46. **Dry-run — ACP** (pending): `starlings acp` does not accept `--dry-run`
47. **Computer/browser control visibility — starlings CLI** (partial): in a build with the `browser` feature and `[browser] enabled`, browser tool calls are shown as tool-call lines; the action class, snapshots and screenshots are not shown
48. **Computer/browser control visibility — starlings-code** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
49. **Computer/browser control visibility — TUI** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
50. **Computer/browser control visibility — desktop** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
51. **Computer/browser control visibility — server / SDK** (pending): `starlings-server` installs no browser driver, so browser tools are unavailable to wire clients
52. **Computer/browser control visibility — ACP** (partial): in a build with the `browser` feature and `[browser] enabled`, browser tool calls are sent as tool calls of kind `other`; the action class, snapshots and screenshots are not sent
53. **Skills — starlings CLI** (partial): the model loads enabled skills through the `skill` and `skill_read` tools and the calls are shown like any tool call; listing, installing and enabling are `starlingsctl skill` commands; not exercised through this surface's own tests
54. **Skills — starlings-code** (pending): listing and managing skills is `starlingsctl skill`; this surface has not been exercised with a skill
55. **Skills — TUI** (partial): the model loads enabled skills through the `skill` and `skill_read` tools and the calls are shown like any tool call; listing, installing and enabling are `starlingsctl skill` commands; not exercised through this surface's own tests
56. **Skills — desktop** (pending): listing and managing skills is `starlingsctl skill`; this surface has not been exercised with a skill
57. **Skills — server / SDK** (partial): the model loads enabled skills through the `skill` and `skill_read` tools and the calls are shown like any tool call; listing, installing and enabling are `starlingsctl skill` commands; not exercised through this surface's own tests
58. **Skills — ACP** (partial): the model loads enabled skills through the `skill` and `skill_read` tools and the calls are shown like any tool call; listing, installing and enabling are `starlingsctl skill` commands; not exercised through this surface's own tests
59. **Session approval rules — starlings CLI** (partial): the approval prompt offers `[s]ession rule` with an editable prefix; listing and revoking rules is a wire operation the REPL does not expose
60. **Session approval rules — starlings-code** (pending): the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once
61. **Session approval rules — TUI** (partial): `s` at an approval prompt installs the rule the server suggests; the prefix cannot be edited and rules are not listed in the TUI
62. **Session approval rules — desktop** (pending): the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once
63. **Session approval rules — ACP** (pending): the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once
