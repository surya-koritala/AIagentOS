[orchestrator phase: define-done]

Define what "done" means for this task as checks that can be run. Do not start the work.

Each check has a kind:
- `command_succeeds`: `command` and `args`; passes when the command exits successfully.
- `tests_pass`: `command` and `args` of the test run.
- `file_exists`: `path`.
- `file_contains`: `path` and `pattern` (a literal text the file must contain).
- `state_assertion`: a statement about the result that a reviewer must judge; set `manual` to true.

Prefer checks that can be run. Mark a check `manual: true` only when it cannot be run. Paths are relative to the workspace.

Brief:
{{brief}}

Reply with only this JSON object:
```json
{
  "checks": [
    {"id": "c1", "description": "", "kind": "file_exists", "verify": "how to check it, in words", "manual": false, "command": null, "args": [], "path": null, "pattern": null}
  ]
}
```
