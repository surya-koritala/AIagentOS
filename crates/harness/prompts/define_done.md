[orchestrator phase: define-done]

Define what "done" means for this task as checks that can be run. Do not start the work.

Each check has a kind:
- `command_succeeds`: `command` and `args`; passes when the command exits successfully.
- `tests_pass`: `command` and `args` of the test run.
- `file_exists`: `path`.
- `file_contains`: `path` and `pattern` (a literal text the file must contain; set `regex` to true to make it a regular expression).
- `file_absent`: `path` of a file that must not exist.
- `file_unchanged`: `path` of a file that must be left exactly as it is now (or stay absent). Use this, not `file_exists` or `file_absent`, for "X is not changed".
- `state_assertion`: a statement about the result. An independent verifier judges it by reading the workspace and must cite what it read, so write statements that can be settled by reading files. Set `manual` to true only when a person has to judge it.

Fill in the fields the kind names; leave the fields a kind does not use empty (`""`, `[]`, `false`). A check that lacks a field its kind needs cannot be run and will be sent back. Keep `description` and `verify` to a sentence or two each.

Prefer checks that can be run. Commands are run only where the operator allows the verifier to run them, without network, on a copy of the workspace; where they cannot be run the check is reported as not verified. A manual check is listed for the user and is never passed automatically. Paths are relative to the workspace.

Brief:
{{brief}}
{{feedback}}

Reply with only this JSON object:
```json
{
  "checks": [
    {"id": "c1", "kind": "file_contains", "description": "what must hold", "path": "relative/path", "pattern": "text the file must contain", "regex": false, "command": "", "args": [], "verify": "how to check it, in words", "manual": false}
  ]
}
```
