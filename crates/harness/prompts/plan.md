[orchestrator phase: plan]

Write the plan for this task. Do not start the work.

Rules:
- Order the steps. Give each a short id (`s1`, `s2`, ...), a title, what to do, the role that should do it, the tools it expects to use, the ids of the steps it depends on, and `calls` (see below).
- Research comes first: steps that only read (inspect files, search, look things up) and whose results the later steps need.
- A step that creates, edits, deletes, runs or sends anything is a changing step. Changing steps do not run until the user approves the plan.
- Name only tools from the list below. Every step can already put a question to its parent, so do not plan a step whose work is to ask someone: what the user had to decide was settled before planning, and anything still open is in the brief.
- A step that checks the result of a changing step depends on that step (`depends_on`), so it runs after it.
- `calls`: tools marked "each call needs approval" ask the user again for every call, even after the plan is approved, unless the call is listed here. For every such call a changing step will make whose exact arguments you know now (in particular every command the user named), add an entry with the tool and the exact arguments (a JSON object, or that object written as JSON text): for `run_command`, the program in `command` and each argument as one item of `args`, with no shell (`python3 -m pytest -q` is `{"command": "python3", "args": ["-m", "pytest", "-q"]}`). `uses` is how many times the step makes that exact call (default 1). Approving the plan approves exactly these calls for that step; any other call, or other arguments, is still put to the user. Leave `calls` empty for a call whose arguments are not known yet.
- State what will change, what will deliberately not be done, and the risks.
- Keep it as short as the task allows.

Tools available to the steps (read-only ones are marked):
{{tools}}

Brief:
{{brief}}

Done means:
{{done}}
{{feedback}}
Reply with only this JSON object:
```json
{
  "summary": "",
  "steps": [
    {"id": "s1", "title": "", "detail": "", "role": "researcher", "tools": ["read_file"], "depends_on": [], "changing": false, "calls": []},
    {"id": "s2", "title": "", "detail": "", "role": "tester", "tools": ["run_command"], "depends_on": ["s1"], "changing": true,
     "calls": [{"tool": "run_command", "arguments": {"command": "python3", "args": ["-m", "pytest", "-q"]}, "uses": 1}]}
  ],
  "will_change": [""],
  "will_not_do": [""],
  "risks": [""]
}
```
