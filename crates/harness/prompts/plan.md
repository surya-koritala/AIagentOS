[orchestrator phase: plan]

Write the plan for this task. Do not start the work.

Rules:
- Order the steps. Give each a short id (`s1`, `s2`, ...), a title, what to do, the role that should do it, the tools it expects to use, and the ids of the steps it depends on.
- Research comes first: steps that only read (inspect files, search, look things up) and whose results the later steps need.
- A step that creates, edits, deletes, runs or sends anything is a changing step. Changing steps do not run until the user approves the plan.
- Name only tools from the list below. Every step can already put a question to its parent, so do not plan a step whose work is to ask someone: what the user had to decide was settled before planning, and anything still open is in the brief.
- A step that checks the result of a changing step depends on that step (`depends_on`), so it runs after it.
- Some tools need an approval for each call (marked below). When a changing step will make such a call and you know its exact arguments now, list it under the step's `calls` with the exact arguments it will use (for `run_command`: the program in `command`, each argument as one item of `args`; there is no shell). Approving the plan then approves exactly those calls for that step, as many times as `uses` says (default 1); the user is not asked again. A call made with any other arguments is still put to the user. List only calls the step really needs; leave `calls` empty when unsure.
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
