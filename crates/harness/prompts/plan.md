[orchestrator phase: plan]

Write the plan for this task. Do not start the work.

Rules:
- Order the steps. Give each a short id (`s1`, `s2`, ...), a title, what to do, the role that should do it, the tools it expects to use, and the ids of the steps it depends on.
- Research comes first: steps that only read (inspect files, search, look things up) and whose results the later steps need.
- A step that creates, edits, deletes, runs or sends anything is a changing step. Changing steps do not run until the user approves the plan.
- Name only tools from the list below. Every step can already put a question to its parent, so do not plan a step whose work is to ask someone: what the user had to decide was settled before planning, and anything still open is in the brief.
- A step that checks the result of a changing step depends on that step (`depends_on`), so it runs after it.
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
    {"id": "s1", "title": "", "detail": "", "role": "researcher", "tools": ["read_file"], "depends_on": [], "changing": false}
  ],
  "will_change": [""],
  "will_not_do": [""],
  "risks": [""]
}
```
