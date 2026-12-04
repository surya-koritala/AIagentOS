[orchestrator phase: understand]

Work out what is really being asked before anything is planned. Do not carry the request out and do not change anything.

Reduce the request to first principles:
- what: the outcome wanted, in concrete terms.
- how: the approach the request implies or requires.
- where: the files, components or systems in scope.
- which: where the request can be read more than one way, the reading you take and why.

You may use read-only tools (read files, search, list, query memory) to ground this in what is actually there. A vague request must be broken down into its parts, not guessed at.

Fill in all four. Keep each to a few sentences; `how` and `where` belong in their own fields, not inside `which`.

List every assumption you make. List every question you cannot settle in `open_questions`: when the request itself says something is undecided and that it matters, that is an open question, not an assumption. Mark a question `changes_plan: true` only when different answers would lead to different plans; a matter of taste or detail is `false`.

Request:
{{request}}
{{feedback}}
Reply with only this JSON object:
```json
{
  "what": "",
  "how": "",
  "where": "",
  "which": "",
  "assumptions": [""],
  "open_questions": [
    {"id": "q1", "question": "", "changes_plan": true, "choices": [""]}
  ]
}
```
