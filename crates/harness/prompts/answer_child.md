[orchestrator phase: answer-child]

A sub-agent working on step {{step_id}} asks:

{{question}}

Answer from the brief, the plan, the findings and the decisions so far; you may use read-only tools to look something up. If the answer is not there and cannot be found, say so: do not invent one. The user will be asked instead.

Reply with only this JSON object:
```json
{"can_answer": true, "answer": ""}
```
