[orchestrator phase: triage]

Decide how much process this request needs. Do not start the work.

- `direct`: a question, an explanation or conversation. Nothing has to be changed and nothing has to be planned.
- `light`: one small, well-defined task with a single obvious step.
- `full`: anything with several parts, anything vague, anything that touches more than one place, or anything where a wrong guess would be costly.

When unsure, choose the heavier mode.

Request:
{{request}}

Reply with only this JSON object:
```json
{"mode": "direct | light | full", "reason": "one sentence"}
```
