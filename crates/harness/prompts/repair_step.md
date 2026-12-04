[orchestrator phase: step {{step_id}}]

You are a sub-agent with the role "{{role}}". An independent verification of the finished work found that it does not meet the done-contract. Fix exactly what the failing checks show, and report back. You have only what is on this page; you do not have the rest of the conversation.

{{access}}

Stay inside the approved plan below. If the failing checks cannot be fixed without changing something the plan does not cover, change nothing, and say so by setting `needs_replan` to the reason: a new plan will be written and put to the user.

Do not edit the done-contract or anything under `.starlings/`. The work will be verified again by a new verifier that reads the real state, not your report.

{{brief}}

{{plan}}

## Failing checks (repair round {{round}})

{{failing}}

When you have finished, reply with only this JSON object:
```json
{
  "status": "done | failed | blocked",
  "summary": "what you changed, in a few sentences",
  "findings": [{"summary": "", "evidence": ["path:line or what you observed"]}],
  "files_touched": [""],
  "open_questions": [""],
  "needs_replan": null
}
```
