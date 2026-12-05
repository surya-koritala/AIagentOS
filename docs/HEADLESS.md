# Headless JSON event stream

A headless `starlings` run (`-c`, a prompt argument, or piped input) writes
the answer as text by default. With `--output json` it writes newline-delimited
JSON events to standard output instead, one object per line, so CI jobs and
other tools can follow the run. Logs, progress lines and errors stay on
standard error.

```bash
starlings -c "run the tests and summarise failures" --output json
echo "$diff" | starlings --output=json "review this diff" | jq -c 'select(.type == "result")'
```

`--output text` is the default. `--output json` without a headless prompt is a
usage error (exit status 2).

## Lines

Every line has `schema` and `type`. The schema is `starlings.headless.v1`;
fields may be added within a version, never removed or renamed. A consumer
should refuse a schema it does not know.

### `item`

```json
{"schema":"starlings.headless.v1","type":"item","thread_id":"…","turn_id":"…","sequence":3,
 "item":{"item":"tool_call_completed","call_id":"call-1","name":"read_file","decision":"allowed",
         "reason":null,"duration_ms":2,"result_preview":"…","arguments_digest":"…","result_digest":"…","error":null}}
```

`item` is exactly the typed item a wire client receives in a `turn_item`
frame of the conversation protocol (see [PROTOCOL.md](PROTOCOL.md#items));
its own tag is the `item` field. `sequence` is the item's position in the turn,
from 0, as on the wire. The items include:

- `turn_started`, `agent_message_delta`, `agent_message`;
- `tool_call_started` and `tool_call_completed`, the latter with the gate
  `decision` (`allowed`, `denied`, ...), its `reason`, and an `error` when the
  gate allowed the call but the tool, sandbox or resource policy failed it;
- `server_request` (a headless client declares no capabilities, so none is
  normally raised: questions go unanswered and calls that need approval are
  refused, as in text mode);
- the orchestrator's items for `--orchestrate` (`report`, `verification`, ...);
- `error`, and `turn_completed` with the stop reason, content and `usage`
  (input, output and total tokens, model requests and tool calls).

### `result`

Always the last line.

```json
{"schema":"starlings.headless.v1","type":"result","thread_id":"…","exit_code":0,
 "stop_reason":"completed","content":"…","usage":{…},"receipt_id":"…",
 "verification":null,"error":null}
```

`exit_code` is the status the process exits with, unchanged from text mode:
0 completed, 1 failed, interrupted, rejected or a final verification that
failed, 3 an orchestrated plan that needs approval (then the line also has
`approval_needed: {plan_version, changing_steps}`). `thread_id` resumes the
conversation with `--conversation`. When the run cannot start (configuration,
provider, usage), the line has `stop_reason: null`, the `error`, and the exit
status (1, or 2 for a usage error).

## Notes

- Tests: `crates/cli/tests/headless_json.rs` (a wiremock model: two tool
  calls, one failing, a failed turn in pipe mode, and usage errors) and
  `json_events_of_a_plan_that_needs_approval_end_with_exit_status_3` in
  `crates/cli/tests/orchestrate.rs`.
- `starlings acp` is unaffected: it speaks ACP on standard output.
