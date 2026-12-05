//! `starlings acp` end to end, in process: the agent on one end of a duplex
//! pipe, a hand-written JSON-RPC client on the other, a real kernel and a
//! scripted in-process model. No real ACP client is involved (see
//! `docs/ACP.md`).

#[allow(dead_code)]
#[path = "../../harness/tests/suite/common.rs"]
mod common;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{kernel_at, main_phase, register, step_done, Call, Reply};
use harness_server::{ConversationHub, HubConfig};
use kernel::AgentKernelImpl;
use serde_json::{json, Value};
use starlings_cli::acp::{self, AcpConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

struct Client {
    #[allow(dead_code)]
    kernel: Arc<AgentKernelImpl>,
    workspace: PathBuf,
    writer: WriteHalf<DuplexStream>,
    reader: BufReader<ReadHalf<DuplexStream>>,
    next_id: u64,
    /// Messages read while waiting for something else.
    backlog: VecDeque<Value>,
    _dir: tempfile::TempDir,
    _agent: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn client(
    orchestrate: bool,
    profile: &str,
    script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
) -> Client {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let kernel = kernel_at(&dir.path().join("data"));
    register(&kernel, script);
    let hub = ConversationHub::install(
        &kernel,
        HubConfig {
            default_provider: common::PROVIDER.into(),
            ..HubConfig::default()
        },
    );
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    let (agent_reader, agent_writer) = tokio::io::split(theirs);
    let agent = tokio::spawn(acp::serve(
        hub,
        Arc::clone(&kernel),
        AcpConfig {
            provider: common::PROVIDER.into(),
            profile: profile.into(),
            orchestrate,
        },
        agent_reader,
        agent_writer,
    ));
    let (reader, writer) = tokio::io::split(ours);
    Client {
        kernel,
        workspace,
        writer,
        reader: BufReader::new(reader),
        next_id: 0,
        backlog: VecDeque::new(),
        _dir: dir,
        _agent: agent,
    }
}

impl Client {
    async fn write(&mut self, message: Value) {
        let mut line = serde_json::to_vec(&message).unwrap();
        line.push(b'\n');
        self.writer.write_all(&line).await.unwrap();
    }

    async fn read(&mut self) -> Value {
        if let Some(message) = self.backlog.pop_front() {
            return message;
        }
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(30), self.reader.read_line(&mut line))
            .await
            .expect("the agent stalled")
            .unwrap();
        assert_ne!(read, 0, "the agent closed the connection");
        let message: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(message["jsonrpc"], "2.0", "{message}");
        message
    }

    /// Send a request without waiting for its response.
    async fn send(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.write(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        id
    }

    /// Read until the response to `id`, returning it and everything the
    /// agent sent before it. `on_request` answers the agent's own requests.
    async fn until_response(
        &mut self,
        id: u64,
        mut on_request: impl FnMut(&Value) -> Option<Value>,
    ) -> (Value, Vec<Value>) {
        let mut seen = Vec::new();
        loop {
            let message = self.read().await;
            if message.get("method").is_none() && message["id"] == json!(id) {
                return (message, seen);
            }
            if message.get("method").is_some() && message.get("id").is_some() {
                if let Some(result) = on_request(&message) {
                    self.write(json!({"jsonrpc": "2.0", "id": message["id"], "result": result}))
                        .await;
                }
            }
            seen.push(message);
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> (Value, Vec<Value>) {
        let id = self.send(method, params).await;
        self.until_response(id, |request| panic!("unexpected agent request: {request}"))
            .await
    }

    async fn initialize(&mut self) -> Value {
        let (response, _) = self
            .call(
                "initialize",
                json!({"protocolVersion": 1, "clientCapabilities": {"fs": {"readTextFile": true}}}),
            )
            .await;
        response["result"].clone()
    }

    async fn new_session(&mut self) -> String {
        let cwd = self.workspace.to_string_lossy().to_string();
        let (response, _) = self
            .call("session/new", json!({"cwd": cwd, "mcpServers": []}))
            .await;
        response["result"]["sessionId"]
            .as_str()
            .unwrap_or_else(|| panic!("no session id in {response}"))
            .to_string()
    }
}

fn updates<'a>(messages: &'a [Value], kind: &str) -> Vec<&'a Value> {
    messages
        .iter()
        .filter(|message| message["method"] == "session/update")
        .map(|message| &message["params"]["update"])
        .filter(|update| update["sessionUpdate"] == kind)
        .collect()
}

fn text_of(messages: &[Value], kind: &str) -> String {
    updates(messages, kind)
        .iter()
        .filter_map(|update| update["content"]["text"].as_str())
        .collect()
}

fn prompt(session: &str, text: &str) -> Value {
    json!({"sessionId": session, "prompt": [{"type": "text", "text": text}]})
}

#[tokio::test]
async fn initialize_negotiates_version_one_and_is_required_first() {
    let mut client = client(false, "standard", |_| Reply::Text("hi".into())).await;
    let (refused, _) = client.call("session/new", json!({"cwd": "/"})).await;
    assert_eq!(refused["error"]["code"], -32600, "{refused}");

    let result = client.initialize().await;
    assert_eq!(result["protocolVersion"], 1);
    assert_eq!(result["agentCapabilities"]["loadSession"], true);
    assert_eq!(
        result["agentCapabilities"]["promptCapabilities"],
        json!({"image": false, "audio": false, "embeddedContext": true})
    );
    assert_eq!(result["authMethods"], json!([]));

    let (unknown, _) = client.call("session/unknown", json!({})).await;
    assert_eq!(unknown["error"]["code"], -32601);
    let (invalid, _) = client.call("session/new", json!({"cwd": "relative"})).await;
    assert_eq!(invalid["error"]["code"], -32602);
    // A line that is not JSON gets a parse error and the agent keeps going.
    client.writer.write_all(b"not json\n").await.unwrap();
    let error = client.read().await;
    assert_eq!(error["error"]["code"], -32700);
    assert!(!client.new_session().await.is_empty());
}

#[tokio::test]
async fn a_prompt_streams_tool_calls_and_the_answer() {
    let mut client = client(false, "standard", |call| match call.round() {
        0 => Reply::Tool("list_directory", json!({"path": "."})),
        _ => Reply::Text("one file: readme.txt".into()),
    })
    .await;
    std::fs::write(client.workspace.join("readme.txt"), "hi").unwrap();
    client.initialize().await;
    let session = client.new_session().await;
    let (response, seen) = client
        .call(
            "session/prompt",
            json!({"sessionId": session, "prompt": [
                {"type": "text", "text": "what is here?"},
                {"type": "resource_link", "uri": "file:///notes.md", "name": "notes"},
            ]}),
        )
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn", "{response}");
    for message in &seen {
        assert_eq!(message["method"], "session/update", "{message}");
        assert_eq!(message["params"]["sessionId"], session.as_str());
        assert!(message.get("id").is_none(), "updates are notifications");
    }
    let calls = updates(&seen, "tool_call");
    assert_eq!(calls.len(), 1, "{seen:#?}");
    assert_eq!(calls[0]["title"], "list_directory");
    assert_eq!(calls[0]["kind"], "read");
    assert_eq!(calls[0]["status"], "in_progress");
    assert_eq!(calls[0]["rawInput"]["path"], ".");
    let finished = updates(&seen, "tool_call_update");
    assert_eq!(finished.len(), 1, "{seen:#?}");
    assert_eq!(finished[0]["toolCallId"], calls[0]["toolCallId"]);
    assert_eq!(finished[0]["status"], "completed");
    assert!(finished[0]["content"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("readme.txt"));
    assert_eq!(
        text_of(&seen, "agent_message_chunk"),
        "one file: readme.txt"
    );
}

fn deleting(call: &Call) -> Reply {
    match call.round() {
        0 => Reply::Tool("delete_file", json!({"path": "victim.txt"})),
        _ => Reply::Text(format!("result: {}", call.tool_results.join(" | "))),
    }
}

#[tokio::test]
async fn a_call_that_needs_approval_asks_the_client_and_runs_once_when_allowed() {
    let mut client = client(false, "elevated", deleting).await;
    let victim = client.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    client.initialize().await;
    let session = client.new_session().await;
    let id = client
        .send("session/prompt", prompt(&session, "clean up"))
        .await;
    let mut asked = Vec::new();
    let victim_then = victim.clone();
    let (response, seen) = client
        .until_response(id, |request| {
            assert_eq!(request["method"], "session/request_permission");
            assert!(victim_then.exists(), "nothing runs before the answer");
            asked.push(request.clone());
            Some(json!({"outcome": {"outcome": "selected", "optionId": "allow"}}))
        })
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn", "{response}");
    assert_eq!(asked.len(), 1);
    let params = &asked[0]["params"];
    assert_eq!(params["sessionId"], session.as_str());
    assert_eq!(params["toolCall"]["kind"], "delete");
    assert_eq!(params["toolCall"]["status"], "pending");
    assert_eq!(params["toolCall"]["rawInput"]["path"], "victim.txt");
    // Only single-use choices are offered.
    let kinds: Vec<&str> = params["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["allow_once", "reject_once"]);
    assert!(!victim.exists(), "the allowed call ran");
    // The permission request names the same call the updates do.
    let calls = updates(&seen, "tool_call");
    assert_eq!(calls[0]["toolCallId"], params["toolCall"]["toolCallId"]);
    let finished = updates(&seen, "tool_call_update");
    assert_eq!(finished.last().unwrap()["status"], "completed");
}

#[tokio::test]
async fn anything_but_an_explicit_allow_refuses_the_call() {
    for (answer, label) in [
        (
            json!({"outcome": {"outcome": "selected", "optionId": "reject"}}),
            "rejected",
        ),
        (
            json!({"outcome": {"outcome": "selected", "optionId": "allow_always"}}),
            "unknown option",
        ),
        (json!({"outcome": {"outcome": "cancelled"}}), "cancelled"),
        (json!({"unexpected": true}), "malformed"),
    ] {
        let mut client = client(false, "elevated", deleting).await;
        let victim = client.workspace.join("victim.txt");
        std::fs::write(&victim, "precious").unwrap();
        client.initialize().await;
        let session = client.new_session().await;
        let id = client
            .send("session/prompt", prompt(&session, "clean up"))
            .await;
        let (response, seen) = client.until_response(id, |_| Some(answer.clone())).await;
        assert!(victim.exists(), "{label}: the call must not run");
        assert_eq!(
            response["result"]["stopReason"], "end_turn",
            "{label}: {response}"
        );
        let finished = updates(&seen, "tool_call_update");
        assert_eq!(finished.last().unwrap()["status"], "failed", "{label}");
        assert!(
            text_of(&seen, "agent_message_chunk").contains("denied"),
            "{label}: the model is told the call was denied"
        );
    }

    // A client that answers the permission request with an error.
    let mut client = client(false, "elevated", deleting).await;
    let victim = client.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    client.initialize().await;
    let session = client.new_session().await;
    let id = client
        .send("session/prompt", prompt(&session, "clean up"))
        .await;
    loop {
        let message = client.read().await;
        if message["method"] == "session/request_permission" {
            client
                .write(json!({"jsonrpc": "2.0", "id": message["id"],
                              "error": {"code": -32601, "message": "not supported"}}))
                .await;
            break;
        }
    }
    let (response, _) = client.until_response(id, |_| None).await;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    assert!(victim.exists());
}

#[tokio::test]
async fn session_cancel_ends_the_prompt_as_cancelled() {
    let mut client = client(false, "standard", |call| {
        if call.prompt.contains("slow") {
            Reply::After(
                Duration::from_secs(60),
                Box::new(Reply::Text("late".into())),
            )
        } else {
            Reply::Text("quick".into())
        }
    })
    .await;
    client.initialize().await;
    let session = client.new_session().await;
    let id = client
        .send("session/prompt", prompt(&session, "a slow one"))
        .await;
    // A second prompt on the same session is refused while one runs.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let second = client
        .send("session/prompt", prompt(&session, "another"))
        .await;
    let (refused, _) = client.until_response(second, |_| None).await;
    assert_eq!(refused["error"]["code"], -32600, "{refused}");

    client
        .write(json!({"jsonrpc": "2.0", "method": "session/cancel",
                      "params": {"sessionId": session}}))
        .await;
    let (response, _) = client.until_response(id, |_| None).await;
    assert_eq!(response["result"]["stopReason"], "cancelled", "{response}");

    // The session takes another prompt.
    let (response, seen) = client
        .call("session/prompt", prompt(&session, "now a fast one"))
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    assert_eq!(text_of(&seen, "agent_message_chunk"), "quick");
}

#[tokio::test]
async fn session_load_replays_the_conversation_and_continues_it() {
    let mut client = client(false, "standard", |call| {
        Reply::Text(format!("echo: {}", call.prompt))
    })
    .await;
    client.initialize().await;
    let session = client.new_session().await;
    let (response, _) = client
        .call(
            "session/prompt",
            prompt(&session, "remember the word heron"),
        )
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn");

    let cwd = client.workspace.to_string_lossy().to_string();
    let (loaded, replay) = client
        .call(
            "session/load",
            json!({"sessionId": session, "cwd": cwd, "mcpServers": []}),
        )
        .await;
    assert!(loaded.get("error").is_none(), "{loaded}");
    assert!(loaded["result"].is_null());
    assert!(
        text_of(&replay, "user_message_chunk").contains("remember the word heron"),
        "{replay:#?}"
    );
    assert!(
        text_of(&replay, "agent_message_chunk").contains("echo: remember the word heron"),
        "{replay:#?}"
    );
    let (response, _) = client
        .call("session/prompt", prompt(&session, "and again"))
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn");

    for bad in ["not-a-thread", "00000000-0000-4000-8000-000000000000"] {
        let (refused, _) = client
            .call("session/load", json!({"sessionId": bad, "cwd": "/"}))
            .await;
        assert_eq!(refused["error"]["code"], -32602, "{bad}: {refused}");
    }
    let (refused, _) = client.call("session/prompt", prompt("nope", "hi")).await;
    assert_eq!(refused["error"]["code"], -32602);
}

fn two_steps() -> Value {
    json!([
        {"id": "s1", "title": "look at the workspace", "detail": "list it", "role": "explorer",
         "tools": ["list_directory"], "changing": false},
        {"id": "s2", "title": "write the note", "detail": "write notes.txt", "role": "writer",
         "tools": ["write_file"], "depends_on": ["s1"], "changing": true},
    ])
}

fn note_script(call: &Call) -> Reply {
    if let Some(reply) = main_phase(call, "full", two_steps()) {
        return reply;
    }
    match (call.phase.as_str(), call.round()) {
        ("step s1", _) => step_done("the workspace is empty"),
        ("step s2", 0) => Reply::Tool(
            "write_file",
            json!({"path": "notes.txt", "content": "hello"}),
        ),
        ("step s2", _) => common::json_reply(json!({
            "status": "done", "summary": "wrote the note",
            "findings": [], "files_touched": ["notes.txt"], "open_questions": [],
        })),
        _ => Reply::Text("plain answer".into()),
    }
}

#[tokio::test]
async fn an_orchestrated_prompt_sends_the_plan_and_waits_for_permission() {
    let mut client = client(true, "standard", note_script).await;
    let note = client.workspace.join("notes.txt");
    client.initialize().await;
    let session = client.new_session().await;
    let id = client
        .send("session/prompt", prompt(&session, "add a note"))
        .await;
    let mut asked = Vec::new();
    let note_then = note.clone();
    let (response, seen) = client
        .until_response(id, |request| {
            assert!(
                !note_then.exists(),
                "nothing changes before the plan is approved"
            );
            asked.push(request.clone());
            Some(json!({"outcome": {"outcome": "selected", "optionId": "allow"}}))
        })
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn", "{response}");
    assert_eq!(asked.len(), 1, "{asked:#?}");
    let call = &asked[0]["params"]["toolCall"];
    assert_eq!(call["toolCallId"], "plan-v1");
    assert_eq!(call["kind"], "other");
    assert!(call["content"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("== Report (plan version 1) =="));
    let plans = updates(&seen, "plan");
    assert!(!plans.is_empty(), "{seen:#?}");
    let entries = plans[0]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["content"], "write the note (changes state)");
    assert_eq!(entries[1]["status"], "pending");
    assert!(text_of(&seen, "agent_thought_chunk").contains("Plan version 1 approved."));
    assert!(text_of(&seen, "agent_message_chunk").contains("== Final report =="));
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");

    // Rejecting a plan changes nothing.
    let mut client = self::client(true, "standard", note_script).await;
    let note = client.workspace.join("notes.txt");
    client.initialize().await;
    let session = client.new_session().await;
    let id = client
        .send("session/prompt", prompt(&session, "add a note"))
        .await;
    let (response, _) = client
        .until_response(id, |_| {
            Some(json!({"outcome": {"outcome": "selected", "optionId": "reject"}}))
        })
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    assert!(!note.exists());
}

fn writing(call: &Call) -> Reply {
    match call.round() {
        0 => Reply::Tool(
            "write_file",
            json!({"path": "notes.txt", "content": "hello"}),
        ),
        _ => Reply::Text("wrote it".into()),
    }
}

#[tokio::test]
async fn slash_commands_list_rewind_undo_and_dry_run_without_reaching_the_model() {
    let mut client = client(false, "standard", writing).await;
    let note = client.workspace.join("notes.txt");
    client.initialize().await;
    let session = client.new_session().await;

    // The commands are announced once the client knows the session.
    let (response, seen) = client
        .call("session/prompt", prompt(&session, "write the note"))
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn", "{response}");
    let announced = updates(&seen, "available_commands_update");
    assert_eq!(announced.len(), 1, "{seen:#?}");
    let names: Vec<&str> = announced[0]["availableCommands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "checkpoints",
            "rewind",
            "undo",
            "dry-run",
            "skills",
            "skill"
        ]
    );
    assert!(note.exists());

    let (_, seen) = client
        .call("session/prompt", prompt(&session, "/checkpoints"))
        .await;
    let listed = text_of(&seen, "agent_message_chunk");
    assert!(listed.contains("write_file"), "{listed}");
    assert!(updates(&seen, "tool_call").is_empty());

    let (_, seen) = client
        .call("session/prompt", prompt(&session, "/rewind --files"))
        .await;
    assert!(!note.exists(), "{}", text_of(&seen, "agent_message_chunk"));
    let (_, seen) = client
        .call("session/prompt", prompt(&session, "/undo"))
        .await;
    assert_eq!(
        std::fs::read_to_string(&note).unwrap(),
        "hello",
        "{}",
        text_of(&seen, "agent_message_chunk")
    );
    let (_, seen) = client
        .call("session/prompt", prompt(&session, "/skills"))
        .await;
    assert!(text_of(&seen, "agent_message_chunk").contains("No skills"));

    // Dry run: the next prompt's write is judged, not run.
    std::fs::remove_file(&note).unwrap();
    let (_, seen) = client
        .call("session/prompt", prompt(&session, "/dry-run on"))
        .await;
    assert!(text_of(&seen, "agent_message_chunk").contains("Dry run on"));
    let (response, _) = client
        .call("session/prompt", prompt(&session, "write the note"))
        .await;
    assert_eq!(response["result"]["stopReason"], "end_turn", "{response}");
    assert!(!note.exists());
}
