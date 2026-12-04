//! Drive one turn of a thread on a running `starlings-server`.
//!
//! ```bash
//! cargo run -p starlings-sdk --example thread_turn -- 127.0.0.1:7777 \
//!     "Run the shell command 'echo hello' and tell me what it printed" --reconnect
//! ```
//!
//! Each item of the turn is printed as one line of JSON. Every server
//! request (a tool approval, a question, a plan approval) is answered:
//! approvals are granted unless `--deny` is given, and a question gets the
//! text after `--answer`. With `--reconnect` the stream connection is
//! dropped when the first tool approval arrives; the example then connects
//! again, reads the pending request back from the thread, re-attaches to the
//! turn and answers the request that is delivered again. `--orchestrate`
//! runs the turn through the orchestrator (plan, approval, sub-agents); a
//! sub-agent's tool approval names its step and role in `origin`.

use kernel::conversation::{ServerRequestBody, TurnMode};
use starlings_sdk::{
    KernelClient, SdkError, ThreadClient, ThreadStartOptions, TurnEvent, TurnOptions,
};

#[tokio::main]
async fn main() -> Result<(), SdkError> {
    let mut arguments = std::env::args().skip(1);
    let usage =
        "usage: thread_turn ADDR PROMPT [--deny] [--reconnect] [--orchestrate] [--answer TEXT]";
    let (Some(address), Some(prompt)) = (arguments.next(), arguments.next()) else {
        return Err(SdkError::Configuration(usage.into()));
    };
    let (mut deny, mut reconnect, mut reply) = (false, false, String::from("yes"));
    let mut mode = TurnMode::Direct;
    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--deny" => deny = true,
            "--reconnect" => reconnect = true,
            "--orchestrate" => mode = TurnMode::Orchestrate,
            "--answer" => reply = arguments.next().unwrap_or_default(),
            _ => return Err(SdkError::Configuration(usage.into())),
        }
    }

    let control = KernelClient::connect(&address).await?;
    let stream = KernelClient::connect(&address).await?;
    let mut thread = ThreadClient::start(control, stream, ThreadStartOptions::default()).await?;
    println!("thread {}", thread.thread_id());

    let mut turn = thread
        .start_turn(prompt, TurnOptions::interactive().with_mode(mode))
        .await?;
    loop {
        let Some(event) = turn.next().await? else {
            break;
        };
        let request = match event {
            TurnEvent::Item(item) => {
                println!("{}", serde_json::to_string(&item).unwrap_or_default());
                continue;
            }
            TurnEvent::Request(request) => request,
        };
        println!("request {} {:?}", request.request_id, request.body);
        let approval = matches!(request.body, ServerRequestBody::ToolApproval { .. });
        if approval && std::mem::take(&mut reconnect) {
            // Lose the stream connection while the request is unanswered.
            let (turn_id, seen) = (turn.turn_id().to_string(), turn.last_sequence());
            drop(turn);
            thread.replace_stream_connection(KernelClient::connect(&address).await?);
            let pending = thread.refresh().await?.pending_requests.len();
            println!("reconnected: {pending} pending request(s) listed by the thread");
            // Attach from just before the request so it is delivered again.
            turn = thread
                .attach_turn(turn_id, seen.and_then(|sequence| sequence.checked_sub(1)))
                .await?;
            continue;
        }
        match request.body {
            ServerRequestBody::UserQuestion { .. } => {
                thread
                    .answer_question(&request.request_id, reply.clone())
                    .await?
            }
            _ if deny => {
                thread
                    .deny(&request.request_id, Some("denied by the example".into()))
                    .await?
            }
            _ => thread.approve(&request.request_id).await?,
        }
        println!("answered {}", request.request_id);
    }
    if let Some(outcome) = turn.outcome() {
        println!("stop_reason {:?}", outcome.stop_reason);
        println!("receipt {:?}", outcome.receipt_id);
        println!("answer {}", outcome.content);
    }
    Ok(())
}
