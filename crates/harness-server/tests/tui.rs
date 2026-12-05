//! The TUI's conversation client and view against a real server: the same
//! `TuiClient` the binary uses, the render-free `ConversationView`, and a
//! scripted in-process model.

#[allow(dead_code)]
#[path = "../../harness/tests/suite/common.rs"]
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{kernel_at, main_config, register, Reply};
use harness_server::{ConversationHub, HubConfig};
use kernel::syscall_server::SyscallServer;
use serde_json::json;
use starlings_sdk::{TurnMode, TurnOptions};
use starlings_tui::app::Key;
use starlings_tui::conversation::{ConversationAction, ConversationUpdate, ConversationView};
use starlings_tui::TuiClient;
use tokio::sync::mpsc;

/// Perform a view action the way the binary's event loop does.
fn perform(
    action: ConversationAction,
    client: &starlings_tui::TuiMessageClient,
    updates: &mpsc::UnboundedSender<ConversationUpdate>,
) {
    let client = client.clone();
    let updates = updates.clone();
    tokio::spawn(async move {
        match action {
            ConversationAction::StartTurn {
                thread_id,
                turn_id,
                input,
                mode,
                dry_run,
            } => {
                let options = TurnOptions::interactive()
                    .with_mode(mode)
                    .with_dry_run(dry_run)
                    .with_turn_id(turn_id.clone());
                let events = updates.clone();
                let (thread, turn) = (thread_id.clone(), turn_id.clone());
                if let Err(error) = client
                    .run_turn(thread_id.clone(), input, options, move |event| {
                        let _ = events.send(ConversationUpdate::Event {
                            thread_id: thread.clone(),
                            turn_id: turn.clone(),
                            event: Box::new(event.clone()),
                        });
                    })
                    .await
                {
                    let _ = updates.send(ConversationUpdate::StreamFailed {
                        thread_id,
                        turn_id,
                        error: error.to_string(),
                    });
                }
            }
            ConversationAction::Answer {
                thread_id,
                request_id,
                answer,
            } => {
                if let Err(error) = client
                    .answer_request(thread_id.clone(), request_id, answer)
                    .await
                {
                    let _ = updates.send(ConversationUpdate::ControlFailed {
                        thread_id,
                        error: error.to_string(),
                    });
                }
            }
            ConversationAction::Interrupt { thread_id, turn_id } => {
                let _ = client.interrupt_turn(thread_id, turn_id).await;
            }
            ConversationAction::Steer {
                thread_id,
                turn_id,
                text,
            } => {
                let _ = client.steer_turn(thread_id, turn_id, text).await;
            }
            ConversationAction::Command { thread_id, command } => {
                let update = match client.run_command(thread_id.clone(), command).await {
                    Ok(lines) => ConversationUpdate::CommandOutput { thread_id, lines },
                    Err(error) => ConversationUpdate::ControlFailed {
                        thread_id,
                        error: error.to_string(),
                    },
                };
                let _ = updates.send(update);
            }
            ConversationAction::Close => {}
        }
    });
}

/// Apply updates until `done` holds.
async fn pump(
    view: &mut ConversationView,
    updates: &mut mpsc::UnboundedReceiver<ConversationUpdate>,
    done: impl Fn(&ConversationView) -> bool,
) {
    while !done(view) {
        let update = tokio::time::timeout(Duration::from_secs(30), updates.recv())
            .await
            .unwrap_or_else(|_| panic!("the view stalled at:\n{}", view.lines().join("\n")))
            .expect("the update channel closed");
        view.apply_update(update);
    }
}

#[tokio::test]
async fn the_tui_runs_a_turn_shows_the_tool_call_and_answers_its_approval() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let victim = workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let kernel = kernel_at(&dir.path().join("data"));
    register(&kernel, |call| match call.round() {
        0 => Reply::Tool("list_directory", json!({"path": "."})),
        1 => Reply::Tool("delete_file", json!({"path": "victim.txt"})),
        _ => Reply::Text("removed it".into()),
    });
    ConversationHub::install(
        &kernel,
        HubConfig {
            default_provider: common::PROVIDER.into(),
            ..HubConfig::default()
        },
    );
    let agent = kernel
        .create_agent_full(kernel::AgentConfig {
            permission_profile: "elevated".into(),
            ..main_config(workspace)
        })
        .await
        .unwrap()
        .id;
    let server = SyscallServer::bind(Arc::clone(&kernel), "127.0.0.1:0")
        .await
        .unwrap();
    let address = server.local_addr().unwrap().to_string();
    let _task = tokio::spawn(server.serve());

    let client = TuiClient::connect(&address, None).await.unwrap();
    let messages = client.message_client();
    let (sender, mut updates) = mpsc::unbounded_channel();
    let mut view = ConversationView::new(agent.to_string(), "main");
    assert_eq!(view.mode, TurnMode::Direct);

    for character in "clean up".chars() {
        assert!(view.on_key(Key::Char(character)).is_none());
    }
    perform(view.on_key(Key::Enter).unwrap(), &messages, &sender);
    pump(&mut view, &mut updates, |view| view.pending.is_some()).await;
    let lines = view.lines();
    assert!(lines.contains(&"you: clean up".to_string()), "{lines:#?}");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("  ✓ list_directory (read-only)")),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("? approve delete_file")),
        "{lines:#?}"
    );
    assert!(victim.exists(), "nothing ran before the answer");

    perform(view.on_key(Key::Char('y')).unwrap(), &messages, &sender);
    pump(&mut view, &mut updates, |view| !view.in_turn()).await;
    assert!(!victim.exists());
    let lines = view.lines();
    assert!(lines.contains(&"    → approved".to_string()), "{lines:#?}");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("  ✓ delete_file (changes state)")),
        "{lines:#?}"
    );
    assert!(
        lines.contains(&"agent: removed it".to_string()),
        "{lines:#?}"
    );
    assert!(
        lines.last().unwrap().contains("turn completed"),
        "{lines:#?}"
    );
}

/// Type `text` and press Enter.
fn type_line(view: &mut ConversationView, text: &str) -> Option<ConversationAction> {
    for character in text.chars() {
        assert!(view.on_key(Key::Char(character)).is_none());
    }
    view.on_key(Key::Enter)
}

#[tokio::test]
async fn the_tui_dry_runs_a_turn_then_lists_rewinds_and_undoes_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let note = workspace.join("notes.txt");
    let kernel = kernel_at(&dir.path().join("data"));
    register(&kernel, |call| match call.round() {
        0 => Reply::Tool(
            "write_file",
            json!({"path": "notes.txt", "content": "hello"}),
        ),
        _ => Reply::Text("wrote it".into()),
    });
    ConversationHub::install(
        &kernel,
        HubConfig {
            default_provider: common::PROVIDER.into(),
            ..HubConfig::default()
        },
    );
    let agent = kernel
        .create_agent_full(main_config(workspace))
        .await
        .unwrap()
        .id;
    let server = SyscallServer::bind(Arc::clone(&kernel), "127.0.0.1:0")
        .await
        .unwrap();
    let address = server.local_addr().unwrap().to_string();
    let _task = tokio::spawn(server.serve());
    let client = TuiClient::connect(&address, None).await.unwrap();
    let messages = client.message_client();
    let (sender, mut updates) = mpsc::unbounded_channel();
    let mut view = ConversationView::new(agent.to_string(), "main");

    // `/dry-run` is a local switch: the next turn is judged, not run.
    assert!(type_line(&mut view, "/dry-run").is_none());
    assert!(view.dry_run);
    assert_eq!(view.prompt(), "direct dry-run> ");
    perform(
        type_line(&mut view, "write a note").unwrap(),
        &messages,
        &sender,
    );
    pump(&mut view, &mut updates, |view| !view.in_turn()).await;
    assert!(!note.exists(), "{:#?}", view.lines());

    assert!(type_line(&mut view, "/dry-run off").is_none());
    perform(
        type_line(&mut view, "write a note").unwrap(),
        &messages,
        &sender,
    );
    pump(&mut view, &mut updates, |view| !view.in_turn()).await;
    assert!(note.exists(), "{:#?}", view.lines());

    let command = |view: &mut ConversationView, line: &str| {
        let action = type_line(view, line).unwrap();
        assert!(
            matches!(action, ConversationAction::Command { .. }),
            "{action:?}"
        );
        action
    };
    let notes = |view: &ConversationView| view.lines().len();
    let before = notes(&view);
    perform(command(&mut view, "/checkpoints"), &messages, &sender);
    pump(&mut view, &mut updates, |view| notes(view) > before).await;
    assert!(
        view.lines()
            .iter()
            .any(|line| line.contains("write_file notes.txt")),
        "{:#?}",
        view.lines()
    );

    let before = notes(&view);
    perform(command(&mut view, "/rewind --files"), &messages, &sender);
    pump(&mut view, &mut updates, |view| notes(view) > before).await;
    assert!(!note.exists(), "{:#?}", view.lines());
    assert!(view
        .lines()
        .iter()
        .any(|line| line.contains("notes.txt — removed")));

    let before = notes(&view);
    perform(command(&mut view, "/undo"), &messages, &sender);
    pump(&mut view, &mut updates, |view| notes(view) > before).await;
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");

    let before = notes(&view);
    perform(command(&mut view, "/skills"), &messages, &sender);
    pump(&mut view, &mut updates, |view| notes(view) > before).await;
    assert!(view
        .lines()
        .iter()
        .any(|line| line.contains("no skills apply to this thread")));
}
