//! Parsing and rendering for the interactive session's `/checkpoints`,
//! `/rewind` and `/undo` commands.
//!
//! These are operator commands: they call the kernel's rewind API directly
//! and are not tools a model can call.

use kernel::file_checkpoints::{
    CheckpointId, CheckpointSummary, RewindAction, RewindReport, RewindScope, StepKind,
};

/// A parsed rewind-family command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewindCommand {
    /// `/checkpoints`: list this conversation's checkpoints.
    List,
    /// `/rewind [id] [--files|--conversation|--both] [--force]`. Without an
    /// id, the first step of the latest turn is used (undo the whole turn).
    Rewind {
        /// Checkpoint to rewind to.
        to: Option<CheckpointId>,
        /// What to restore.
        scope: RewindScope,
        /// Overwrite files changed outside the checkpointed steps.
        force: bool,
    },
    /// `/undo [--force]`: undo the last changing step (files only).
    Undo {
        /// Overwrite files changed outside the checkpointed steps.
        force: bool,
    },
}

/// Parse one input line. `Ok(None)` means the line is not a rewind-family
/// command; `Err` carries a usage message.
pub fn parse(input: &str) -> Result<Option<RewindCommand>, String> {
    let mut words = input.split_whitespace();
    let command = words.next().unwrap_or("");
    let rest: Vec<&str> = words.collect();
    match command {
        "/checkpoints" if rest.is_empty() => Ok(Some(RewindCommand::List)),
        "/checkpoints" => Err("Use: /checkpoints".into()),
        "/undo" => match rest.as_slice() {
            [] => Ok(Some(RewindCommand::Undo { force: false })),
            ["--force"] => Ok(Some(RewindCommand::Undo { force: true })),
            _ => Err("Use: /undo [--force]".into()),
        },
        "/rewind" => {
            let usage = "Use: /rewind [id] [--files|--conversation|--both] [--force]";
            let mut to = None;
            let mut scope = None;
            let mut force = false;
            for word in rest {
                let chosen = match word {
                    "--files" => Some(RewindScope::FilesOnly),
                    "--conversation" => Some(RewindScope::ConversationOnly),
                    "--both" => Some(RewindScope::Both),
                    "--force" => {
                        force = true;
                        continue;
                    }
                    _ => None,
                };
                match chosen {
                    Some(chosen) if scope.is_none() => scope = Some(chosen),
                    Some(_) => return Err(usage.into()),
                    None if to.is_none() && !word.starts_with('-') => {
                        to = Some(
                            word.parse::<CheckpointId>()
                                .map_err(|_| usage.to_string())?,
                        );
                    }
                    None => return Err(usage.into()),
                }
            }
            Ok(Some(RewindCommand::Rewind {
                to,
                scope: scope.unwrap_or_default(),
                force,
            }))
        }
        _ => Ok(None),
    }
}

/// The checkpoint `/rewind` without an id rewinds to: the first step of the
/// most recent turn, so the whole turn is undone.
///
/// Records left by earlier rewinds are skipped. They belong to no turn, and
/// rewinding to one only reverses that rewind, which is not what "undo the
/// last turn" means after an `/undo`.
pub fn latest_turn_start(checkpoints: &[CheckpointSummary]) -> Option<CheckpointId> {
    let steps = || {
        checkpoints
            .iter()
            .rev()
            .filter(|summary| !matches!(summary.step, StepKind::Rewind { .. }))
    };
    let last = steps().next()?;
    steps()
        .take_while(|summary| summary.turn.is_some() && summary.turn == last.turn)
        .last()
        .map(|summary| summary.id)
        .or(Some(last.id))
}

/// Render the checkpoint list, grouped by turn.
pub fn render_checkpoints(checkpoints: &[CheckpointSummary]) -> String {
    if checkpoints.is_empty() {
        return "No checkpoints in this conversation.\n".into();
    }
    let mut text = String::new();
    let mut turn: Option<&Option<String>> = None;
    for summary in checkpoints {
        if turn != Some(&summary.turn) {
            turn = Some(&summary.turn);
            let label = summary
                .turn
                .as_deref()
                .map(|turn| turn.chars().take(8).collect::<String>())
                .unwrap_or_else(|| "-".into());
            text.push_str(&format!("turn {label}\n"));
        }
        let what = match &summary.step {
            StepKind::Rewind { to } => format!("rewind to {to}"),
            _ => summary.tool.clone(),
        };
        let mut paths = summary.paths.iter().take(4).cloned().collect::<Vec<_>>();
        if summary.paths.len() > 4 {
            paths.push(format!("(+{} more)", summary.paths.len() - 4));
        }
        text.push_str(&format!(
            "  {:>4}  {}  {:<16} {}{}\n",
            summary.id,
            summary.created_at.get(11..19).unwrap_or(""),
            what,
            paths.join(" "),
            if summary.restorable {
                String::new()
            } else {
                format!(
                    "  [not fully restorable: {}]",
                    summary.note.as_deref().unwrap_or("content not kept")
                )
            }
        ));
    }
    text
}

/// Render what a rewind did.
pub fn render_report(report: &RewindReport) -> String {
    let mut text = format!(
        "Rewound to before checkpoint {} ({} step{} undone).\n",
        report.to,
        report.undone.len(),
        if report.undone.len() == 1 { "" } else { "s" }
    );
    for file in &report.files {
        let action = match file.action {
            RewindAction::Restored => "restored",
            RewindAction::Removed => "removed",
            RewindAction::DirectoryCreated => "directory created",
            RewindAction::DirectoryRemoved => "directory removed",
            RewindAction::Unchanged => continue,
            RewindAction::Conflict => "CONFLICT",
            RewindAction::NotRestorable => "NOT RESTORABLE",
            RewindAction::Failed => "FAILED",
        };
        text.push_str(&format!("  {action:<18} {}", file.path));
        if let Some(detail) = &file.detail {
            text.push_str(&format!("  ({detail})"));
        }
        text.push('\n');
    }
    if !report.conflicts().is_empty() {
        text.push_str(
            "Conflicting files were left untouched; repeat with --force to overwrite them.\n",
        );
    }
    if !report.incomplete_steps.is_empty() {
        text.push_str(
            "Some undone steps ran commands whose file changes were not captured; those changes remain.\n",
        );
    }
    if let Some(conversation) = &report.conversation {
        text.push_str(&format!(
            "Conversation forked as {} ({} messages kept); the original {} is unchanged.\n",
            conversation.forked, conversation.messages_kept, conversation.original
        ));
    }
    if let Some(id) = report.rewind_checkpoint {
        text.push_str(&format!("To undo this rewind: /rewind {id} --files\n"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: u64, turn: Option<&str>) -> CheckpointSummary {
        CheckpointSummary {
            id: CheckpointId(id),
            conversation: Some("c".into()),
            turn: turn.map(str::to_string),
            step_index: 1,
            tool_call_id: None,
            tool: "write_file".into(),
            step: StepKind::FileTool,
            created_at: "2026-01-01T10:20:30.000000Z".into(),
            paths: vec!["a.txt".into()],
            restorable: id != 2,
            note: None,
        }
    }

    #[test]
    fn parses_the_rewind_family() {
        assert_eq!(parse("/checkpoints"), Ok(Some(RewindCommand::List)));
        assert_eq!(
            parse("/undo"),
            Ok(Some(RewindCommand::Undo { force: false }))
        );
        assert_eq!(
            parse("/undo --force"),
            Ok(Some(RewindCommand::Undo { force: true }))
        );
        assert_eq!(
            parse("/rewind"),
            Ok(Some(RewindCommand::Rewind {
                to: None,
                scope: RewindScope::Both,
                force: false
            }))
        );
        assert_eq!(
            parse("/rewind 12 --files --force"),
            Ok(Some(RewindCommand::Rewind {
                to: Some(CheckpointId(12)),
                scope: RewindScope::FilesOnly,
                force: true
            }))
        );
        assert_eq!(
            parse("/rewind --conversation 7"),
            Ok(Some(RewindCommand::Rewind {
                to: Some(CheckpointId(7)),
                scope: RewindScope::ConversationOnly,
                force: false
            }))
        );
        assert!(parse("/rewind twelve").is_err());
        assert!(parse("/rewind 1 2").is_err());
        assert!(parse("/rewind --files --both").is_err());
        assert!(parse("/rewind --bogus").is_err());
        assert!(parse("/undo 3").is_err());
        assert_eq!(parse("/help"), Ok(None));
        assert_eq!(parse("rewind everything please"), Ok(None));
    }

    #[test]
    fn default_rewind_target_is_the_start_of_the_latest_turn() {
        assert_eq!(latest_turn_start(&[]), None);
        let checkpoints = vec![
            summary(1, Some("t1")),
            summary(2, Some("t2")),
            summary(3, Some("t2")),
        ];
        assert_eq!(latest_turn_start(&checkpoints), Some(CheckpointId(2)));
        // A step outside any turn stands alone.
        let checkpoints = vec![summary(1, Some("t1")), summary(2, None), summary(3, None)];
        assert_eq!(latest_turn_start(&checkpoints), Some(CheckpointId(3)));
    }

    #[test]
    fn default_rewind_target_ignores_earlier_rewinds() {
        // `/undo` leaves a rewind record outside any turn. A following
        // `/rewind` must still undo the whole turn, not reverse the undo.
        let mut undo = summary(4, None);
        undo.step = StepKind::Rewind {
            to: CheckpointId(3),
        };
        let checkpoints = vec![
            summary(1, Some("t1")),
            summary(2, Some("t2")),
            summary(3, Some("t2")),
            undo.clone(),
        ];
        assert_eq!(latest_turn_start(&checkpoints), Some(CheckpointId(2)));
        assert_eq!(latest_turn_start(&[undo]), None);
    }

    #[test]
    fn listing_groups_by_turn_and_flags_unrestorable_steps() {
        let text = render_checkpoints(&[summary(1, Some("turn-one-id")), summary(2, Some("t2"))]);
        assert!(text.contains("turn turn-one\n"));
        assert!(text.contains("   1  10:20:30  write_file"));
        assert!(text.contains("[not fully restorable: content not kept]"));
        assert_eq!(
            render_checkpoints(&[]),
            "No checkpoints in this conversation.\n"
        );
    }
}
