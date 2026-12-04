//! Cheap, model-free triage heuristics.
//!
//! The model makes the triage call; these heuristics are the fallback when
//! its reply cannot be read, and a guard: a request that asks for a change is
//! never answered directly, whatever the model said.

use crate::state::Mode;

const CHANGE_VERBS: &[&str] = &[
    "add",
    "implement",
    "fix",
    "create",
    "write",
    "build",
    "refactor",
    "change",
    "update",
    "delete",
    "remove",
    "rename",
    "migrate",
    "install",
    "deploy",
    "make",
    "setup",
    "configure",
    "edit",
    "replace",
    "move",
    "generate",
    "convert",
    "upgrade",
    "clean",
    "rewrite",
    "port",
    "integrate",
    "optimize",
    "optimise",
    "improve",
    "patch",
    "merge",
    "commit",
    "apply",
];

const QUESTION_STARTS: &[&str] = &[
    "who",
    "what",
    "why",
    "when",
    "where",
    "which",
    "how",
    "is",
    "are",
    "does",
    "do",
    "did",
    "can",
    "could",
    "should",
    "would",
    "will",
    "explain",
    "describe",
    "tell",
    "show",
    "list",
    "summarize",
    "summarise",
    "compare",
];

const VAGUE_MARKERS: &[&str] = &[
    "somehow",
    "better",
    "everything",
    "etc",
    "whatever",
    "stuff",
    "things",
    "overall",
    "properly",
    "all the",
];

fn words(request: &str) -> Vec<String> {
    request
        .split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Whether the request asks for something to be changed.
pub fn asks_for_change(request: &str) -> bool {
    let words = words(request);
    let is_question = request.trim_end().ends_with('?')
        || words
            .first()
            .is_some_and(|first| QUESTION_STARTS.contains(&first.as_str()));
    // "How do I add a column?" is a question about adding, not a request to.
    !is_question
        && words
            .iter()
            .any(|word| CHANGE_VERBS.contains(&word.as_str()))
}

/// The mode the heuristics would choose, with the reason.
pub fn heuristic_mode(request: &str) -> (Mode, String) {
    let lowered = request.to_lowercase();
    let words = words(request);
    if !asks_for_change(request) {
        let is_question = request.trim_end().ends_with('?')
            || words
                .first()
                .is_some_and(|first| QUESTION_STARTS.contains(&first.as_str()));
        if is_question || words.len() <= 6 {
            return (
                Mode::Direct,
                "it is a question or short remark that asks for no change".into(),
            );
        }
    }
    let parts = lowered.matches(" and ").count()
        + lowered.matches(" then ").count()
        + lowered.matches(';').count()
        + lowered.matches('\n').count()
        + lowered.matches(", ").count();
    let vague = VAGUE_MARKERS.iter().any(|marker| lowered.contains(marker));
    if parts >= 2 || words.len() > 40 || vague {
        (
            Mode::Full,
            "it has several parts or is open to more than one reading".into(),
        )
    } else {
        (Mode::Light, "it is one small, well-defined task".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_and_chat_are_direct() {
        for request in [
            "What does the scheduler do?",
            "hello",
            "explain how the syscall gate orders its checks",
            "How do I add a column to the table?",
        ] {
            assert_eq!(heuristic_mode(request).0, Mode::Direct, "{request}");
            assert!(!asks_for_change(request), "{request}");
        }
    }

    #[test]
    fn small_tasks_are_light_and_vague_or_multi_part_ones_are_full() {
        assert_eq!(
            heuristic_mode("rename the helper to load_config").0,
            Mode::Light
        );
        assert!(asks_for_change("rename the helper to load_config"));
        for request in [
            "make the onboarding better",
            "add login, write the tests, and update the docs then deploy",
        ] {
            assert_eq!(heuristic_mode(request).0, Mode::Full, "{request}");
        }
    }
}
