//! The orchestrator's prompts. Each lives in `crates/harness/prompts/` as a
//! markdown file and is compiled in; `{{name}}` placeholders are filled here.

/// Triage: choose the mode.
pub const TRIAGE: &str = include_str!("../prompts/triage.md");
/// Understand: what, how, where, which.
pub const UNDERSTAND: &str = include_str!("../prompts/understand.md");
/// Resolve open questions from files and memory.
pub const RESOLVE: &str = include_str!("../prompts/resolve.md");
/// Define the done-contract.
pub const DEFINE_DONE: &str = include_str!("../prompts/define_done.md");
/// Write the plan.
pub const PLAN: &str = include_str!("../prompts/plan.md");
/// A sub-agent's step brief.
pub const STEP: &str = include_str!("../prompts/step.md");
/// Answer a sub-agent's question.
pub const ANSWER_CHILD: &str = include_str!("../prompts/answer_child.md");
/// Report findings and the proposal.
pub const REPORT: &str = include_str!("../prompts/report.md");
/// The independent verifier's page.
pub const VERIFY: &str = include_str!("../prompts/verify.md");
/// A repair step after a failed verification.
pub const REPAIR_STEP: &str = include_str!("../prompts/repair_step.md");
/// Ask for an unreadable reply again.
pub const REPAIR: &str = include_str!("../prompts/repair.md");

/// Fill `{{name}}` placeholders. Values are inserted verbatim and are not
/// rescanned, so a value cannot inject another placeholder.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        output.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        match after.find("}}") {
            Some(close) => {
                let name = &after[..close];
                match values.iter().find(|(key, _)| *key == name) {
                    Some((_, value)) => output.push_str(value),
                    None => {
                        output.push_str("{{");
                        output.push_str(name);
                        output.push_str("}}");
                    }
                }
                rest = &after[close + 2..];
            }
            None => {
                output.push_str(&rest[open..]);
                rest = "";
            }
        }
    }
    output.push_str(rest);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_known_placeholders_once() {
        assert_eq!(
            fill("a {{x}} b {{y}} c {{z}}", &[("x", "{{y}}"), ("y", "2")]),
            "a {{y}} b 2 c {{z}}"
        );
    }

    #[test]
    fn every_prompt_names_its_phase_and_asks_for_json() {
        for prompt in [
            TRIAGE,
            UNDERSTAND,
            RESOLVE,
            DEFINE_DONE,
            PLAN,
            STEP,
            ANSWER_CHILD,
            REPORT,
            VERIFY,
            REPAIR_STEP,
        ] {
            assert!(prompt.starts_with("[orchestrator phase: "), "{prompt}");
            assert!(prompt.contains("```json"), "{prompt}");
        }
    }
}
