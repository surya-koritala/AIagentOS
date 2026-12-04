//! Terminal handling for questions an agent asks with the `ask_user` tool.
//!
//! Only the interactive session answers questions. One-shot (`-c`) and pipe
//! mode stay headless: there the tool tells the model that no user is
//! available.

use kernel::execution::UserQuestion;

/// The text shown to the user for one question, with numbered choices.
pub fn render_question(question: &UserQuestion) -> String {
    let mut text = format!("? {}\n", question.question);
    for (index, choice) in question.choices.iter().enumerate() {
        text.push_str(&format!("  {}) {}\n", index + 1, choice));
    }
    if !question.choices.is_empty() {
        text.push_str("  (enter a number, or type your own answer)\n");
    }
    text
}

/// The answer to send back for one line of user input.
///
/// A number that names one of the offered choices selects that choice; any
/// other input is the answer as typed. Returns `None` for an empty line, so
/// the caller can ask again.
pub fn resolve_answer(question: &UserQuestion, input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    if let Ok(number) = input.parse::<usize>() {
        if let Some(choice) = number
            .checked_sub(1)
            .and_then(|index| question.choices.get(index))
        {
            return Some(choice.clone());
        }
    }
    Some(input.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(choices: &[&str]) -> UserQuestion {
        UserQuestion {
            id: "q1".into(),
            question: "Which database?".into(),
            choices: choices.iter().map(|choice| choice.to_string()).collect(),
            ..UserQuestion::default()
        }
    }

    #[test]
    fn renders_the_question_and_numbered_choices() {
        assert_eq!(render_question(&question(&[])), "? Which database?\n");
        assert_eq!(
            render_question(&question(&["sqlite", "postgres"])),
            "? Which database?\n  1) sqlite\n  2) postgres\n  (enter a number, or type your own answer)\n"
        );
    }

    #[test]
    fn a_number_selects_a_choice_and_anything_else_is_free_text() {
        let asked = question(&["sqlite", "postgres"]);
        assert_eq!(resolve_answer(&asked, " 2 \n"), Some("postgres".into()));
        assert_eq!(resolve_answer(&asked, "3"), Some("3".into()));
        assert_eq!(resolve_answer(&asked, "0"), Some("0".into()));
        assert_eq!(resolve_answer(&asked, "mysql\n"), Some("mysql".into()));
        assert_eq!(resolve_answer(&asked, "  \n"), None);
        assert_eq!(resolve_answer(&question(&[]), "1"), Some("1".into()));
    }
}
