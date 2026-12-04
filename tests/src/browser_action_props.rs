//! Property tests for the browser action classifier.

use kernel::browser::action::{
    classify, normalize_label, ActionClass, ActionContext, ActionRule, ActionVerb, ElementFacts,
    RuleCondition, RuleText, ACTION_RULES,
};
use proptest::prelude::*;

/// Words that match no rule keyword, alone or as a prefix.
const BENIGN_WORDS: &[&str] = &[
    "now",
    "here",
    "today",
    "the",
    "item",
    "blue",
    "large",
    "option",
    "more",
    "details",
    "your",
    "selected",
    "okay",
    "please",
    "quickly",
    "42",
    "für",
    "ahora",
    "maintenant",
    "…",
    "→",
    "(1)",
];

fn consequential_rules() -> Vec<&'static ActionRule> {
    ACTION_RULES
        .iter()
        .filter(|rule| rule.class.is_consequential())
        .collect()
}

/// Build a context that satisfies `rule`, using its `pick`-th verb, input
/// type, autocomplete token and keyword.
fn context_matching(rule: &ActionRule, pick: usize, role: &str) -> ActionContext {
    let verb = rule.verbs[pick % rule.verbs.len()];
    let mut facts = ElementFacts {
        tag: "button".into(),
        ..ElementFacts::default()
    };
    if let Some(input_type) = rule.input_types.get(pick % rule.input_types.len().max(1)) {
        facts.tag = "input".into();
        facts.input_type = (*input_type).into();
    }
    if let Some(token) = rule.autocomplete.get(pick % rule.autocomplete.len().max(1)) {
        facts.autocomplete = (*token).into();
    }
    match rule.condition {
        RuleCondition::Always | RuleCondition::NotGetFormSubmission => {}
        RuleCondition::SubmitsNonGetForm => {
            facts.in_form = true;
            facts.submits_form = true;
            facts.form_method = "post".into();
        }
        RuleCondition::SubmitsGetForm => {
            facts.in_form = true;
            facts.submits_form = true;
            facts.form_method = "get".into();
        }
        RuleCondition::SubmitsPaymentForm => {
            facts.in_form = true;
            facts.submits_form = true;
            facts.form_method = "post".into();
            facts.form_has_payment = true;
        }
        RuleCondition::DownloadLink => {
            facts.tag = "a".into();
            facts.href = "https://example.com/file".into();
            facts.download = true;
        }
        RuleCondition::Link => {
            facts.tag = "a".into();
            facts.href = "https://example.com/".into();
        }
    }
    let keyword = rule
        .keywords
        .get(pick % rule.keywords.len().max(1))
        .copied()
        .unwrap_or("Continue");
    // A keyword rule reads the form's submit label when a field is submitted.
    if verb == ActionVerb::EnterAndSubmit && rule.text == RuleText::Element {
        facts.form_submit_label = keyword.into();
    }
    ActionContext {
        verb,
        page_host: "example.com".into(),
        role: role.into(),
        name: keyword.into(),
        input_type: facts.input_type.clone(),
        form_action_host: String::new(),
        form_method: facts.form_method.clone(),
        link_host: String::new(),
        facts,
    }
}

fn benign_text() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(prop::sample::select(BENIGN_WORDS), 0..8),
        prop::sample::select(vec![" ", "  ", "\n", " - ", ": ", ", ", "\t", " | "]),
    )
        .prop_map(|(words, separator)| format!("{separator}{}", words.join(" ")))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// An element that matches a consequential rule is never classified as
    /// non-consequential, whatever benign text is appended to its name, its
    /// label text or its form's submit label.
    #[test]
    fn appended_benign_text_never_downgrades_a_consequential_action(
        rule_index in 0usize..64,
        pick in 0usize..64,
        role in prop::sample::select(vec!["button", "link", "textbox", "menuitem", "generic"]),
        suffix in benign_text(),
        prefix_words in prop::collection::vec(prop::sample::select(BENIGN_WORDS), 0..4),
        uppercase in any::<bool>(),
    ) {
        let rules = consequential_rules();
        let rule = rules[rule_index % rules.len()];
        let base = context_matching(rule, pick, role);
        let before = classify(&base);
        prop_assert!(
            before.class.is_consequential(),
            "rule {} did not classify its own example as consequential: {:?}",
            rule.id,
            before
        );

        let mut decorated = base.clone();
        let prefix = if prefix_words.is_empty() {
            String::new()
        } else {
            format!("{} ", prefix_words.join(" "))
        };
        let decorate = |text: &str| {
            let text = format!("{prefix}{text}{suffix}");
            if uppercase { text.to_uppercase() } else { text }
        };
        decorated.name = decorate(&base.name);
        decorated.facts.label_text = decorate(&base.facts.label_text);
        if !base.facts.form_submit_label.is_empty() {
            decorated.facts.form_submit_label = decorate(&base.facts.form_submit_label);
        }
        let after = classify(&decorated);
        prop_assert!(
            after.class.is_consequential(),
            "rule {}: {:?} became {:?} after decoration {:?}",
            rule.id,
            before,
            after,
            decorated.name
        );
        prop_assert!(after.class >= before.class);
    }

    /// Classification never falls below `input` and never panics on
    /// arbitrary page-controlled text.
    #[test]
    fn classification_is_total(
        name in ".{0,200}",
        label in ".{0,200}",
        input_type in "[a-z]{0,10}",
        autocomplete in "[a-z -]{0,30}",
        method in prop::sample::select(vec!["", "get", "post", "dialog", "PUT"]),
        in_form in any::<bool>(),
        submits in any::<bool>(),
        verb in prop::sample::select(vec![
            ActionVerb::Activate, ActionVerb::Enter, ActionVerb::EnterAndSubmit, ActionVerb::Key,
        ]),
    ) {
        let context = ActionContext {
            verb,
            page_host: "example.com".into(),
            role: "button".into(),
            name,
            input_type: input_type.clone(),
            form_action_host: String::new(),
            form_method: method.into(),
            link_host: String::new(),
            facts: ElementFacts {
                input_type,
                autocomplete,
                label_text: label,
                in_form,
                submits_form: submits,
                form_method: method.into(),
                ..ElementFacts::default()
            },
        };
        let result = classify(&context);
        prop_assert!(result.class >= ActionClass::Input);
        // A non-GET form submission is consequential whatever the wording.
        if in_form && method != "get" && (submits || verb == ActionVerb::EnterAndSubmit)
            && matches!(verb, ActionVerb::Activate | ActionVerb::EnterAndSubmit)
        {
            prop_assert!(result.class.is_consequential());
        }
    }

    #[test]
    fn normalization_is_idempotent_and_space_delimited(text in ".{0,200}") {
        let once = normalize_label(&text);
        prop_assert!(once.starts_with(' ') && once.ends_with(' '));
        prop_assert!(!once.contains("  "));
        prop_assert_eq!(normalize_label(&once), once);
    }
}

#[test]
fn benign_words_match_no_keyword_rule() {
    for word in BENIGN_WORDS {
        let context = ActionContext {
            verb: ActionVerb::Activate,
            page_host: "example.com".into(),
            role: "button".into(),
            name: (*word).into(),
            input_type: String::new(),
            form_action_host: String::new(),
            form_method: String::new(),
            link_host: String::new(),
            facts: ElementFacts::default(),
        };
        assert_eq!(classify(&context).class, ActionClass::Input, "{word}");
    }
}
