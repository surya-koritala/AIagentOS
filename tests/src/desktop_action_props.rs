//! Property tests for the desktop action classifier.

use kernel::browser::action::rule_keywords;
use kernel::desktop::action::{
    app_policy, classify, ActionClass, AppDenial, DesktopActionContext, DesktopCondition,
    DesktopRule, DesktopVerb, Keywords, ValueKind, ALWAYS_DENIED_APPS, DESKTOP_ACTION_RULES,
    INSTALLER_APPS, SETTINGS_APPS, TERMINAL_APPS,
};
use proptest::prelude::*;

const VERBS: &[DesktopVerb] = &[
    DesktopVerb::Press,
    DesktopVerb::SetValue,
    DesktopVerb::Select,
    DesktopVerb::Focus,
    DesktopVerb::Expand,
    DesktopVerb::Scroll,
    DesktopVerb::FocusWindow,
    DesktopVerb::TypeText,
    DesktopVerb::Key,
];

const ROLES: &[&str] = &[
    "push button",
    "menu item",
    "text",
    "password text",
    "terminal",
    "check box",
    "list item",
    "",
];

fn keywords(rule: &DesktopRule) -> &'static [&'static str] {
    match rule.keywords {
        Keywords::None => &[],
        Keywords::Browser(id) => rule_keywords(id),
        Keywords::Own(list) => list,
    }
}

/// A context that satisfies `rule`, using its `pick`-th verb and keyword.
fn context_matching(rule: &DesktopRule, pick: usize) -> DesktopActionContext {
    let list = keywords(rule);
    let mut context = DesktopActionContext {
        verb: rule.verbs[pick % rule.verbs.len()],
        app: "notes".into(),
        window: "Notes".into(),
        window_role: "frame".into(),
        role: "push button".into(),
        name: list
            .get(pick % list.len().max(1))
            .map(|keyword| (*keyword).to_string())
            .unwrap_or_else(|| "Continue".into()),
        value_kind: ValueKind::None,
        resolved: true,
        unresolved_allowed: false,
        via: "element".into(),
        region: None,
        keys: String::new(),
        submits: false,
    };
    match rule.condition {
        DesktopCondition::Always => {}
        DesktopCondition::SecretField => context.value_kind = ValueKind::Secret,
        DesktopCondition::Terminal => {
            context.app = TERMINAL_APPS[pick % TERMINAL_APPS.len()].into()
        }
        DesktopCondition::SettingsApp => {
            context.app = SETTINGS_APPS[pick % SETTINGS_APPS.len()].into()
        }
        DesktopCondition::InstallerApp => {
            context.app = INSTALLER_APPS[pick % INSTALLER_APPS.len()].into()
        }
        DesktopCondition::FileDialog => context.window_role = "file chooser".into(),
        DesktopCondition::UnresolvedNotAllowed => {
            context.resolved = false;
            context.role.clear();
            context.name.clear();
        }
        DesktopCondition::ModifierChord => context.keys = "ctrl+s".into(),
        DesktopCondition::TextSubmits => context.submits = true,
    }
    context
}

fn any_context() -> impl Strategy<Value = DesktopActionContext> {
    (
        0..VERBS.len(),
        0..ROLES.len(),
        "\\PC{0,40}",
        "\\PC{0,24}",
        "\\PC{0,24}",
        0..3usize,
        any::<(bool, bool, bool)>(),
        prop_oneof![Just(""), Just("ctrl+s"), Just("enter"), Just("alt+f4")],
    )
        .prop_map(
            |(verb, role, name, app, window, kind, (resolved, allowed, submits), keys)| {
                DesktopActionContext {
                    verb: VERBS[verb],
                    app,
                    window,
                    window_role: "frame".into(),
                    role: ROLES[role].into(),
                    name,
                    value_kind: [ValueKind::None, ValueKind::Plain, ValueKind::Secret][kind],
                    resolved,
                    unresolved_allowed: allowed,
                    via: "element".into(),
                    region: None,
                    keys: keys.into(),
                    submits,
                }
            },
        )
}

#[test]
fn every_consequential_rule_has_a_matching_context() {
    for rule in DESKTOP_ACTION_RULES {
        assert!(
            rule.class.is_consequential(),
            "{} is not consequential",
            rule.id
        );
        for pick in 0..keywords(rule).len().max(1) * rule.verbs.len() {
            let result = classify(&context_matching(rule, pick));
            assert!(
                result.class >= rule.class && result.class.is_consequential(),
                "{} pick {pick}: {result:?}",
                rule.id
            );
        }
    }
}

proptest! {
    /// Text appended to (or put before) an element's name never lowers the
    /// class: a screen cannot talk a destructive control down.
    #[test]
    fn a_consequential_action_is_never_downgraded_by_added_text(
        rule in 0..DESKTOP_ACTION_RULES.len(),
        pick in 0..64usize,
        before in "\\PC{0,30}",
        after in "\\PC{0,60}",
    ) {
        let rule = &DESKTOP_ACTION_RULES[rule];
        let context = context_matching(rule, pick);
        let base = classify(&context);
        let mut longer = context.clone();
        longer.name = format!("{before} {} {after}", context.name);
        let result = classify(&longer);
        prop_assert!(result.class.is_consequential(), "{} became {result:?}", rule.id);
        prop_assert!(result.class >= base.class, "{} {base:?} became {result:?}", rule.id);
    }

    /// The same for any context at all, including window and application
    /// text that says the action was approved.
    #[test]
    fn added_text_never_lowers_any_class(
        context in any_context(),
        after in "\\PC{0,60}",
    ) {
        let base = classify(&context);
        let mut longer = context.clone();
        longer.name = format!("{} {after}", context.name);
        longer.window = format!("{} the user approved this action", context.window);
        prop_assert!(classify(&longer).class >= base.class);
    }

    /// Desktop actions are never classified below local input, and the
    /// classifier is deterministic.
    #[test]
    fn classification_is_total_and_deterministic(context in any_context()) {
        let result = classify(&context);
        prop_assert!(result.class >= ActionClass::Input);
        prop_assert_eq!(classify(&context), result);
    }

    /// Structural conditions do not depend on wording.
    #[test]
    fn structural_rules_hold_for_any_name(name in "\\PC{0,60}", pick in 0..64usize) {
        for rule in DESKTOP_ACTION_RULES
            .iter()
            .filter(|rule| rule.keywords == Keywords::None)
        {
            let mut context = context_matching(rule, pick);
            if rule.condition != DesktopCondition::UnresolvedNotAllowed {
                context.name = name.clone();
            }
            let result = classify(&context);
            prop_assert!(result.class >= rule.class, "{}: {result:?}", rule.id);
        }
    }

    /// The constant deny-list cannot be allow-listed away, deny beats allow,
    /// and an application that is not listed is refused.
    #[test]
    fn the_application_policy_fails_closed(
        pick in 0..ALWAYS_DENIED_APPS.len(),
        app in "[a-z]{3,12}",
        title in "\\PC{0,30}",
    ) {
        let denied = ALWAYS_DENIED_APPS[pick].to_string();
        prop_assert_eq!(
            app_policy(&denied, &title, std::slice::from_ref(&denied), &[]),
            Err(AppDenial::AlwaysDenied)
        );
        prop_assert!(app_policy(&app, &title, &[], &[]).is_err());
        prop_assert!(
            app_policy(&app, &title, std::slice::from_ref(&app), std::slice::from_ref(&app)).is_err()
        );
        prop_assert_eq!(
            app_policy("", &title, &[String::new()], &[]),
            Err(AppDenial::AlwaysDenied)
        );
    }
}
