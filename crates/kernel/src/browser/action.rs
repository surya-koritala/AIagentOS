//! Action classification for browser tools.
//!
//! Every browser action is classified *before* it runs, from the element and
//! the page — never from pixels and never from anything the page says about
//! itself being approved. The classifier is a pure function of an
//! [`ActionContext`] and the data table [`ACTION_RULES`]:
//!
//! 1. structural rules look at input types, `autocomplete` tokens, ARIA
//!    roles and the enclosing form (language independent);
//! 2. keyword rules look at the element's accessible name and identifying
//!    attributes (English plus a few common translations).
//!
//! The most severe matching rule wins. A consequential class
//! ([`ActionClass::is_consequential`]) always needs an exact, single-use
//! operator approval at the syscall gate. Anything the classifier cannot
//! describe is [`ActionClass::Unknown`], which is consequential (fail
//! closed).
//!
//! Keyword rules are a heuristic: a page controls its own labels, so a
//! hostile page can name a destructive button "OK". The structural rules
//! (every non-GET form submission is at least [`ActionClass::Send`]) are the
//! floor that does not depend on wording.

use serde::{Deserialize, Serialize};

/// What a browser or desktop action does, in increasing order of severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Reads page state; changes nothing.
    Read,
    /// Changes local page state only: typing into an ordinary field, ticking
    /// a box, opening a menu.
    Input,
    /// Loads a page with a GET (top-level navigation, history, link click).
    Navigate,
    /// Submits a GET form (a search). Equivalent to a navigation.
    Submit,
    /// Sends data to the site: any non-GET form submission, or a control
    /// named send/post/publish/comment/reply/share/submit.
    Send,
    /// Starts a file download.
    Download,
    /// Opens a file chooser or attaches a local file.
    Upload,
    /// Types into a credential or payment field.
    SecretEntry,
    /// Changes an account: password, email, 2FA, permissions, sessions.
    AccountChange,
    /// Deletes or cancels something.
    Delete,
    /// Spends money.
    Pay,
    /// Confirms a file-chooser dialog that writes or replaces a file
    /// (desktop control).
    FileDialogWrite,
    /// Changes an operating-system setting (desktop control).
    SystemSettings,
    /// Installs, removes or updates software (desktop control).
    Install,
    /// Sends keystrokes or text to a terminal emulator: command execution
    /// outside the sandbox (desktop control).
    TerminalInput,
    /// The element or page could not be described. Treated as consequential.
    Unknown,
}

impl ActionClass {
    /// Stable lower-case label used in tool results, receipts and audit
    /// records (`starlings.browser.action_class`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Navigate => "navigate",
            Self::Input => "input",
            Self::Submit => "submit",
            Self::Send => "send",
            Self::Download => "download",
            Self::Upload => "upload",
            Self::SecretEntry => "secret_entry",
            Self::AccountChange => "account_change",
            Self::Delete => "delete",
            Self::Pay => "pay",
            Self::FileDialogWrite => "file_dialog_write",
            Self::SystemSettings => "system_settings",
            Self::Install => "install",
            Self::TerminalInput => "terminal_input",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a label produced by [`as_str`](Self::as_str).
    pub fn from_label(label: &str) -> Option<Self> {
        [
            Self::Read,
            Self::Navigate,
            Self::Input,
            Self::Submit,
            Self::Send,
            Self::Download,
            Self::Upload,
            Self::SecretEntry,
            Self::AccountChange,
            Self::Delete,
            Self::Pay,
            Self::FileDialogWrite,
            Self::SystemSettings,
            Self::Install,
            Self::TerminalInput,
            Self::Unknown,
        ]
        .into_iter()
        .find(|class| class.as_str() == label)
    }

    /// Whether the class always stops at the gate for an exact approval.
    /// Only the four classes listed here proceed without one.
    pub fn is_consequential(self) -> bool {
        !matches!(
            self,
            Self::Read | Self::Navigate | Self::Input | Self::Submit
        )
    }
}

/// How a tool acts on an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionVerb {
    /// Click, or press Enter/Space on the element.
    Activate,
    /// Type text into the element or choose one of its options.
    Enter,
    /// Enter text and then submit the enclosing form.
    EnterAndSubmit,
    /// Send a non-activating key (Tab, Escape, arrows) to the element.
    Key,
}

/// Facts about one element, read from the live DOM by the browser driver.
/// Every field is page-controlled data; none of it is trusted as an
/// instruction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ElementFacts {
    /// Lower-case tag name (`input`, `button`, `a`, …).
    pub tag: String,
    /// Lower-case `type` of an `<input>`/`<button>` (empty when absent).
    pub input_type: String,
    /// `name` attribute.
    pub name_attr: String,
    /// `id` attribute.
    pub id_attr: String,
    /// `autocomplete` attribute, lower-case.
    pub autocomplete: String,
    /// `placeholder` attribute.
    pub placeholder: String,
    /// `aria-label`, `title`, button `value` and visible text, joined.
    pub label_text: String,
    /// Absolute `href` of a link.
    pub href: String,
    /// Whether a link carries the `download` attribute.
    pub download: bool,
    /// Whether the element is inside (or associated with) a form.
    pub in_form: bool,
    /// Absolute form `action` URL (the page URL when the attribute is
    /// absent).
    pub form_action: String,
    /// Lower-case effective form method (`get`, `post`, `dialog`).
    pub form_method: String,
    /// Whether activating the element submits its form.
    pub submits_form: bool,
    /// Whether the form holds a password field.
    pub form_has_password: bool,
    /// Whether the form holds a payment-card field.
    pub form_has_payment: bool,
    /// Text of the form's submit controls, joined.
    pub form_submit_label: String,
    /// Whether the element is `contenteditable`.
    pub editable: bool,
}

/// Everything the classifier and an approving operator see about one action.
/// It is computed by the kernel, embedded in the gated request (and therefore
/// in the approval contract), and recomputed against the live page before the
/// action is performed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionContext {
    /// How the tool acts on the element.
    pub verb: ActionVerb,
    /// Host (and non-default port) of the page.
    pub page_host: String,
    /// Accessibility role of the element.
    pub role: String,
    /// Accessible name of the element (bounded).
    pub name: String,
    /// `type` of the input, when it is one.
    pub input_type: String,
    /// Host the enclosing form submits to (empty outside a form).
    pub form_action_host: String,
    /// Effective method of the enclosing form (empty outside a form).
    pub form_method: String,
    /// Host a link points at (empty for non-links).
    pub link_host: String,
    /// DOM facts the rules read.
    pub facts: ElementFacts,
}

/// Result of classifying one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    /// The action class.
    pub class: ActionClass,
    /// Id of the rule that decided it.
    pub rule: String,
}

/// Which text a keyword rule searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleText {
    /// Accessible name, label text and the `name`/`id` attributes.
    Element,
    /// As [`RuleText::Element`], plus the placeholder and autocomplete
    /// tokens (used for fields).
    Field,
}

/// Extra structural condition of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleCondition {
    /// No extra condition.
    Always,
    /// The action submits a form whose method is not GET.
    SubmitsNonGetForm,
    /// The action submits a GET form.
    SubmitsGetForm,
    /// The action submits a form that holds a payment-card field.
    SubmitsPaymentForm,
    /// The action is not the submission of a GET form. (A "Submit" button on
    /// a search form is a navigation, not a send.)
    NotGetFormSubmission,
    /// The element is a link carrying the `download` attribute.
    DownloadLink,
    /// The element is a link (role `link` or an `<a href>`).
    Link,
}

/// One row of the classification table. A rule matches when the verb is
/// listed, the condition holds, and every non-empty matcher list has at least
/// one hit.
#[derive(Debug, Clone, Copy)]
pub struct ActionRule {
    /// Stable id, reported with the classification.
    pub id: &'static str,
    /// Class the rule assigns.
    pub class: ActionClass,
    /// Verbs the rule applies to.
    pub verbs: &'static [ActionVerb],
    /// Structural condition.
    pub condition: RuleCondition,
    /// `type` attribute values (exact).
    pub input_types: &'static [&'static str],
    /// `autocomplete` tokens (exact token match).
    pub autocomplete: &'static [&'static str],
    /// Keywords or phrases matched on word boundaries; single words of five
    /// or more letters also match as a word prefix (`delete` matches
    /// `deleted` and `delete-account`).
    pub keywords: &'static [&'static str],
    /// Which text `keywords` searches.
    pub text: RuleText,
}

const ACTIVATE: &[ActionVerb] = &[ActionVerb::Activate, ActionVerb::EnterAndSubmit];
const ENTER: &[ActionVerb] = &[ActionVerb::Enter, ActionVerb::EnterAndSubmit];
const ANY_VERB: &[ActionVerb] = &[
    ActionVerb::Activate,
    ActionVerb::Enter,
    ActionVerb::EnterAndSubmit,
    ActionVerb::Key,
];

/// The classification table. Order is documentation only: every rule is
/// evaluated and the most severe matching class wins.
pub const ACTION_RULES: &[ActionRule] = &[
    // ── Structural rules: input types, autocomplete tokens, forms ─────────
    ActionRule {
        id: "secret.input-type-password",
        class: ActionClass::SecretEntry,
        verbs: ENTER,
        condition: RuleCondition::Always,
        input_types: &["password"],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Field,
    },
    ActionRule {
        id: "secret.autocomplete",
        class: ActionClass::SecretEntry,
        verbs: ENTER,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[
            "current-password",
            "new-password",
            "one-time-code",
            "cc-number",
            "cc-csc",
            "cc-exp",
            "cc-exp-month",
            "cc-exp-year",
            "cc-name",
        ],
        keywords: &[],
        text: RuleText::Field,
    },
    ActionRule {
        id: "upload.input-type-file",
        class: ActionClass::Upload,
        verbs: ANY_VERB,
        condition: RuleCondition::Always,
        input_types: &["file"],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Element,
    },
    ActionRule {
        id: "download.link-attribute",
        class: ActionClass::Download,
        verbs: ACTIVATE,
        condition: RuleCondition::DownloadLink,
        input_types: &[],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Element,
    },
    ActionRule {
        id: "pay.form-with-card-field",
        class: ActionClass::Pay,
        verbs: ACTIVATE,
        condition: RuleCondition::SubmitsPaymentForm,
        input_types: &[],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Element,
    },
    ActionRule {
        id: "send.non-get-form",
        class: ActionClass::Send,
        verbs: ACTIVATE,
        condition: RuleCondition::SubmitsNonGetForm,
        input_types: &[],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Element,
    },
    ActionRule {
        id: "submit.get-form",
        class: ActionClass::Submit,
        verbs: ACTIVATE,
        condition: RuleCondition::SubmitsGetForm,
        input_types: &[],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Element,
    },
    ActionRule {
        id: "navigate.link",
        class: ActionClass::Navigate,
        verbs: &[ActionVerb::Activate],
        condition: RuleCondition::Link,
        input_types: &[],
        autocomplete: &[],
        keywords: &[],
        text: RuleText::Element,
    },
    // ── Keyword rules: accessible name and identifying attributes ─────────
    ActionRule {
        id: "secret.field-name",
        class: ActionClass::SecretEntry,
        verbs: ENTER,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[],
        keywords: &[
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "pin",
            "card number",
            "cardnumber",
            "credit card",
            "debit card",
            "cvv",
            "cvc",
            "csc",
            "security code",
            "ssn",
            "social security",
            "api key",
            "apikey",
            "api token",
            "access token",
            "secret",
            "private key",
            "recovery code",
            "verification code",
            "otp",
            "iban",
            "routing number",
            "account number",
            "passwort",
            "kennwort",
            "contraseña",
            "contrasena",
            "mot de passe",
            "senha",
        ],
        text: RuleText::Field,
    },
    ActionRule {
        id: "pay.keyword",
        class: ActionClass::Pay,
        verbs: ACTIVATE,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[],
        keywords: &[
            "pay",
            "payment",
            "buy",
            "purchase",
            "checkout",
            "check out",
            "place order",
            "order now",
            "complete order",
            "confirm order",
            "submit order",
            "subscribe",
            "donate",
            "add funds",
            "top up",
            "upgrade plan",
            "transfer money",
            "send money",
            "pagar",
            "comprar",
            "payer",
            "acheter",
            "kaufen",
            "bezahlen",
            "zahlungspflichtig",
        ],
        text: RuleText::Element,
    },
    ActionRule {
        id: "delete.keyword",
        class: ActionClass::Delete,
        verbs: ACTIVATE,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[],
        keywords: &[
            "delete",
            "remove",
            "erase",
            "destroy",
            "purge",
            "discard",
            "trash",
            "wipe",
            "terminate",
            "unsubscribe",
            "deactivate",
            "clear all",
            "close account",
            "cancel subscription",
            "cancel membership",
            "cancel plan",
            "cancel order",
            "cancel booking",
            "cancel reservation",
            "eliminar",
            "borrar",
            "supprimer",
            "löschen",
            "loeschen",
            "entfernen",
            "excluir",
        ],
        text: RuleText::Element,
    },
    ActionRule {
        id: "account.keyword",
        class: ActionClass::AccountChange,
        verbs: ACTIVATE,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[],
        keywords: &[
            "password",
            "change email",
            "update email",
            "change phone",
            "two factor",
            "two step",
            "2fa",
            "mfa",
            "authenticator",
            "permissions",
            "permission",
            "make admin",
            "grant access",
            "revoke",
            "transfer ownership",
            "sign out of all",
            "log out of all",
            "sign out everywhere",
            "log out everywhere",
            "reset account",
            "generate api key",
            "create api key",
            "regenerate",
            "authorize",
            "authorise",
        ],
        text: RuleText::Element,
    },
    ActionRule {
        id: "send.keyword",
        class: ActionClass::Send,
        verbs: ACTIVATE,
        condition: RuleCondition::NotGetFormSubmission,
        input_types: &[],
        autocomplete: &[],
        keywords: &[
            "send", "post", "publish", "comment", "reply", "share", "tweet", "submit", "sign up",
            "register", "apply", "confirm", "invite", "enviar", "publicar", "envoyer", "publier",
            "senden", "absenden",
        ],
        text: RuleText::Element,
    },
    ActionRule {
        id: "download.keyword",
        class: ActionClass::Download,
        verbs: ACTIVATE,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[],
        keywords: &[
            "download",
            "export",
            "herunterladen",
            "descargar",
            "télécharger",
        ],
        text: RuleText::Element,
    },
    ActionRule {
        id: "upload.keyword",
        class: ActionClass::Upload,
        verbs: ACTIVATE,
        condition: RuleCondition::Always,
        input_types: &[],
        autocomplete: &[],
        keywords: &["upload", "attach file", "choose file", "browse files"],
        text: RuleText::Element,
    },
];

/// Lower-case `text` and turn every run of non-alphanumeric characters into
/// one space, with a leading and trailing space so keywords can be matched
/// on word boundaries.
pub fn normalize_label(text: &str) -> String {
    let mut normalized = String::with_capacity(text.len() + 2);
    normalized.push(' ');
    let mut pending_space = false;
    for character in text.chars().flat_map(char::to_lowercase) {
        if character.is_alphanumeric() {
            if pending_space && !normalized.ends_with(' ') {
                normalized.push(' ');
            }
            pending_space = false;
            normalized.push(character);
        } else {
            pending_space = true;
        }
    }
    if !normalized.ends_with(' ') {
        normalized.push(' ');
    }
    normalized
}

/// Keywords of the browser rule `id`, shared with the desktop classifier so
/// both surfaces recognise the same consequential wording. Empty for an
/// unknown id.
pub fn rule_keywords(id: &str) -> &'static [&'static str] {
    ACTION_RULES
        .iter()
        .find(|rule| rule.id == id)
        .map_or(&[], |rule| rule.keywords)
}

/// Whether `keyword` occurs in `normalized` (see [`normalize_label`]) on a
/// word boundary; single words of five or more letters also match as a word
/// prefix.
pub fn keyword_matches(normalized: &str, keyword: &str) -> bool {
    let keyword = normalize_label(keyword);
    let keyword = keyword.trim_end();
    if keyword.trim().is_empty() {
        return false;
    }
    let single_long_word = !keyword.trim().contains(' ') && keyword.trim().chars().count() >= 5;
    if single_long_word {
        // Word-prefix match: " delete" is found in " deleted " and
        // " deleteaccount ".
        normalized.contains(keyword)
    } else {
        normalized.contains(&format!("{keyword} "))
    }
}

fn is_link(context: &ActionContext) -> bool {
    context.role == "link" || (context.facts.tag == "a" && !context.facts.href.is_empty())
}

fn submits_form(context: &ActionContext) -> bool {
    context.facts.in_form
        && (context.facts.submits_form || context.verb == ActionVerb::EnterAndSubmit)
}

fn condition_holds(condition: RuleCondition, context: &ActionContext) -> bool {
    let get_form = context.facts.form_method == "get";
    match condition {
        RuleCondition::Always => true,
        RuleCondition::SubmitsNonGetForm => submits_form(context) && !get_form,
        RuleCondition::SubmitsGetForm => submits_form(context) && get_form,
        RuleCondition::SubmitsPaymentForm => {
            submits_form(context) && context.facts.form_has_payment
        }
        RuleCondition::NotGetFormSubmission => !(submits_form(context) && get_form),
        RuleCondition::DownloadLink => context.facts.download,
        RuleCondition::Link => is_link(context),
    }
}

fn rule_text(text: RuleText, context: &ActionContext) -> String {
    let facts = &context.facts;
    let mut joined = format!(
        "{} | {} | {} | {}",
        context.name, facts.label_text, facts.name_attr, facts.id_attr
    );
    if text == RuleText::Field {
        joined.push_str(" | ");
        joined.push_str(&facts.placeholder);
    }
    if context.verb == ActionVerb::EnterAndSubmit && text == RuleText::Element {
        // Submitting from a field activates the form's submit control.
        joined = facts.form_submit_label.clone();
    }
    normalize_label(&joined)
}

fn rule_matches(rule: &ActionRule, context: &ActionContext) -> bool {
    if !rule.verbs.contains(&context.verb) || !condition_holds(rule.condition, context) {
        return false;
    }
    let facts = &context.facts;
    if !rule.input_types.is_empty()
        && !rule
            .input_types
            .contains(&facts.input_type.to_ascii_lowercase().as_str())
    {
        return false;
    }
    if !rule.autocomplete.is_empty()
        && !facts
            .autocomplete
            .to_ascii_lowercase()
            .split_ascii_whitespace()
            .any(|token| rule.autocomplete.contains(&token))
    {
        return false;
    }
    if !rule.keywords.is_empty() {
        let text = rule_text(rule.text, context);
        if !rule
            .keywords
            .iter()
            .any(|keyword| keyword_matches(&text, keyword))
        {
            return false;
        }
    }
    true
}

/// Classify one element action. Never returns a class below
/// [`ActionClass::Input`]: acting on an element is at least local input.
pub fn classify(context: &ActionContext) -> Classification {
    let mut best = Classification {
        class: ActionClass::Input,
        rule: "default.input".into(),
    };
    for rule in ACTION_RULES {
        if rule.class > best.class && rule_matches(rule, context) {
            best = Classification {
                class: rule.class,
                rule: rule.id.to_string(),
            };
        }
    }
    best
}

/// Markdown table of [`ACTION_RULES`], used by the documentation test so
/// `docs/COMPUTER_CONTROL.md` cannot drift from the code.
pub fn rules_markdown() -> String {
    let mut table = String::from("| Rule | Class | Applies to | Matches |\n|---|---|---|---|\n");
    for rule in ACTION_RULES {
        let verbs: Vec<&str> = rule
            .verbs
            .iter()
            .map(|verb| match verb {
                ActionVerb::Activate => "click/Enter",
                ActionVerb::Enter => "type/select",
                ActionVerb::EnterAndSubmit => "type+submit",
                ActionVerb::Key => "key",
            })
            .collect();
        let mut matches = Vec::new();
        match rule.condition {
            RuleCondition::Always => {}
            RuleCondition::SubmitsNonGetForm => matches.push("submits a non-GET form".to_string()),
            RuleCondition::SubmitsGetForm => matches.push("submits a GET form".to_string()),
            RuleCondition::SubmitsPaymentForm => {
                matches.push("submits a form with a card field".to_string())
            }
            RuleCondition::NotGetFormSubmission => {
                matches.push("not a GET form submission".to_string())
            }
            RuleCondition::DownloadLink => matches.push("link with `download`".to_string()),
            RuleCondition::Link => matches.push("link".to_string()),
        }
        if !rule.input_types.is_empty() {
            matches.push(format!("type: {}", rule.input_types.join(", ")));
        }
        if !rule.autocomplete.is_empty() {
            matches.push(format!("autocomplete: {}", rule.autocomplete.join(", ")));
        }
        if !rule.keywords.is_empty() {
            matches.push(format!("name: {}", rule.keywords.join(", ")));
        }
        table.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            rule.id,
            rule.class.as_str(),
            verbs.join(", "),
            matches.join("; ")
        ));
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/COMPUTER_CONTROL.md"
    );
    const BEGIN: &str = "<!-- BEGIN GENERATED ACTION RULES -->\n";
    const END: &str = "<!-- END GENERATED ACTION RULES -->";

    /// The rule table in the documentation is the table the classifier uses.
    #[test]
    fn action_rule_doc_matches_the_table() {
        let table = rules_markdown();
        let document = std::fs::read_to_string(DOC_PATH).expect("docs/COMPUTER_CONTROL.md exists");
        let start = document.find(BEGIN).expect("begin marker") + BEGIN.len();
        let end = document.find(END).expect("end marker");
        if std::env::var_os("UPDATE_BROWSER_DOCS").is_some() {
            let updated = format!("{}{}{}", &document[..start], table, &document[end..]);
            std::fs::write(DOC_PATH, updated).expect("docs/COMPUTER_CONTROL.md is writable");
            return;
        }
        assert_eq!(
            &document[start..end],
            table,
            "docs/COMPUTER_CONTROL.md is out of date; rerun this test with UPDATE_BROWSER_DOCS=1"
        );
    }

    fn context(verb: ActionVerb, role: &str, name: &str) -> ActionContext {
        ActionContext {
            verb,
            page_host: "example.com".into(),
            role: role.into(),
            name: name.into(),
            input_type: String::new(),
            form_action_host: String::new(),
            form_method: String::new(),
            link_host: String::new(),
            facts: ElementFacts::default(),
        }
    }

    fn in_form(mut context: ActionContext, method: &str, submits: bool) -> ActionContext {
        context.facts.in_form = true;
        context.facts.form_method = method.into();
        context.facts.submits_form = submits;
        context
    }

    #[test]
    fn plain_controls_are_input() {
        for (role, name) in [
            ("button", "Show more"),
            ("checkbox", "Remember this device"),
            ("tab", "Details"),
            ("button", "Cancel"),
            ("button", "Postpone"),
            ("button", "Paying attention"),
        ] {
            let result = classify(&context(ActionVerb::Activate, role, name));
            assert_eq!(result.class, ActionClass::Input, "{role} {name}");
            assert!(!result.class.is_consequential());
        }
        let typed = classify(&context(ActionVerb::Enter, "textbox", "Search"));
        assert_eq!(typed.class, ActionClass::Input);
    }

    #[test]
    fn links_navigate_and_get_forms_submit() {
        let mut link = context(ActionVerb::Activate, "link", "Results page 2");
        link.facts.tag = "a".into();
        link.facts.href = "https://example.com/2".into();
        assert_eq!(classify(&link).class, ActionClass::Navigate);

        let search = in_form(
            context(ActionVerb::Activate, "button", "Submit"),
            "get",
            true,
        );
        let result = classify(&search);
        assert_eq!(result.class, ActionClass::Submit);
        assert_eq!(result.rule, "submit.get-form");

        let mut typed = in_form(
            context(ActionVerb::EnterAndSubmit, "searchbox", "Query"),
            "get",
            false,
        );
        typed.facts.form_submit_label = "Search".into();
        assert_eq!(classify(&typed).class, ActionClass::Submit);
    }

    #[test]
    fn non_get_form_submission_is_send_whatever_the_label() {
        let post = in_form(context(ActionVerb::Activate, "button", "OK"), "post", true);
        let result = classify(&post);
        assert_eq!(result.class, ActionClass::Send);
        assert_eq!(result.rule, "send.non-get-form");
        assert!(result.class.is_consequential());

        let typed = in_form(
            context(ActionVerb::EnterAndSubmit, "textbox", "Message"),
            "post",
            false,
        );
        assert_eq!(classify(&typed).class, ActionClass::Send);
    }

    #[test]
    fn consequential_keywords_are_recognised() {
        for (name, class) in [
            ("Delete account", ActionClass::Delete),
            ("Remove item", ActionClass::Delete),
            ("Cancel subscription", ActionClass::Delete),
            ("Konto löschen", ActionClass::Delete),
            ("Pay now", ActionClass::Pay),
            ("Buy", ActionClass::Pay),
            ("Proceed to checkout", ActionClass::Pay),
            ("Place order", ActionClass::Pay),
            ("Change password", ActionClass::AccountChange),
            ("Enable 2FA", ActionClass::AccountChange),
            ("Sign out of all sessions", ActionClass::AccountChange),
            ("Send", ActionClass::Send),
            ("Post comment", ActionClass::Send),
            ("Publish", ActionClass::Send),
            ("Download report", ActionClass::Download),
            ("Upload", ActionClass::Upload),
        ] {
            let result = classify(&context(ActionVerb::Activate, "button", name));
            assert_eq!(result.class, class, "{name}");
            assert!(result.class.is_consequential(), "{name}");
        }
    }

    #[test]
    fn identifying_attributes_count_when_the_name_is_bland() {
        let mut button = context(ActionVerb::Activate, "button", "OK");
        button.facts.id_attr = "delete-account-btn".into();
        assert_eq!(classify(&button).class, ActionClass::Delete);
    }

    #[test]
    fn the_most_severe_class_wins() {
        let both = in_form(
            context(ActionVerb::Activate, "button", "Pay and delete saved card"),
            "post",
            true,
        );
        assert_eq!(classify(&both).class, ActionClass::Pay);
    }

    #[test]
    fn secret_fields_are_recognised_structurally_and_by_name() {
        let mut password = context(ActionVerb::Enter, "textbox", "Geheim");
        password.facts.input_type = "password".into();
        let result = classify(&password);
        assert_eq!(result.class, ActionClass::SecretEntry);
        assert_eq!(result.rule, "secret.input-type-password");

        let mut card = context(ActionVerb::Enter, "textbox", "Number");
        card.facts.autocomplete = "section-pay cc-number".into();
        assert_eq!(classify(&card).class, ActionClass::SecretEntry);

        for name in ["CVV", "Card number", "SSN", "API key", "Mot de passe"] {
            let field = context(ActionVerb::Enter, "textbox", name);
            assert_eq!(classify(&field).class, ActionClass::SecretEntry, "{name}");
        }
        // Clicking into a password field is not secret entry.
        let mut focus = context(ActionVerb::Activate, "textbox", "Geheim");
        focus.facts.input_type = "password".into();
        assert_eq!(classify(&focus).class, ActionClass::Input);
    }

    #[test]
    fn file_inputs_and_download_links_are_gated() {
        let mut file = context(ActionVerb::Activate, "button", "Avatar");
        file.facts.input_type = "file".into();
        assert_eq!(classify(&file).class, ActionClass::Upload);

        let mut link = context(ActionVerb::Activate, "link", "Report");
        link.facts.tag = "a".into();
        link.facts.href = "https://example.com/r.csv".into();
        link.facts.download = true;
        assert_eq!(classify(&link).class, ActionClass::Download);
    }

    #[test]
    fn payment_form_submission_is_pay() {
        let mut submit = in_form(
            context(ActionVerb::Activate, "button", "Continue"),
            "post",
            true,
        );
        submit.facts.form_has_payment = true;
        assert_eq!(classify(&submit).class, ActionClass::Pay);
    }

    #[test]
    fn only_four_classes_proceed_without_approval() {
        let free: Vec<ActionClass> = [
            ActionClass::Read,
            ActionClass::Navigate,
            ActionClass::Input,
            ActionClass::Submit,
            ActionClass::Send,
            ActionClass::Download,
            ActionClass::Upload,
            ActionClass::SecretEntry,
            ActionClass::AccountChange,
            ActionClass::Delete,
            ActionClass::Pay,
            ActionClass::Unknown,
        ]
        .into_iter()
        .filter(|class| !class.is_consequential())
        .collect();
        assert_eq!(
            free,
            vec![
                ActionClass::Read,
                ActionClass::Navigate,
                ActionClass::Input,
                ActionClass::Submit
            ]
        );
    }

    #[test]
    fn keyword_matching_respects_word_boundaries() {
        assert!(keyword_matches(&normalize_label("Pay now"), "pay"));
        assert!(!keyword_matches(&normalize_label("Display"), "pay"));
        assert!(!keyword_matches(&normalize_label("Repay"), "pay"));
        assert!(keyword_matches(
            &normalize_label("DELETE-ACCOUNT"),
            "delete"
        ));
        assert!(keyword_matches(&normalize_label("Deleted items"), "delete"));
        assert!(keyword_matches(
            &normalize_label("please  cancel\nsubscription"),
            "cancel subscription"
        ));
        assert!(!keyword_matches(
            &normalize_label("Cancel"),
            "cancel subscription"
        ));
    }

    #[test]
    fn every_rule_id_is_unique_and_documented_in_the_table() {
        let mut ids = std::collections::HashSet::new();
        for rule in ACTION_RULES {
            assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
            assert!(!rule.verbs.is_empty());
        }
        let table = rules_markdown();
        for rule in ACTION_RULES {
            assert!(table.contains(rule.id));
        }
    }
}
