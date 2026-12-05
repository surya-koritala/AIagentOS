//! Pre-rename environment variable names, still read as a fallback.
//!
//! Starlings was called AI Agent OS. Its operator-facing environment variables
//! used the `AGENTOS_*` prefix (and `AGENT_SERVER_*` / `AGENT_LOG_FORMAT` for
//! the server binary). The rename made `STARLINGS_*` the only documented
//! names. So that an existing service file or shell profile keeps working
//! after an upgrade, the variables listed in [`LEGACY_ENV_ALIASES`] are read
//! through [`var`] / [`var_os`], which:
//!
//! - return the `STARLINGS_*` value when it is set (even when the old name is
//!   set as well: the new name always wins);
//! - otherwise return the old name's value;
//! - print one deprecation warning to standard error per old name and process
//!   whenever the old name is set, saying which name to use instead.
//!
//! Variables that only drive this repository's own tests, crash harnesses and
//! qualification workflows have no fallback: they are never set by operators.
//!
//! This is the moral equivalent of the kernel's deprecated sysctl names that
//! keep working while logging a one-time "use X instead" notice.

use std::collections::HashSet;
use std::env::VarError;
use std::ffi::OsString;
use std::sync::{Mutex, OnceLock};

/// Every `(current, legacy)` pair that is still read through the old name.
pub const LEGACY_ENV_ALIASES: &[(&str, &str)] = &[
    // Wire SDK clients (`starlingsctl`, `starlings-tui`, `starlings-sdk`).
    ("STARLINGS_ADDR", "AGENTOS_ADDR"),
    ("STARLINGS_CONNECT_TIMEOUT_MS", "AGENTOS_CONNECT_TIMEOUT_MS"),
    ("STARLINGS_TLS_CA", "AGENTOS_TLS_CA"),
    ("STARLINGS_TLS_SERVER_NAME", "AGENTOS_TLS_SERVER_NAME"),
    // On-device (GGUF) provider.
    ("STARLINGS_GGUF_MODEL", "AGENTOS_GGUF_MODEL"),
    ("STARLINGS_TOKENIZER", "AGENTOS_TOKENIZER"),
    ("STARLINGS_PROVIDER_ID", "AGENTOS_PROVIDER_ID"),
    ("STARLINGS_MODEL_ID", "AGENTOS_MODEL_ID"),
    ("STARLINGS_MAX_NEW_TOKENS", "AGENTOS_MAX_NEW_TOKENS"),
    ("STARLINGS_TEMPERATURE", "AGENTOS_TEMPERATURE"),
    ("STARLINGS_MAX_CONTEXT_TOKENS", "AGENTOS_MAX_CONTEXT_TOKENS"),
    ("STARLINGS_MAX_MODEL_BYTES", "AGENTOS_MAX_MODEL_BYTES"),
    ("STARLINGS_CHAT_TEMPLATE", "AGENTOS_CHAT_TEMPLATE"),
    // `starlings-server` and the shared log setup.
    ("STARLINGS_SERVER_UNIX", "AGENT_SERVER_UNIX"),
    ("STARLINGS_SERVER_TOKEN", "AGENT_SERVER_TOKEN"),
    ("STARLINGS_SERVER_TLS_CERT", "AGENT_SERVER_TLS_CERT"),
    ("STARLINGS_SERVER_TLS_KEY", "AGENT_SERVER_TLS_KEY"),
    (
        "STARLINGS_SERVER_TLS_CLIENT_CA",
        "AGENT_SERVER_TLS_CLIENT_CA",
    ),
    (
        "STARLINGS_SERVER_TLS_CLIENT_CRL",
        "AGENT_SERVER_TLS_CLIENT_CRL",
    ),
    (
        "STARLINGS_SERVER_TLS_RELOAD_TRIGGER",
        "AGENT_SERVER_TLS_RELOAD_TRIGGER",
    ),
    (
        "STARLINGS_SERVER_TLS_RELOAD_INTERVAL_SECONDS",
        "AGENT_SERVER_TLS_RELOAD_INTERVAL_SECONDS",
    ),
    (
        "STARLINGS_SERVER_ALLOW_INSECURE_REMOTE",
        "AGENT_SERVER_ALLOW_INSECURE_REMOTE",
    ),
    ("STARLINGS_SERVER_CONFIG", "AGENT_SERVER_CONFIG"),
    ("STARLINGS_SERVER_METRICS_ADDR", "AGENT_SERVER_METRICS_ADDR"),
    ("STARLINGS_LOG_FORMAT", "AGENT_LOG_FORMAT"),
];

/// The pre-rename name of `name`, if it has one that is still read.
pub fn legacy_name(name: &str) -> Option<&'static str> {
    LEGACY_ENV_ALIASES
        .iter()
        .find(|(current, _)| *current == name)
        .map(|(_, legacy)| *legacy)
}

/// What a lookup through a legacy alias found about the old name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyUse {
    /// The old name was not set (or `name` has no legacy alias).
    None,
    /// Only the old name was set; its value was used.
    Used(&'static str),
    /// Both names were set; the old one was ignored.
    Ignored(&'static str),
}

impl LegacyUse {
    /// The deprecation message for `name`, or `None` when nothing is to report.
    pub fn message(self, name: &str) -> Option<String> {
        match self {
            LegacyUse::None => None,
            LegacyUse::Used(legacy) => Some(format!(
                "warning: environment variable {legacy} is deprecated; rename it to {name} \
                 (the old name will stop working in a future release)"
            )),
            LegacyUse::Ignored(legacy) => Some(format!(
                "warning: environment variable {legacy} is ignored because {name} is set; \
                 remove {legacy}"
            )),
        }
    }
}

/// Resolve `name` with an injected lookup. The current name wins whenever it
/// is set; the legacy name is consulted only when it is not.
pub fn resolve_with(
    name: &str,
    lookup: impl Fn(&str) -> Option<OsString>,
) -> (Option<OsString>, LegacyUse) {
    let current = lookup(name);
    let Some(legacy) = legacy_name(name) else {
        return (current, LegacyUse::None);
    };
    match (current, lookup(legacy)) {
        (Some(value), Some(_)) => (Some(value), LegacyUse::Ignored(legacy)),
        (Some(value), None) => (Some(value), LegacyUse::None),
        (None, Some(value)) => (Some(value), LegacyUse::Used(legacy)),
        (None, None) => (None, LegacyUse::None),
    }
}

/// Record that the warning for `legacy` is about to be printed. Returns
/// `true` only the first time per process, so each old name warns once.
fn first_warning(legacy: &'static str) -> bool {
    static WARNED: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    WARNED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .map(|mut warned| warned.insert(legacy))
        .unwrap_or(false)
}

/// [`std::env::var_os`] for `name`, falling back to its pre-rename alias.
pub fn var_os(name: &str) -> Option<OsString> {
    let (value, legacy) = resolve_with(name, |key| std::env::var_os(key));
    if let LegacyUse::Used(old) | LegacyUse::Ignored(old) = legacy {
        if first_warning(old) {
            if let Some(message) = legacy.message(name) {
                eprintln!("{message}");
            }
        }
    }
    value
}

/// [`std::env::var`] for `name`, falling back to its pre-rename alias.
pub fn var(name: &str) -> Result<String, VarError> {
    match var_os(name) {
        Some(value) => value.into_string().map_err(VarError::NotUnicode),
        None => Err(VarError::NotPresent),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key| map.get(key).map(OsString::from)
    }

    #[test]
    fn aliases_are_unique_and_follow_the_old_prefixes() {
        let mut current = HashSet::new();
        let mut legacy = HashSet::new();
        for (new, old) in LEGACY_ENV_ALIASES {
            assert!(new.starts_with("STARLINGS_"), "{new}");
            assert!(
                old.starts_with("AGENTOS_") || old.starts_with("AGENT_"),
                "{old}"
            );
            assert_eq!(
                new.strip_prefix("STARLINGS_"),
                old.strip_prefix("AGENTOS_")
                    .or_else(|| old.strip_prefix("AGENT_")),
                "{new} must keep the suffix of {old}"
            );
            assert!(current.insert(*new), "duplicate {new}");
            assert!(legacy.insert(*old), "duplicate {old}");
        }
    }

    #[test]
    fn legacy_value_is_used_when_only_the_old_name_is_set() {
        for name in [
            "STARLINGS_ADDR",
            "STARLINGS_GGUF_MODEL",
            "STARLINGS_SERVER_TOKEN",
            "STARLINGS_LOG_FORMAT",
        ] {
            let old = legacy_name(name).unwrap();
            let (value, used) = resolve_with(name, lookup(&[(old, "old")]));
            assert_eq!(value, Some(OsString::from("old")), "{name}");
            assert_eq!(used, LegacyUse::Used(old));
            let message = used.message(name).unwrap();
            assert!(message.contains(old) && message.contains(name));
            assert!(message.contains("deprecated"));
        }
    }

    #[test]
    fn new_name_wins_when_both_are_set() {
        let (value, used) = resolve_with(
            "STARLINGS_TLS_CA",
            lookup(&[("STARLINGS_TLS_CA", "new"), ("AGENTOS_TLS_CA", "old")]),
        );
        assert_eq!(value, Some(OsString::from("new")));
        assert_eq!(used, LegacyUse::Ignored("AGENTOS_TLS_CA"));
        assert!(used
            .message("STARLINGS_TLS_CA")
            .unwrap()
            .contains("ignored"));
        // An empty new value still wins: "set" means present.
        let (value, _) = resolve_with(
            "STARLINGS_SERVER_CONFIG",
            lookup(&[
                ("STARLINGS_SERVER_CONFIG", ""),
                ("AGENT_SERVER_CONFIG", "/etc/x"),
            ]),
        );
        assert_eq!(value, Some(OsString::new()));
    }

    #[test]
    fn new_name_alone_and_unaliased_names_report_nothing() {
        let (value, used) =
            resolve_with("STARLINGS_MODEL_ID", lookup(&[("STARLINGS_MODEL_ID", "m")]));
        assert_eq!(value, Some(OsString::from("m")));
        assert_eq!(used, LegacyUse::None);
        assert_eq!(used.message("STARLINGS_MODEL_ID"), None);
        let (value, used) = resolve_with("STARLINGS_CONFIG", lookup(&[("AGENTOS_CONFIG", "x")]));
        assert_eq!(value, None);
        assert_eq!(used, LegacyUse::None);
        assert_eq!(resolve_with("STARLINGS_ADDR", lookup(&[])).0, None);
    }

    #[test]
    fn each_legacy_name_warns_once_per_process() {
        // A name no other test touches, so the process-wide set is ours.
        assert!(first_warning("AGENTOS_MAX_MODEL_BYTES"));
        assert!(!first_warning("AGENTOS_MAX_MODEL_BYTES"));
        assert!(!first_warning("AGENTOS_MAX_MODEL_BYTES"));
    }
}
