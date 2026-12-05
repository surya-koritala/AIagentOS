//! What each surface can do, declared by the surface itself.
//!
//! Every surface crate exports a `surface_capabilities()` function that
//! returns a [`SurfaceCapabilities`]. A test in the `integration-tests`
//! crate collects them, renders `docs/PARITY.md` from them, and fails when
//! the committed file differs or when a declaration is not honest enough to
//! publish: every feature must be declared, and anything short of
//! "supported" must say why.

use std::collections::BTreeMap;

/// A capability a surface may offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// Agent text and tool activity arrive while the turn runs.
    Streaming,
    /// A running turn can be stopped.
    Interrupt,
    /// A message can be queued for the running turn.
    Steering,
    /// The agent's questions (`ask_user`) reach a person who can answer.
    UserQuestions,
    /// A tool call that needs approval pauses and asks.
    ToolApprovals,
    /// Orchestrated runs: understand, plan, report, approve, execute.
    PlanMode,
    /// Sub-agents of an orchestrated run are shown.
    SubagentVisibility,
    /// Memory can be listed, exported, corrected and forgotten.
    MemoryCommands,
    /// A conversation can be rewound to an earlier point.
    Rewind,
    /// Signed run receipts can be listed and verified.
    Receipts,
    /// A change can be previewed without applying it.
    DryRun,
    /// Computer and browser control are shown while they happen.
    ComputerControlVisibility,
    /// Skills can be listed and invoked.
    Skills,
    /// A tool approval can be answered "allow for this session" with a
    /// narrow rule, and the thread's rules listed and revoked.
    SessionApprovalRules,
    /// Long conversations are compacted (a model-written summary over the
    /// lossless spill), and a person can compact on request.
    Compaction,
}

impl Feature {
    /// Every feature, in the order the matrix lists them.
    pub const ALL: [Feature; 15] = [
        Feature::Streaming,
        Feature::Interrupt,
        Feature::Steering,
        Feature::UserQuestions,
        Feature::ToolApprovals,
        Feature::PlanMode,
        Feature::SubagentVisibility,
        Feature::MemoryCommands,
        Feature::Rewind,
        Feature::Receipts,
        Feature::DryRun,
        Feature::ComputerControlVisibility,
        Feature::Skills,
        Feature::SessionApprovalRules,
        Feature::Compaction,
    ];

    /// The row label.
    pub fn name(self) -> &'static str {
        match self {
            Feature::Streaming => "Streaming",
            Feature::Interrupt => "Interrupt",
            Feature::Steering => "Steering",
            Feature::UserQuestions => "User questions",
            Feature::ToolApprovals => "Tool approvals",
            Feature::PlanMode => "Plan mode / orchestrator",
            Feature::SubagentVisibility => "Sub-agent visibility",
            Feature::MemoryCommands => "Memory commands",
            Feature::Rewind => "Rewind",
            Feature::Receipts => "Receipts",
            Feature::DryRun => "Dry-run",
            Feature::ComputerControlVisibility => "Computer/browser control visibility",
            Feature::Skills => "Skills",
            Feature::SessionApprovalRules => "Session approval rules",
            Feature::Compaction => "Context compaction",
        }
    }

    /// Whether the feature is part of the conversation contract every
    /// surface is measured against. A surface that does not fully support a
    /// required feature must give a reason. The others are newer kernel
    /// features that most surfaces do not reach yet; they are listed so the
    /// matrix shows the gap.
    pub fn required(self) -> bool {
        !matches!(
            self,
            Feature::Rewind
                | Feature::DryRun
                | Feature::ComputerControlVisibility
                | Feature::Skills
                | Feature::SessionApprovalRules
                | Feature::Compaction
        )
    }
}

/// How far a surface supports a feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Support {
    /// Works on this surface.
    Supported,
    /// Works in part; the note says what is missing.
    Partial(&'static str),
    /// Deliberately not offered; the reason says why.
    Unsupported(&'static str),
    /// Not built yet; the reason says what is missing.
    Pending(&'static str),
}

impl Support {
    /// The reason or note, if any.
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Support::Supported => None,
            Support::Partial(reason) | Support::Unsupported(reason) | Support::Pending(reason) => {
                Some(reason)
            }
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Support::Supported => "yes",
            Support::Partial(_) => "partial",
            Support::Unsupported(_) => "no",
            Support::Pending(_) => "pending",
        }
    }
}

/// A surface's declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceCapabilities {
    /// Column label, for example `starlings CLI`.
    pub surface: &'static str,
    /// The crate that declares it.
    pub crate_name: &'static str,
    /// One line on what the surface is and what backs the declaration.
    pub description: &'static str,
    features: BTreeMap<Feature, Support>,
}

impl SurfaceCapabilities {
    /// A declaration with no features yet.
    pub fn new(surface: &'static str, crate_name: &'static str, description: &'static str) -> Self {
        Self {
            surface,
            crate_name,
            description,
            features: BTreeMap::new(),
        }
    }

    /// Declare one feature.
    pub fn with(mut self, feature: Feature, support: Support) -> Self {
        self.features.insert(feature, support);
        self
    }

    /// Declare the features most surfaces do not reach yet as pending, each
    /// with its reason. A surface that does reach one declares it afterwards
    /// with [`with`](Self::with), which replaces the pending entry.
    pub fn with_unbuilt(self, reasons: UnbuiltReasons) -> Self {
        self.with(Feature::Rewind, Support::Pending(reasons.rewind))
            .with(Feature::DryRun, Support::Pending(reasons.dry_run))
            .with(
                Feature::ComputerControlVisibility,
                Support::Pending(reasons.computer_control),
            )
            .with(Feature::Skills, Support::Pending(reasons.skills))
            .with(
                Feature::SessionApprovalRules,
                Support::Pending(SESSION_RULES_NOT_BUILT),
            )
    }

    /// How the surface supports `feature`, if declared.
    pub fn support(&self, feature: Feature) -> Option<&Support> {
        self.features.get(&feature)
    }

    /// Problems that make the declaration unfit to publish: an undeclared
    /// feature, a required feature that is not fully supported and gives no
    /// reason, or an empty reason anywhere.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for feature in Feature::ALL {
            match self.features.get(&feature) {
                None => problems.push(format!(
                    "{}: {} is not declared{}",
                    self.surface,
                    feature.name(),
                    if feature.required() {
                        " (required: declare it, or say why it is missing)"
                    } else {
                        ""
                    }
                )),
                Some(support) => {
                    if support
                        .reason()
                        .is_some_and(|reason| reason.trim().is_empty())
                    {
                        problems.push(format!(
                            "{}: {} is {} without a reason",
                            self.surface,
                            feature.name(),
                            support.label()
                        ));
                    }
                }
            }
        }
        problems
    }
}

/// Why the newer kernel features are missing on a surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnbuiltReasons {
    /// Rewind.
    pub rewind: &'static str,
    /// Dry-run.
    pub dry_run: &'static str,
    /// Computer/browser control visibility.
    pub computer_control: &'static str,
    /// Skills.
    pub skills: &'static str,
}

impl UnbuiltReasons {
    /// The reasons shared by wire clients that do not call the conversation
    /// protocol's operator operations yet.
    pub const NOT_CALLED_YET: UnbuiltReasons = UnbuiltReasons {
        rewind: "the conversation protocol has `thread_checkpoints_list`, `thread_rewind` and `thread_undo` and the SDK calls them, but this surface does not yet",
        dry_run: "the conversation protocol has `turn_start` with `dry_run` and `thread_dry_run_tool`, but this surface does not call them yet",
        computer_control: "`starlings-server` installs no browser driver, so browser tools are unavailable to wire clients",
        skills: "the conversation protocol has `thread_skills_list` and `thread_skill_set`, but this surface does not call them yet",
    };
}

/// Why a surface does not offer session approval rules yet.
pub const SESSION_RULES_NOT_BUILT: &str = "the kernel and the wire support session approval rules (`approve_session`, `approval_rules_list`, `approval_rule_revoke`), but this surface offers only allow-once";

/// The note for a surface whose turns run on the kernel path, where an agent
/// that can see an enabled skill is offered the `skill` tools.
pub const SKILLS_AS_TOOL_CALLS: &str = "the model loads enabled skills through the `skill` and `skill_read` tools and the calls are shown like any tool call; listing, installing and enabling are `starlingsctl skill` commands; not exercised through this surface's own tests";

/// The note for a surface that lists and switches skills over the
/// conversation protocol.
pub const SKILLS_OVER_THE_WIRE: &str = "skills that apply to a thread are listed and enabled or disabled over the wire (`thread_skills_list`, `thread_skill_set`), and the model loads enabled ones through the `skill` tools; installing, signing and trusting are `starlingsctl skill` commands on the local store";

/// The server and SDK surface: the conversation protocol itself.
pub fn surface_capabilities() -> SurfaceCapabilities {
    SurfaceCapabilities::new(
        "server / SDK",
        "starlings-sdk",
        "`starlings-server` and the Rust SDK (`ThreadClient`); covered by `crates/harness-server/tests/wire.rs`",
    )
    .with(Feature::Streaming, Support::Supported)
    .with(Feature::Interrupt, Support::Supported)
    .with(
        Feature::Steering,
        Support::Partial("direct turns only; an orchestrated turn takes feedback at its plan approval"),
    )
    .with(Feature::UserQuestions, Support::Supported)
    .with(Feature::ToolApprovals, Support::Supported)
    .with(Feature::PlanMode, Support::Supported)
    .with(Feature::SubagentVisibility, Support::Supported)
    .with(Feature::MemoryCommands, Support::Supported)
    .with(Feature::Receipts, Support::Supported)
    .with_unbuilt(UnbuiltReasons::NOT_CALLED_YET)
    .with(Feature::Rewind, Support::Supported)
    .with(Feature::DryRun, Support::Supported)
    .with(Feature::SessionApprovalRules, Support::Supported)
    .with(Feature::Compaction, Support::Supported)
    .with(Feature::Skills, Support::Partial(SKILLS_OVER_THE_WIRE))
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// Render the parity matrix as the Markdown of `docs/PARITY.md`.
pub fn render_parity_matrix(surfaces: &[SurfaceCapabilities]) -> String {
    let mut text = String::from(
        "# Surface parity\n\n\
         <!-- Generated from each surface's `surface_capabilities()`. Do not edit by hand:\n     \
         run `STARLINGS_UPDATE_PARITY=1 cargo test --package integration-tests surface_parity`. -->\n\n\
         What each surface can do. Every column is declared by the surface's own crate and\n\
         collected by `tests/src/surface_parity.rs`, which fails when this file is out of date,\n\
         when a feature is left undeclared, or when anything short of \"yes\" has no reason.\n\n\
         `yes` works; `partial` works with the stated gap; `no` is deliberately not offered;\n\
         `pending` is not built yet. Features marked † are required of every surface: a surface\n\
         without full support must say why. The others are newer kernel features.\n\n\
         None of this has been run against a live model; the declarations rest on the tests\n\
         named under each surface.\n\n",
    );
    text.push_str("## Surfaces\n\n");
    for surface in surfaces {
        text.push_str(&format!(
            "- **{}** (`{}`): {}\n",
            surface.surface, surface.crate_name, surface.description
        ));
    }
    text.push_str("\n## Matrix\n\n| Feature |");
    for surface in surfaces {
        text.push_str(&format!(" {} |", cell(surface.surface)));
    }
    text.push_str("\n|---|");
    for _ in surfaces {
        text.push_str("---|");
    }
    text.push('\n');
    let mut notes: Vec<String> = Vec::new();
    for feature in Feature::ALL {
        text.push_str(&format!(
            "| {}{} |",
            feature.name(),
            if feature.required() { " †" } else { "" }
        ));
        for surface in surfaces {
            let label = match surface.support(feature) {
                None => "undeclared".to_string(),
                Some(support) => match support.reason() {
                    None => support.label().to_string(),
                    Some(reason) => {
                        let line = format!(
                            "**{} — {}** ({}): {}",
                            feature.name(),
                            surface.surface,
                            support.label(),
                            reason
                        );
                        let index = match notes.iter().position(|note| *note == line) {
                            Some(index) => index,
                            None => {
                                notes.push(line);
                                notes.len() - 1
                            }
                        };
                        format!("{} [{}]", support.label(), index + 1)
                    }
                },
            };
            text.push_str(&format!(" {label} |"));
        }
        text.push('\n');
    }
    text.push_str("\n## Notes\n\n");
    for (index, note) in notes.iter().enumerate() {
        text.push_str(&format!("{}. {}\n", index + 1, note));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_undeclared_or_unexplained_feature_is_a_problem() {
        let complete = surface_capabilities();
        assert!(complete.problems().is_empty(), "{:?}", complete.problems());

        let missing =
            SurfaceCapabilities::new("x", "x", "x").with(Feature::Streaming, Support::Supported);
        let problems = missing.problems();
        assert_eq!(problems.len(), Feature::ALL.len() - 1);
        assert!(problems
            .iter()
            .any(|problem| problem.contains("Tool approvals is not declared (required")));

        let unexplained = complete
            .clone()
            .with(Feature::Steering, Support::Unsupported("  "));
        assert_eq!(
            unexplained.problems(),
            ["server / SDK: Steering is no without a reason"]
        );
    }

    #[test]
    fn the_matrix_has_a_row_per_feature_and_numbers_its_reasons() {
        let text = render_parity_matrix(&[surface_capabilities()]);
        for feature in Feature::ALL {
            assert!(
                text.contains(&format!("| {}", feature.name())),
                "{}",
                feature.name()
            );
        }
        assert!(text.contains("| Steering † | partial [1] |"));
        assert!(text.contains("1. **Steering — server / SDK** (partial): direct turns only"));
        assert!(text.contains("| Rewind | yes |"));
        assert!(text.contains("| Skills | partial ["));
        assert!(text.contains("| Receipts † | yes |"));
    }
}
