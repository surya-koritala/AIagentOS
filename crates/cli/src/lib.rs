//! Reusable client plumbing for the command-line operator surfaces.
//!
//! `starlingsctl` intentionally owns no alternate kernel path: it connects and,
//! when configured, authenticates through the same [`starlings_sdk::KernelClient`]
//! used by the SDK and TUI.

use std::ops::{Deref, DerefMut};

use starlings_sdk::{ConnectionProfile, KernelClient, SdkError};

/// `starlings acp`: an Agent Client Protocol agent over stdio.
pub mod acp;
/// First-run guidance when no model provider is configured.
pub mod first_run;
/// Model and capability listing for the configured provider.
pub mod models;
/// Terminal front end for the orchestrator (`--orchestrate`).
pub mod orchestrate;
pub mod policy;
/// Provider registration shared by every first-party host surface.
///
/// Keeping this in the library prevents the server, interactive CLI, and
/// desktop shell from drifting on credential-source or endpoint behavior.
pub mod providers;
/// Rendering and answering `ask_user` questions in the interactive session.
pub mod questions;
/// The interactive session's `/checkpoints`, `/rewind` and `/undo` commands.
pub mod rewind;
/// Terminal front end of a conversation thread: the one runtime the
/// `starlings` binary drives.
pub mod session;
/// `starlingsctl skill ...`: pack, sign, verify, install and manage skills.
pub mod skill_commands;

/// An authenticated (or deliberately unauthenticated) `starlingsctl` session.
///
/// Deref access keeps the binary's command handlers on the typed SDK without
/// copying that API into this crate. Tests use the same constructor, so command
/// line authentication cannot drift from the other public clients.
pub struct OperatorClient {
    inner: KernelClient,
}

impl OperatorClient {
    /// Connect to `addr` and optionally authenticate before returning.
    pub async fn connect(addr: &str, token: Option<&str>) -> Result<Self, SdkError> {
        Self::connect_profile(&ConnectionProfile::plaintext(addr), token).await
    }

    /// Connect through the shared secure first-party profile.
    pub async fn connect_profile(
        profile: &ConnectionProfile,
        token: Option<&str>,
    ) -> Result<Self, SdkError> {
        let inner = profile.connect(token).await?;
        Ok(Self { inner })
    }

    /// Rotate the authenticated credential without rebuilding the client.
    pub async fn rotate_auth(&mut self, token: impl Into<String>) -> Result<(), SdkError> {
        self.inner.authenticate(token).await
    }
}

impl Deref for OperatorClient {
    type Target = KernelClient;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for OperatorClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// What the `starlings` terminal client can do, for the parity matrix
/// (`docs/PARITY.md`).
pub fn surface_capabilities() -> starlings_sdk::parity::SurfaceCapabilities {
    use starlings_sdk::parity::{Feature, Support, SurfaceCapabilities, UnbuiltReasons};
    SurfaceCapabilities::new(
        "starlings CLI",
        "starlings-cli",
        "the `starlings` binary (REPL, `-c`, pipe, `--conversation`, `--orchestrate`); covered by `crates/cli/tests/orchestrate.rs`",
    )
    .with(Feature::Streaming, Support::Supported)
    .with(
        Feature::Interrupt,
        Support::Partial("Ctrl-C in the interactive REPL; a headless run is stopped by ending the process"),
    )
    .with(
        Feature::Steering,
        Support::Unsupported("input is read one line at a time, so nothing can be typed while a turn runs"),
    )
    .with(
        Feature::UserQuestions,
        Support::Partial("interactive REPL only; a headless run declares that nobody can answer and the turn proceeds unanswered"),
    )
    .with(
        Feature::ToolApprovals,
        Support::Partial("interactive REPL only; a headless run is never asked and the call is refused, as before"),
    )
    .with(Feature::PlanMode, Support::Supported)
    .with(Feature::SubagentVisibility, Support::Supported)
    .with(
        Feature::MemoryCommands,
        Support::Unsupported("memory is managed with `starlingsctl memory`, not from the conversation client"),
    )
    .with(
        Feature::Receipts,
        Support::Unsupported("receipts are listed and verified with `starlingsctl receipts`; the REPL does not print them"),
    )
    .with_unbuilt(UnbuiltReasons::NOT_CALLED_YET)
    .with(
        Feature::Rewind,
        Support::Partial("`/checkpoints`, `/rewind` and `/undo` in the interactive REPL; there is no headless flag"),
    )
    .with(Feature::DryRun, Support::Supported)
    .with(
        Feature::Compaction,
        Support::Partial("automatic compaction on every turn and `/compact [focus]` in the interactive REPL; there is no headless flag"),
    )
    .with(
        Feature::ComputerControlVisibility,
        Support::Partial("in a build with the `browser` feature and `[browser] enabled`, browser tool calls are shown as tool-call lines; the action class, snapshots and screenshots are not shown"),
    )
    .with(
        Feature::Skills,
        Support::Partial(starlings_sdk::parity::SKILLS_AS_TOOL_CALLS),
    )
    .with(
        Feature::SessionApprovalRules,
        Support::Partial("the approval prompt offers `[s]ession rule` with an editable prefix; listing and revoking rules is a wire operation the REPL does not expose"),
    )
}

/// What the ACP agent (`starlings acp`) can do, for the parity matrix
/// (`docs/PARITY.md`).
pub fn acp_surface_capabilities() -> starlings_sdk::parity::SurfaceCapabilities {
    use starlings_sdk::parity::{Feature, Support, SurfaceCapabilities, UnbuiltReasons};
    SurfaceCapabilities::new(
        "ACP",
        "starlings-cli",
        "`starlings acp`, an Agent Client Protocol agent on stdio; covered by `crates/cli/tests/acp.rs` in process, not validated against a real ACP client",
    )
    .with(Feature::Streaming, Support::Supported)
    .with(Feature::Interrupt, Support::Supported)
    .with(
        Feature::Steering,
        Support::Unsupported("ACP protocol version 1 has no way to add input to a running prompt"),
    )
    .with(
        Feature::UserQuestions,
        Support::Unsupported("ACP protocol version 1 has no free-text question to the user; the turn proceeds unanswered"),
    )
    .with(Feature::ToolApprovals, Support::Supported)
    .with(
        Feature::PlanMode,
        Support::Partial("a plan can be allowed or rejected through a permission request; asking for changes cannot be expressed"),
    )
    .with(
        Feature::SubagentVisibility,
        Support::Pending("sub-agent items are not mapped to session updates yet"),
    )
    .with(
        Feature::MemoryCommands,
        Support::Unsupported("ACP has no memory operations; use `starlingsctl memory`"),
    )
    .with(
        Feature::Receipts,
        Support::Unsupported("ACP has no receipt operations; use `starlingsctl receipts`"),
    )
    .with_unbuilt(UnbuiltReasons::NOT_CALLED_YET)
    .with(Feature::Rewind, Support::Supported)
    .with(Feature::DryRun, Support::Supported)
    .with(
        Feature::Compaction,
        Support::Partial("automatic compaction applies to its turns; `starlings acp` has no `/compact` command, so there is no compacting by hand"),
    )
    .with(
        Feature::ComputerControlVisibility,
        Support::Partial("in a build with the `browser` feature and `[browser] enabled`, browser tool calls are sent as tool calls of kind `other`; the action class, snapshots and screenshots are not sent"),
    )
    .with(
        Feature::Skills,
        Support::Partial("`/skills` lists the skills that apply to the session and `/skill enable|disable` switches one (announced with `available_commands_update`); the model loads enabled skills through the `skill` tools; installing is `starlingsctl skill`"),
    )
}
