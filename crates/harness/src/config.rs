//! Orchestrator configuration.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::state::Mode;

/// When a plan may run without the user approving it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoApprove {
    /// Every plan with a changing step waits for the user.
    #[default]
    Never,
    /// Only plans with no changing step run without approval. They need none
    /// by definition, so this behaves like `Never`; it exists so a
    /// configuration can say so explicitly.
    ReadOnlyPlans,
    /// Every plan is approved as soon as it has been reported.
    Always,
}

impl std::str::FromStr for AutoApprove {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "never" => Ok(Self::Never),
            "read_only_plans" => Ok(Self::ReadOnlyPlans),
            "always" => Ok(Self::Always),
            other => Err(format!(
                "invalid auto_approve '{other}' (expected never, read_only_plans or always)"
            )),
        }
    }
}

/// Budget of one sub-agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildBudget {
    /// Model rounds per turn.
    pub max_steps: u32,
    /// Tool calls per turn (0 keeps the kernel default).
    pub max_tool_calls: u32,
    /// Provider tokens over the sub-agent's whole life.
    pub max_tokens: u32,
    /// Wall-clock time per turn.
    pub wall_time: Duration,
}

impl Default for ChildBudget {
    fn default() -> Self {
        Self {
            max_steps: 20,
            max_tool_calls: 0,
            max_tokens: 200_000,
            wall_time: Duration::from_secs(600),
        }
    }
}

/// The independent verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierConfig {
    /// Provider the verifier runs on; the worker's when `None`.
    pub provider: Option<String>,
    /// Model the verifier must be served by (checked, not selected).
    pub model: Option<String>,
    /// Let the verifier run the done-contract's commands. Even then a
    /// command runs only when the contract was part of the approved plan.
    pub allow_commands: bool,
    /// The verifier's own budget.
    pub budget: ChildBudget,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            provider: None,
            model: None,
            allow_commands: false,
            budget: ChildBudget {
                max_steps: 12,
                max_tool_calls: 40,
                max_tokens: 100_000,
                wall_time: Duration::from_secs(300),
            },
        }
    }
}

/// Orchestrator policy knobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessConfig {
    /// Force a mode instead of triaging each request.
    pub force_mode: Option<Mode>,
    /// When plans run without approval.
    pub auto_approve: AutoApprove,
    /// How deep sub-agents may nest (1 = the orchestrator's own sub-agents
    /// only).
    pub max_depth: u32,
    /// Sub-agents one agent may have running or requested at a time.
    pub max_fan_out: usize,
    /// Question rounds allowed per sub-agent.
    pub max_question_rounds: u32,
    /// Budget of each sub-agent.
    pub child_budget: ChildBudget,
    /// The independent verifier.
    pub verifier: VerifierConfig,
    /// Repair rounds after a failed verification (0 disables repairs).
    pub max_repair_rounds: u32,
    /// Longest total wait for rate-limit windows on one model request; a
    /// longer wait fails the request. Zero never waits.
    pub max_rate_limit_wait: Duration,
    /// Provider of the smaller auxiliary model that answers triage, when
    /// one is configured (`[models] auxiliary`). `None` asks the main agent.
    pub auxiliary_provider: Option<String>,
}

impl Default for HarnessConfig {
    fn default() -> Self {
        Self {
            force_mode: None,
            auto_approve: AutoApprove::Never,
            max_depth: 2,
            max_fan_out: 4,
            max_question_rounds: 3,
            child_budget: ChildBudget::default(),
            verifier: VerifierConfig::default(),
            max_repair_rounds: 2,
            max_rate_limit_wait: Duration::from_secs(120),
            auxiliary_provider: None,
        }
    }
}

impl HarnessConfig {
    /// Build from the `[orchestrator]` section of the kernel configuration.
    pub fn from_settings(settings: &kernel::config::OrchestratorSettings) -> Result<Self, String> {
        let mut config = Self::default();
        if let Some(mode) = settings.mode.as_deref() {
            config.force_mode = match mode {
                "auto" => None,
                other => Some(other.parse()?),
            };
        }
        if let Some(auto_approve) = settings.auto_approve.as_deref() {
            config.auto_approve = auto_approve.parse()?;
        }
        if let Some(max_depth) = settings.max_depth {
            config.max_depth = max_depth;
        }
        if let Some(max_fan_out) = settings.max_fan_out {
            if max_fan_out == 0 {
                return Err("max_fan_out must be greater than zero".into());
            }
            config.max_fan_out = max_fan_out as usize;
        }
        if let Some(rounds) = settings.max_repair_rounds {
            config.max_repair_rounds = rounds;
        }
        if let Some(seconds) = settings.max_rate_limit_wait_secs {
            config.max_rate_limit_wait = Duration::from_secs(seconds);
        }
        let verifier = &settings.verifier;
        let named = |value: &Option<String>| value.clone().filter(|value| !value.trim().is_empty());
        config.verifier.provider = named(&verifier.provider);
        config.verifier.model = named(&verifier.model);
        config.verifier.allow_commands = verifier.allow_commands;
        if let Some(max_steps) = verifier.max_steps {
            if max_steps == 0 {
                return Err("verifier.max_steps must be greater than zero".into());
            }
            config.verifier.budget.max_steps = max_steps;
        }
        if let Some(max_tokens) = verifier.max_tokens {
            config.verifier.budget.max_tokens = max_tokens;
        }
        if let Some(seconds) = verifier.wall_time_secs {
            if seconds == 0 {
                return Err("verifier.wall_time_secs must be greater than zero".into());
            }
            config.verifier.budget.wall_time = Duration::from_secs(seconds);
        }
        Ok(config)
    }
}
