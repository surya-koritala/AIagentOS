//! Per-turn skill restriction — the gate's "no new privileges" stage.
//!
//! Linux analogue: `PR_SET_NO_NEW_PRIVS` plus a seccomp filter. A process may
//! install a filter that narrows what it can do; no filter can ever give it
//! more. Here, loading a skill may install a restriction for the remainder of
//! the turn: state-changing tools that the loaded skills did not declare are
//! refused, whatever capabilities the agent holds. Read-only tools are never
//! affected.
//!
//! The stage only ever denies. A skill's declaration is not consulted by any
//! other stage, so a declared tool still needs its capability, its MAC
//! verdict and its approval. An agent with no restriction record is not
//! affected by this stage at all.

use std::collections::BTreeSet;

use super::SyscallGate;

/// The restriction in force for one agent until its turn ends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SkillScopeRecord {
    /// Skills whose loading installed or widened the restriction.
    skills: BTreeSet<String>,
    /// Union of the state-changing tools those skills declared.
    tools: BTreeSet<String>,
}

impl SkillScopeRecord {
    pub(super) fn admits(&self, tool: &str) -> bool {
        self.tools.contains(tool)
    }

    pub(super) fn skill_names(&self) -> Vec<String> {
        self.skills.iter().cloned().collect()
    }
}

/// Read-only view of an agent's skill restriction.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SkillScopeStatus {
    /// Skills loaded in the current turn that asked for the restriction.
    pub skills: Vec<String>,
    /// State-changing tools still admitted by this stage (the union of what
    /// those skills declared). Read-only tools are always admitted.
    pub tools: Vec<String>,
}

/// Most skills that can contribute to one turn's restriction. A further skill
/// adds nothing to the allowed set, which is the restrictive outcome.
const MAX_SKILLS_PER_TURN: usize = 64;
/// Most tools one restriction record can hold.
const MAX_TOOLS_PER_SCOPE: usize = 512;

impl SyscallGate {
    /// Restrict `agent`, until [`clear_skill_scope`](Self::clear_skill_scope)
    /// is called, to read-only tools plus the state-changing tools in
    /// `declared_tools`. A second call in the same turn adds its tools to the
    /// allowed set (the union of the loaded skills' declarations).
    ///
    /// This can only take authority away: it grants no capability, approval,
    /// MAC permission or run-mode change. Returns `false` when the agent is
    /// not registered with the gate.
    pub fn restrict_to_skill_tools<I, S>(
        &self,
        agent: uuid::Uuid,
        skill: &str,
        declared_tools: I,
    ) -> bool
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let _mutation = self.mutation_lock.lock().unwrap();
        if !self.records.contains_key(&agent) && !self.unconfined {
            return false;
        }
        let mut record = self.skill_scopes.entry(agent).or_default();
        if record.skills.len() < MAX_SKILLS_PER_TURN || record.skills.contains(skill) {
            record.skills.insert(skill.to_string());
            for tool in declared_tools {
                if record.tools.len() >= MAX_TOOLS_PER_SCOPE {
                    break;
                }
                record.tools.insert(tool.into());
            }
        }
        true
    }

    /// Lift the skill restriction of `agent`. The executor calls this when a
    /// turn starts and when it ends. Returns whether a restriction was in
    /// force.
    pub fn clear_skill_scope(&self, agent: uuid::Uuid) -> bool {
        self.skill_scopes.remove(&agent).is_some()
    }

    /// The skill restriction currently in force for `agent`, if any.
    pub fn skill_scope(&self, agent: uuid::Uuid) -> Option<SkillScopeStatus> {
        self.skill_scopes
            .get(&agent)
            .map(|record| SkillScopeStatus {
                skills: record.skill_names(),
                tools: record.tools.iter().cloned().collect(),
            })
    }
}
