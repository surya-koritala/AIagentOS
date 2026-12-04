//! The session workspace: a fixed set of documents per conversation.
//!
//! Documents are stored in the kernel's durable per-agent KV store under
//! `session:<conversation>:<file>`, so they survive a restart and travel with
//! a fork. When the agent has a sandbox workspace they are also mirrored into
//! `.starlings/session/` for tools and sub-agents to read. Agent tools cannot
//! write the KV keys; the mirror is a copy, never the source of truth.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::docs::{
    parse, render, Brief, Decision, DecisionKind, Decisions, DocError, DoneContract, Finding,
    Findings, Log, LogEntry, Plan, PlanStep, SessionDoc, SessionFile,
};
use crate::port::{AgentId, KernelPort, PortError};

/// A workspace failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkspaceError {
    /// The kernel refused a storage operation.
    #[error("session storage failed: {0}")]
    Storage(#[from] PortError),
    /// A stored document could not be parsed.
    #[error("{file}: {error}")]
    Document {
        /// The file.
        file: &'static str,
        /// The parse error.
        error: DocError,
    },
    /// The manifest could not be parsed.
    #[error("session manifest is invalid: {0}")]
    Manifest(String),
}

/// Version record of one document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersion {
    /// Starts at 1 and increases by one each time the content changes.
    pub version: u64,
    /// `sha256:<hex>` of the markdown.
    pub digest: String,
    /// When this version was written (RFC 3339).
    pub updated_at: String,
}

/// Versions of every document written so far.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Manifest {
    /// By file name.
    #[serde(default)]
    pub files: BTreeMap<String, FileVersion>,
}

/// What a sub-agent is given for one step, instead of the whole conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepPacket {
    /// `brief.md`.
    pub brief: String,
    /// `done.md`.
    pub done: String,
    /// The step.
    pub step: PlanStep,
    /// Findings from the steps this one depends on.
    pub findings: Vec<Finding>,
}

/// The session workspace of one conversation.
#[derive(Clone)]
pub struct SessionWorkspace {
    port: Arc<dyn KernelPort>,
    agent: AgentId,
    conversation: String,
    write_lock: Arc<tokio::sync::Mutex<()>>,
}

const MANIFEST: &str = "manifest.json";

impl SessionWorkspace {
    /// Open (without creating anything) the workspace of `conversation`,
    /// owned by `agent`.
    pub fn open(
        port: Arc<dyn KernelPort>,
        agent: AgentId,
        conversation: impl Into<String>,
    ) -> Self {
        Self {
            port,
            agent,
            conversation: conversation.into(),
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// The conversation this workspace belongs to.
    pub fn conversation(&self) -> &str {
        &self.conversation
    }

    /// The owning agent.
    pub fn agent(&self) -> AgentId {
        self.agent
    }

    /// The KV key of a named entry of this session.
    pub fn key(&self, name: &str) -> String {
        format!(
            "{}{}:{name}",
            kernel::supervisor::SESSION_KV_PREFIX,
            self.conversation
        )
    }

    /// Versions of the documents written so far.
    pub fn manifest(&self) -> Result<Manifest, WorkspaceError> {
        match self.port.kv_get(self.agent, &self.key(MANIFEST))? {
            Some(text) => serde_json::from_str(&text)
                .map_err(|error| WorkspaceError::Manifest(error.to_string())),
            None => Ok(Manifest::default()),
        }
    }

    /// The version record of one document, if it has been written.
    pub fn version(&self, file: SessionFile) -> Result<Option<FileVersion>, WorkspaceError> {
        Ok(self.manifest()?.files.get(file.file_name()).cloned())
    }

    /// The markdown of one document, if it has been written.
    pub fn read_markdown(&self, file: SessionFile) -> Result<Option<String>, WorkspaceError> {
        Ok(self.port.kv_get(self.agent, &self.key(file.file_name()))?)
    }

    /// Read a typed document, if it has been written.
    pub fn read<T: SessionDoc>(&self) -> Result<Option<T>, WorkspaceError> {
        match self.read_markdown(T::FILE)? {
            Some(markdown) => {
                parse(&markdown)
                    .map(Some)
                    .map_err(|error| WorkspaceError::Document {
                        file: T::FILE.file_name(),
                        error,
                    })
            }
            None => Ok(None),
        }
    }

    /// Write a typed document. A write that changes the content bumps the
    /// document's version and records its digest; writing identical content
    /// is a no-op that returns the current version.
    pub async fn write<T: SessionDoc>(&self, doc: &T) -> Result<FileVersion, WorkspaceError> {
        let _guard = self.write_lock.lock().await;
        self.write_locked(doc)
    }

    fn write_locked<T: SessionDoc>(&self, doc: &T) -> Result<FileVersion, WorkspaceError> {
        let name = T::FILE.file_name();
        let markdown = render(doc);
        let digest = crate::digest(markdown.as_bytes());
        let mut manifest = self.manifest()?;
        if let Some(current) = manifest.files.get(name) {
            if current.digest == digest {
                return Ok(current.clone());
            }
        }
        let version = FileVersion {
            version: manifest
                .files
                .get(name)
                .map_or(1, |current| current.version + 1),
            digest,
            updated_at: crate::now(),
        };
        self.port.kv_put(self.agent, &self.key(name), &markdown)?;
        manifest.files.insert(name.to_string(), version.clone());
        let manifest_text = serde_json::to_string(&manifest)
            .map_err(|error| WorkspaceError::Manifest(error.to_string()))?;
        self.port
            .kv_put(self.agent, &self.key(MANIFEST), &manifest_text)?;
        // The mirror is best effort: an agent without a workspace has none.
        let _ = self.port.mirror_file(self.agent, name, &markdown);
        Ok(version)
    }

    /// Append a finding to `findings.md`.
    pub async fn add_findings(&self, new: Vec<Finding>) -> Result<(), WorkspaceError> {
        if new.is_empty() {
            return Ok(());
        }
        let _guard = self.write_lock.lock().await;
        let mut findings: Findings = self.read()?.unwrap_or_default();
        findings.items.extend(new);
        self.write_locked(&findings).map(|_| ())
    }

    /// Append a decision to `decisions.md`.
    pub async fn decide(
        &self,
        kind: DecisionKind,
        subject: &str,
        text: &str,
    ) -> Result<(), WorkspaceError> {
        let _guard = self.write_lock.lock().await;
        let mut decisions: Decisions = self.read()?.unwrap_or_default();
        decisions.items.push(Decision {
            at: crate::now(),
            kind,
            subject: subject.to_string(),
            text: text.to_string(),
        });
        self.write_locked(&decisions).map(|_| ())
    }

    /// Append an entry to `log.md`.
    pub async fn log(&self, event: &str, detail: &str) -> Result<(), WorkspaceError> {
        let _guard = self.write_lock.lock().await;
        let mut log: Log = self.read()?.unwrap_or_default();
        log.entries.push(LogEntry {
            at: crate::now(),
            event: event.to_string(),
            detail: detail.to_string(),
        });
        self.write_locked(&log).map(|_| ())
    }

    /// What a sub-agent needs for one step: the brief, the done-contract, the
    /// step itself and the findings of the steps it depends on.
    pub fn step_packet(&self, step_id: &str) -> Result<Option<StepPacket>, WorkspaceError> {
        let Some(plan) = self.read::<Plan>()? else {
            return Ok(None);
        };
        let Some(step) = plan.step(step_id).cloned() else {
            return Ok(None);
        };
        let findings = self
            .read::<Findings>()?
            .unwrap_or_default()
            .items
            .into_iter()
            .filter(|finding| step.depends_on.contains(&finding.step_id))
            .collect();
        Ok(Some(StepPacket {
            brief: self
                .read::<Brief>()?
                .map(|brief| brief.body())
                .unwrap_or_default(),
            done: self
                .read::<DoneContract>()?
                .map(|done| done.body())
                .unwrap_or_default(),
            step,
            findings,
        }))
    }

    /// Copy every document (and the manifest) to another conversation, owned
    /// by `agent`. Returns the forked workspace. The kernel's `clone_agent`
    /// does the same copy for the conversation it forks.
    pub fn fork_to(
        &self,
        agent: AgentId,
        conversation: impl Into<String>,
    ) -> Result<SessionWorkspace, WorkspaceError> {
        let target = SessionWorkspace::open(self.port.clone(), agent, conversation);
        let prefix = self.key("");
        for key in self.port.kv_list(self.agent, &prefix)? {
            let Some(name) = key.strip_prefix(&prefix) else {
                continue;
            };
            if let Some(value) = self.port.kv_get(self.agent, &key)? {
                target.port.kv_put(agent, &target.key(name), &value)?;
                if name.ends_with(".md") {
                    let _ = target.port.mirror_file(agent, name, &value);
                }
            }
        }
        Ok(target)
    }
}
