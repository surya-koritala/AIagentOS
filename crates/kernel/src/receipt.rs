//! Signed run receipts — the kernel's audit records.
//!
//! Linux analogue: the audit subsystem (`kernel/audit.c` records consumed by
//! `auditd`). Every turn (`send_message` request) produces one record that
//! says who ran, under which policy, which tool calls the syscall gate
//! admitted or refused, and how the run ended. Records are signed with an
//! Ed25519 installation key and chained per agent, so a deleted or edited
//! record is detectable by anyone holding the public key — offline, without
//! the database.
//!
//! A receipt carries digests only. Prompts, tool arguments and tool results
//! never appear unless the operator turns on `receipts.include_content`, which
//! embeds short redacted previews.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use ring::signature::{self, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::execution::{
    ProviderCallObservation, StreamEvent, ToolGateDecision, TurnBudget, TurnObserver, TurnStop,
};
use crate::storage::{hex_decode, hex_encode};
use crate::tracepoints::{ToolSpanData, Tracepoints, TurnSpanLink, TurnSpanMeta, TurnSpans};
use crate::{AgentId, AgentOutput, KernelError};

/// Version of the [`RunReceipt`] schema this build writes and verifies.
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;
/// Envelope format identifier. Bound to [`RECEIPT_SIGNING_DOMAIN`]: a receipt
/// in this format is only ever verified under that domain.
pub const RECEIPT_FORMAT: &str = "starlings-run-receipt-v1";
/// Domain-separation prefix of the signed message.
pub const RECEIPT_SIGNING_DOMAIN: &[u8] = b"Starlings run receipt v1\0";
/// Signature algorithm identifier.
pub const RECEIPT_SIGNATURE_ALGORITHM: &str = "ed25519";
/// Public-key file format identifier.
pub const RECEIPT_PUBLIC_KEY_FORMAT: &str = "starlings-receipt-public-key-v1";
/// File name of the installation signing key inside the data directory.
pub const RECEIPT_SIGNING_KEY_FILE: &str = "receipt-signing-key.pk8";

const MAX_RECEIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_KEY_BYTES: u64 = 4096;
const MAX_DETAIL_CHARS: usize = 512;
const CONTENT_PREVIEW_CHARS: usize = 200;

/// Why a receipt could not be produced, stored or verified.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    /// The bytes are not a well-formed receipt envelope.
    #[error("malformed receipt: {0}")]
    Malformed(String),
    /// The bytes parse but are not the canonical serialisation.
    #[error("receipt is not in canonical form")]
    NotCanonical,
    /// The envelope declares a format this build does not verify.
    #[error("unsupported receipt format {0:?}")]
    UnsupportedFormat(String),
    /// The envelope declares a signature algorithm other than Ed25519.
    #[error("unsupported receipt signature algorithm {0:?}")]
    UnsupportedAlgorithm(String),
    /// The receipt body declares an unknown schema version.
    #[error("unsupported receipt schema version {0}")]
    UnsupportedSchemaVersion(u32),
    /// No trusted key has the envelope's key id.
    #[error("receipt key {0:?} is not trusted")]
    UntrustedKey(String),
    /// The embedded public key differs from the trusted key with that id.
    #[error("receipt public key does not match the trusted key with the same id")]
    KeyMismatch,
    /// The signature does not verify.
    #[error("receipt signature is invalid")]
    BadSignature,
    /// A hash-chain link is missing or wrong.
    #[error("receipt chain is broken at position {index}: {reason}")]
    ChainBroken {
        /// Zero-based position of the offending receipt in the input.
        index: usize,
        /// What is wrong with the link.
        reason: String,
    },
    /// A signing key could not be created, read or used.
    #[error("receipt signing key error: {0}")]
    Key(String),
    /// The durable store failed.
    #[error("receipt storage error: {0}")]
    Storage(String),
    /// No such receipt.
    #[error("receipt not found")]
    NotFound,
}

/// The agent a run belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptAgent {
    /// Kernel agent id.
    pub id: String,
    /// Agent name at run time.
    pub name: String,
    /// Permission profile the capability set was derived from.
    pub permission_profile: String,
    /// Names of the capabilities granted at run time, sorted.
    pub capabilities: Vec<String>,
    /// Agent this one was cloned from, when it was.
    pub parent_agent_id: Option<String>,
}

/// One tool call, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptToolCall {
    /// Tool name.
    pub name: String,
    /// Provider-assigned call id.
    pub call_id: String,
    /// `sha256:<hex>` of the argument text.
    pub arguments_digest: String,
    /// `sha256:<hex>` of the full result text returned to the model.
    pub result_digest: String,
    /// `allowed`, `denied` or `not_evaluated`.
    pub decision: String,
    /// Gate reason for a denied or unevaluated call.
    pub reason: Option<String>,
    /// Milliseconds from gate admission to the tool result.
    pub duration_ms: u64,
    /// Capability names the tool's security declaration requires. Empty when
    /// the tool has no declaration (it is then denied).
    pub required_capabilities: Vec<String>,
    /// Approval policy (`user` or `administrator`) whose single-use grant this
    /// call consumed. `None` when the tool needs no approval or did not run.
    pub approval_used: Option<String>,
    /// Whether the tool binding ran. False for denied and unevaluated calls
    /// and for every changing call of a dry-run turn, whose `decision` is
    /// what the gate would have ruled.
    #[serde(default = "default_executed")]
    pub executed: bool,
    /// Where the approval this call consumed came from when no person was
    /// asked for this call: `plan:v<version>:<digest>:<step>` for a call an
    /// approved plan listed. Absent for calls approved directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_source: Option<String>,
    /// Operator hooks that ran for this call, in order. Absent when none
    /// matched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<ReceiptHookRun>,
}

/// One hook run (see [`crate::hooks`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptHookRun {
    /// Hook name.
    pub hook: String,
    /// `pre_tool_use`, `post_tool_use`, `turn_end` or `session_start`.
    pub event: String,
    /// `operator` or `workspace`.
    pub source: String,
    /// `allow`, `deny`, `ok`, `note` or `error`.
    pub outcome: String,
    /// Deny reason or failure, scrubbed and bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Wall-clock time of the run.
    pub duration_ms: u64,
}

impl From<&crate::hooks::HookRun> for ReceiptHookRun {
    fn from(run: &crate::hooks::HookRun) -> Self {
        let label = |value: serde_json::Result<Value>| {
            value
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_default()
        };
        Self {
            hook: run.hook.clone(),
            event: run.event.as_str().to_string(),
            source: label(serde_json::to_value(run.source)),
            outcome: run.outcome.as_str().to_string(),
            detail: run.detail.as_deref().map(scrub_reason),
            duration_ms: run.duration_ms,
        }
    }
}

fn default_executed() -> bool {
    true
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn default_mode() -> String {
    RECEIPT_MODE_NORMAL.to_string()
}

/// `mode` of a receipt for an ordinary turn.
pub const RECEIPT_MODE_NORMAL: &str = "normal";
/// `mode` of a receipt for a dry-run turn: no changing tool call executed.
pub const RECEIPT_MODE_DRY_RUN: &str = "dry_run";

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptStop {
    /// `final_answer`, `step_budget`, `tool_call_budget`, `wall_time_budget`,
    /// `cost_budget`, `paused`, `cancelled` or `error`.
    pub reason: String,
    /// For a step, tool-call or wall-time stop: whether the model produced the
    /// forced closing summary (`false` means the fixed text was returned).
    pub summary_produced: Option<bool>,
    /// Error or cancellation text, truncated.
    pub detail: Option<String>,
}

/// Token and cost accounting for a run. All integers; cost is micro-USD.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptUsage {
    /// Prompt tokens.
    pub input_tokens: u64,
    /// Completion tokens.
    pub output_tokens: u64,
    /// Prompt tokens read from the provider's prompt cache.
    pub cached_tokens: u64,
    /// Prompt tokens written to the provider's prompt cache.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cache_write_tokens: u64,
    /// Total tokens charged to the turn.
    pub total_tokens: u64,
    /// Provider requests made.
    pub llm_requests: u64,
    /// Transient-failure retries.
    pub retries: u64,
    /// Tool calls made (gate-evaluated).
    pub tool_calls: u64,
    /// Tool calls whose arguments were not a JSON object.
    pub malformed_tool_calls: u64,
    /// Estimated cost in millionths of a US dollar.
    pub estimated_cost_micro_usd: u64,
}

/// One file a run changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptFileChange {
    /// Workspace-relative path.
    pub path: String,
    /// `sha256:<hex>` of the content before the change, if the file existed.
    pub before_digest: Option<String>,
    /// `sha256:<hex>` of the content after the change, if the file remains.
    pub after_digest: Option<String>,
}

/// Redacted previews embedded only in `include_content` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptContent {
    /// Start of the user message.
    pub user_message_preview: String,
    /// Start of the final output, when the run produced one.
    pub output_preview: Option<String>,
    /// Per tool call, in the same order as `tool_calls`.
    pub tool_calls: Vec<ReceiptToolContent>,
}

/// Redacted previews of one tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptToolContent {
    /// Start of the argument text.
    pub arguments_preview: String,
    /// Start of the result text.
    pub result_preview: String,
}

/// The signed body of a run receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunReceipt {
    /// Always [`RECEIPT_SCHEMA_VERSION`] for receipts this build writes.
    pub schema_version: u32,
    /// Unique receipt id (UUID).
    pub receipt_id: String,
    /// Request id of the turn: the caller's for streaming requests, otherwise
    /// one generated by the kernel.
    pub request_id: String,
    /// Tenant that owns the agent.
    pub tenant_id: Option<String>,
    /// Delegating principal (user or service on whose behalf the run was
    /// made), when the kernel knows it.
    pub principal: Option<String>,
    /// The agent that ran.
    pub agent: ReceiptAgent,
    /// Receipt of the parent agent's run this run belongs to: its active run
    /// when one was in progress, otherwise its most recent one.
    pub parent_receipt_id: Option<String>,
    /// Provider that served the run.
    pub provider_id: String,
    /// Model that served the run.
    pub model_id: String,
    /// Tool-calling tier of the last provider call that offered tools:
    /// `native`, `json-schema` or `prompt`.
    pub tool_call_tier: Option<String>,
    /// Start of the run, RFC 3339 UTC with microseconds.
    pub started_at: String,
    /// End of the run, RFC 3339 UTC with microseconds.
    pub ended_at: String,
    /// Every tool call in execution order.
    pub tool_calls: Vec<ReceiptToolCall>,
    /// `sha256:<hex>` over the effective MAC policy, the agent's capability
    /// set and the tool security catalog at the start of the run.
    pub policy_version: String,
    /// How the run ended.
    pub stop: ReceiptStop,
    /// Token usage and estimated cost.
    pub usage: ReceiptUsage,
    /// Files the run changed, one entry per path: the digest before the
    /// run's first change to it and after its last. Sorted by path. Empty
    /// when the run changed no workspace file.
    pub files_changed: Vec<ReceiptFileChange>,
    /// [`RECEIPT_MODE_NORMAL`] or [`RECEIPT_MODE_DRY_RUN`].
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Position of this receipt in the agent's chain, starting at 1.
    pub sequence: u64,
    /// Hash of the agent's previous receipt; `None` for the first.
    pub previous_receipt_hash: Option<String>,
    /// Context compactions during the run, in order. Absent when there were
    /// none, so receipts without one are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compactions: Vec<ReceiptCompaction>,
    /// Redacted previews; present only in `include_content` mode.
    pub content: Option<ReceiptContent>,
    /// Turn-level hook runs (`session_start`, `turn_end`), in order. Hooks
    /// of a tool call are listed on that call. Absent when none ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<ReceiptHookRun>,
    /// Project instruction files in the system prompt, outermost first, with
    /// their digests. Empty when none were loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub project_instructions: Vec<crate::execution::ProjectInstructionFile>,
}

/// One context compaction of a run (see `docs/CONTEXT_PRESSURE.md`). The full
/// summarizer prompt and output are in the audit record named by
/// `audit_key`, in the agent's context spill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptCompaction {
    /// `summarized`, `fallback` or `nothing`.
    pub outcome: String,
    /// Whether a person asked for it.
    pub manual: bool,
    /// The spill this compaction wrote.
    pub spill_key: Option<String>,
    /// Messages moved out of the prompt.
    pub messages: u64,
    /// Whether the spilled span held untrusted content.
    pub untrusted: bool,
    /// Model that wrote the summary.
    pub model_id: Option<String>,
    /// Prompt tokens of the summary call.
    pub input_tokens: u64,
    /// Completion tokens of the summary call.
    pub output_tokens: u64,
    /// `sha256:<hex>` of the summarizer prompt.
    pub prompt_digest: Option<String>,
    /// `sha256:<hex>` of the summary placed in the prompt.
    pub summary_digest: Option<String>,
    /// Spill key of the audit record with the full prompt and output.
    pub audit_key: Option<String>,
    /// Why the summary was not used.
    pub fallback_reason: Option<String>,
}

impl From<&crate::execution::CompactionReport> for ReceiptCompaction {
    fn from(report: &crate::execution::CompactionReport) -> Self {
        Self {
            outcome: match report.outcome {
                crate::execution::CompactionOutcome::Summarized => "summarized",
                crate::execution::CompactionOutcome::Fallback => "fallback",
                crate::execution::CompactionOutcome::Nothing => "nothing",
            }
            .into(),
            manual: report.manual,
            spill_key: report.spill_key.clone(),
            messages: report.messages as u64,
            untrusted: report.untrusted,
            model_id: report.model_id.clone(),
            input_tokens: report.input_tokens,
            output_tokens: report.output_tokens,
            prompt_digest: report.prompt_digest.clone(),
            summary_digest: report.summary_digest.clone(),
            audit_key: report.audit_key.clone(),
            fallback_reason: report.fallback_reason.as_deref().map(scrub_reason),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    algorithm: String,
    key_id: String,
    public_key_hex: String,
    receipt: Value,
    signature_hex: String,
}

/// A public key the caller trusts to sign receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedReceiptKey {
    key_id: String,
    public_key: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyFile {
    format: String,
    algorithm: String,
    key_id: String,
    public_key_hex: String,
}

impl TrustedReceiptKey {
    /// Trust a raw 32-byte Ed25519 public key. The key id is derived from it.
    pub fn from_public_key(public_key: &[u8]) -> Result<Self, ReceiptError> {
        if public_key.len() != 32 {
            return Err(ReceiptError::Key(
                "an Ed25519 public key is 32 bytes".into(),
            ));
        }
        Ok(Self {
            key_id: key_id_for(public_key),
            public_key: public_key.to_vec(),
        })
    }

    /// Parse the JSON public-key file written by [`Self::to_json`].
    pub fn from_json(bytes: &[u8]) -> Result<Self, ReceiptError> {
        let file: PublicKeyFile = serde_json::from_slice(bytes)
            .map_err(|error| ReceiptError::Key(format!("public key file: {error}")))?;
        if file.format != RECEIPT_PUBLIC_KEY_FORMAT {
            return Err(ReceiptError::Key(format!(
                "unsupported public key format {:?}",
                file.format
            )));
        }
        if file.algorithm != RECEIPT_SIGNATURE_ALGORITHM {
            return Err(ReceiptError::UnsupportedAlgorithm(file.algorithm));
        }
        let public_key = lower_hex_decode(&file.public_key_hex)
            .ok_or_else(|| ReceiptError::Key("public key is not lowercase hex".into()))?;
        let key = Self::from_public_key(&public_key)?;
        if key.key_id != file.key_id {
            return Err(ReceiptError::Key(
                "public key file key id does not match its public key".into(),
            ));
        }
        Ok(key)
    }

    /// Serialise as the JSON public-key file (canonical form plus a newline).
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = canonical_json(&serde_json::json!({
            "format": RECEIPT_PUBLIC_KEY_FORMAT,
            "algorithm": RECEIPT_SIGNATURE_ALGORITHM,
            "key_id": self.key_id,
            "public_key_hex": hex_encode(&self.public_key),
        }))
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Key id: the lowercase hex SHA-256 of the public key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The raw public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

/// A key recorded as having signed receipts in this database. Rotating the
/// key (a new `[receipts] signing_key_path`, or a new external backend) adds
/// a record; old records stay so receipts signed before the rotation still
/// verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptKeyRecord {
    /// The public key and its id.
    pub key: TrustedReceiptKey,
    /// Where the key was held (`file`, `data_dir`, `memory`, or an external
    /// backend's description).
    pub source: String,
    /// When the kernel first signed with this key (RFC 3339).
    pub first_active_at: String,
    /// When a kernel last started signing with this key (RFC 3339).
    pub last_active_at: String,
}

/// A receipt whose canonical form and signature were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    /// The signed body.
    pub receipt: RunReceipt,
    /// Id of the key that signed it.
    pub key_id: String,
    /// `sha256:<hex>` of the canonical signed envelope; the value the next
    /// receipt in the chain carries as `previous_receipt_hash`.
    pub receipt_hash: String,
}

/// A receipt as signed: canonical envelope bytes plus their hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReceipt {
    /// The body that was signed.
    pub receipt: RunReceipt,
    /// Canonical envelope bytes — the exported file content.
    pub bytes: Vec<u8>,
    /// `sha256:<hex>` of `bytes`.
    pub receipt_hash: String,
}

/// Where a receipt signature is made.
///
/// The kernel signs with a local Ed25519 key by default (a file in the data
/// directory, or a file mounted from a secret store with
/// `[receipts] signing_key_path`). An embedder that keeps the private key in
/// an external key-management service implements this trait and installs it
/// with [`AgentKernelImpl::set_receipt_signer`](crate::AgentKernelImpl::set_receipt_signer):
/// the private key then never enters the process.
///
/// Requirements on an implementation:
///
/// - the key is Ed25519; [`public_key`](Self::public_key) returns the raw
///   32-byte public key, and [`sign`](Self::sign) returns the raw 64-byte
///   signature of exactly the bytes given (the message is already
///   domain-separated and must not be hashed or wrapped again);
/// - `sign` is called on the turn's path while a receipt is written, so it
///   should answer within a few hundred milliseconds; an error is counted as
///   a receipt write failure and the turn result is still returned;
/// - the backend never returns key material other than the public key.
///
/// [`ReceiptSigner::from_backend`] checks one signature against the public
/// key before the backend is used, so a misconfigured service fails at
/// start-up instead of producing receipts nobody can verify.
pub trait ReceiptKeyBackend: Send + Sync {
    /// The raw 32-byte Ed25519 public key.
    fn public_key(&self) -> Vec<u8>;
    /// The raw 64-byte Ed25519 signature of `message`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ReceiptError>;
    /// A short, non-secret description of where the key lives, recorded in
    /// the key history (for example `file`, `data_dir` or `kms:<key name>`).
    fn source(&self) -> String;
}

/// An Ed25519 key held in this process.
struct LocalEd25519Key {
    key_pair: signature::Ed25519KeyPair,
    source: String,
}

impl ReceiptKeyBackend for LocalEd25519Key {
    fn public_key(&self) -> Vec<u8> {
        self.key_pair.public_key().as_ref().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ReceiptError> {
        Ok(self.key_pair.sign(message).as_ref().to_vec())
    }

    fn source(&self) -> String {
        self.source.clone()
    }
}

/// The installation's Ed25519 receipt-signing identity. Secret key bytes are
/// never serialised by this type.
pub struct ReceiptSigner {
    key_id: String,
    public_key: Vec<u8>,
    backend: Arc<dyn ReceiptKeyBackend>,
}

impl std::fmt::Debug for ReceiptSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReceiptSigner")
            .field("key_id", &self.key_id)
            .field("source", &self.backend.source())
            .finish_non_exhaustive()
    }
}

impl ReceiptSigner {
    /// Import an Ed25519 PKCS#8 document.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, ReceiptError> {
        Self::from_pkcs8_with_source(pkcs8, "memory")
    }

    fn from_pkcs8_with_source(pkcs8: &[u8], source: &str) -> Result<Self, ReceiptError> {
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| ReceiptError::Key("signing key is not valid Ed25519 PKCS#8".into()))?;
        let public_key = key_pair.public_key().as_ref().to_vec();
        Ok(Self {
            key_id: key_id_for(&public_key),
            public_key,
            backend: Arc::new(LocalEd25519Key {
                key_pair,
                source: source.to_string(),
            }),
        })
    }

    /// Use an external signing backend (see [`ReceiptKeyBackend`]). One
    /// probe signature is made and checked against the backend's public key;
    /// a backend whose signatures do not verify is refused.
    pub fn from_backend(backend: Arc<dyn ReceiptKeyBackend>) -> Result<Self, ReceiptError> {
        let public_key = backend.public_key();
        let trusted = TrustedReceiptKey::from_public_key(&public_key)?;
        let probe = signing_message(
            b"Starlings receipt key probe v1\0",
            trusted.key_id(),
            b"probe",
        );
        let signature = backend.sign(&probe)?;
        signature::UnparsedPublicKey::new(&signature::ED25519, &public_key)
            .verify(&probe, &signature)
            .map_err(|_| {
                ReceiptError::Key(format!(
                    "receipt signing backend {} returned a signature its public key does not verify",
                    backend.source()
                ))
            })?;
        Ok(Self {
            key_id: trusted.key_id,
            public_key,
            backend,
        })
    }

    /// Generate a key and return the signer with its secret PKCS#8 bytes.
    pub fn generate() -> Result<(Self, Vec<u8>), ReceiptError> {
        let pkcs8 = Self::generate_pkcs8()?;
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    /// A new Ed25519 PKCS#8 document, for `starlingsctl receipt keygen`.
    pub fn generate_pkcs8() -> Result<Vec<u8>, ReceiptError> {
        signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .map(|pkcs8| pkcs8.as_ref().to_vec())
            .map_err(|_| ReceiptError::Key("Ed25519 key generation failed".into()))
    }

    /// Create `path` as a new owner-only file holding `pkcs8`, in the form
    /// [`ReceiptSigner::load_from_file`] accepts: mode 0600 and no symlink
    /// followed on Unix, a protected owner-only DACL on Windows. Refuses to
    /// replace an existing file.
    pub fn write_new_key_file(path: &Path, pkcs8: &[u8]) -> Result<(), ReceiptError> {
        use std::io::Write;
        let failed = |error: std::io::Error| {
            ReceiptError::Key(format!(
                "failed to create receipt signing key {}: {error}",
                path.display()
            ))
        };
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(path)
                .map_err(failed)?
        };
        #[cfg(windows)]
        let mut file = crate::windows_private_fs::create_new_file(path).map_err(failed)?;
        #[cfg(not(any(unix, windows)))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(failed)?;
        file.write_all(pkcs8).map_err(failed)?;
        file.sync_all().map_err(failed)
    }

    /// Load the installation key from `data_dir`, creating it on first use.
    /// The key file is created owner-only and is refused when group or other
    /// users can read it.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, ReceiptError> {
        let path = data_dir.join(RECEIPT_SIGNING_KEY_FILE);
        let read = || {
            crate::storage::read_bounded_regular_file(
                &path,
                "receipt signing key",
                MAX_KEY_BYTES,
                true,
            )
            .map_err(|error| ReceiptError::Key(error.to_string()))
        };
        if path.symlink_metadata().is_ok() {
            return Self::from_pkcs8_with_source(&read()?, "data_dir");
        }
        let pkcs8 = Self::generate_pkcs8()?;
        let signer = Self::from_pkcs8_with_source(&pkcs8, "data_dir")?;
        match crate::storage::write_new_owner_only_file(&path, &pkcs8, "receipt signing key") {
            Ok(()) => Ok(signer),
            // Another process won the creation race: use its key.
            Err(_) if path.symlink_metadata().is_ok() => {
                Self::from_pkcs8_with_source(&read()?, "data_dir")
            }
            Err(error) => Err(ReceiptError::Key(error.to_string())),
        }
    }

    /// Load the signing key from an operator-provided file, typically a
    /// secret mounted read-only outside the data directory
    /// (`[receipts] signing_key_path`). The file must be an Ed25519 PKCS#8
    /// document (`starlingsctl receipt keygen` writes one), a regular file and
    /// not a symbolic link. On Unix it must not be readable or writable by
    /// other users and not writable by the group; `0400`, `0440`, `0600` and
    /// `0640` are accepted, so a secret mounted for a group works. The file is
    /// never created or changed.
    pub fn load_from_file(path: &Path) -> Result<Self, ReceiptError> {
        let pkcs8 = read_secret_key_file(path)?;
        Self::from_pkcs8_with_source(&pkcs8, "file")
    }

    /// A short description of where the key lives (`file`, `data_dir`,
    /// `memory`, or the external backend's own description).
    pub fn source(&self) -> String {
        self.backend.source()
    }

    /// Key id: the lowercase hex SHA-256 of the public key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The public half, for export and verification.
    pub fn public_key(&self) -> TrustedReceiptKey {
        TrustedReceiptKey {
            key_id: self.key_id.clone(),
            public_key: self.public_key.clone(),
        }
    }

    /// Sign an already domain-separated message with the installation key.
    pub(crate) fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, ReceiptError> {
        let signature = self.backend.sign(message)?;
        if signature.len() != 64 {
            return Err(ReceiptError::Key(format!(
                "receipt signing backend {} returned a {}-byte signature",
                self.backend.source(),
                signature.len()
            )));
        }
        Ok(signature)
    }

    /// Sign a receipt under [`RECEIPT_SIGNING_DOMAIN`].
    pub fn sign(&self, receipt: &RunReceipt) -> Result<SignedReceipt, ReceiptError> {
        self.sign_in_domain(receipt, RECEIPT_SIGNING_DOMAIN)
    }

    fn sign_in_domain(
        &self,
        receipt: &RunReceipt,
        domain: &[u8],
    ) -> Result<SignedReceipt, ReceiptError> {
        let body = serde_json::to_value(receipt)
            .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
        let canonical_body = canonical_json(&body)?;
        let message = signing_message(domain, &self.key_id, &canonical_body);
        let envelope = Envelope {
            format: RECEIPT_FORMAT.into(),
            algorithm: RECEIPT_SIGNATURE_ALGORITHM.into(),
            key_id: self.key_id.clone(),
            public_key_hex: hex_encode(&self.public_key),
            receipt: body,
            signature_hex: hex_encode(&self.sign_message(&message)?),
        };
        let bytes = canonical_json(
            &serde_json::to_value(&envelope)
                .map_err(|error| ReceiptError::Malformed(error.to_string()))?,
        )?;
        Ok(SignedReceipt {
            receipt: receipt.clone(),
            receipt_hash: receipt_hash(&bytes),
            bytes,
        })
    }
}

/// Read a mounted secret key file: a regular, non-symlink file of at most
/// [`MAX_KEY_BYTES`], not accessible to other users and not group-writable.
fn read_secret_key_file(path: &Path) -> Result<Vec<u8>, ReceiptError> {
    let key_error = |message: String| ReceiptError::Key(message);
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| {
                key_error(format!(
                    "failed to open receipt signing key {} as a regular non-symlink file: {error}",
                    path.display()
                ))
            })?;
        let metadata = file.metadata().map_err(|error| {
            key_error(format!(
                "failed to inspect receipt signing key {}: {error}",
                path.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(key_error(format!(
                "receipt signing key {} must be a regular file",
                path.display()
            )));
        }
        let mode = metadata.permissions().mode();
        if mode & 0o007 != 0 || mode & 0o020 != 0 {
            return Err(key_error(format!(
                "receipt signing key {} has mode {:o}: it must not be accessible to other users or writable by the group (use 0400 or 0440)",
                path.display(),
                mode & 0o777
            )));
        }
        if metadata.len() == 0 || metadata.len() > MAX_KEY_BYTES {
            return Err(key_error(format!(
                "receipt signing key {} must be between 1 and {MAX_KEY_BYTES} bytes",
                path.display()
            )));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_KEY_BYTES)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                key_error(format!(
                    "failed to read receipt signing key {}: {error}",
                    path.display()
                ))
            })?;
        Ok(bytes)
    }
    #[cfg(not(unix))]
    {
        crate::storage::read_bounded_regular_file(path, "receipt signing key", MAX_KEY_BYTES, true)
            .map_err(|error| key_error(error.to_string()))
    }
}

fn key_id_for(public_key: &[u8]) -> String {
    hex_encode(ring::digest::digest(&ring::digest::SHA256, public_key).as_ref())
}

fn lower_hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    hex_decode(value)
}

/// `sha256:<hex>` of a canonical signed envelope.
pub fn receipt_hash(envelope_bytes: &[u8]) -> String {
    crate::resources::opaque_identity(envelope_bytes)
}

/// The exact bytes an Ed25519 receipt signature covers: the domain, the
/// length-prefixed key id, then the canonical receipt body.
fn signing_message(domain: &[u8], key_id: &str, canonical_body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + 4 + key_id.len() + canonical_body.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(&(key_id.len() as u32).to_be_bytes());
    message.extend_from_slice(key_id.as_bytes());
    message.extend_from_slice(canonical_body);
    message
}

/// Deterministic JSON: object keys sorted by byte order, no insignificant
/// whitespace, integers only (a float is an error), strings escaped the way
/// `serde_json` escapes them. Two values that differ only in key order
/// serialise to identical bytes.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, ReceiptError> {
    let mut out = Vec::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) -> Result<(), ReceiptError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => {
            if !(number.is_u64() || number.is_i64()) {
                return Err(ReceiptError::Malformed(
                    "floating-point numbers are not allowed in a receipt".into(),
                ));
            }
            out.extend_from_slice(number.to_string().as_bytes());
        }
        Value::String(text) => write_string(text, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            out.push(b'{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(key, out)?;
                out.push(b':');
                write_canonical(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(text: &str, out: &mut Vec<u8>) -> Result<(), ReceiptError> {
    let encoded =
        serde_json::to_string(text).map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    out.extend_from_slice(encoded.as_bytes());
    Ok(())
}

/// Verify one exported receipt against a set of trusted public keys.
///
/// Pure and offline: it needs only the file bytes and the keys. The bytes
/// must be the canonical envelope (one trailing newline is accepted), the
/// envelope's key id must name a trusted key whose public key matches the
/// embedded one, and the Ed25519 signature must verify under
/// [`RECEIPT_SIGNING_DOMAIN`]. There is no fallback domain or format.
pub fn verify_receipt(
    bytes: &[u8],
    trusted_keys: &[TrustedReceiptKey],
) -> Result<VerifiedReceipt, ReceiptError> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(ReceiptError::Malformed("receipt is too large".into()));
    }
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    if canonical_json(&value)? != bytes {
        return Err(ReceiptError::NotCanonical);
    }
    let envelope: Envelope = serde_json::from_value(value)
        .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    if envelope.format != RECEIPT_FORMAT {
        return Err(ReceiptError::UnsupportedFormat(envelope.format));
    }
    if envelope.algorithm != RECEIPT_SIGNATURE_ALGORITHM {
        return Err(ReceiptError::UnsupportedAlgorithm(envelope.algorithm));
    }
    let trusted = trusted_keys
        .iter()
        .find(|key| key.key_id == envelope.key_id)
        .ok_or_else(|| ReceiptError::UntrustedKey(envelope.key_id.clone()))?;
    if lower_hex_decode(&envelope.public_key_hex).as_deref() != Some(trusted.public_key.as_slice())
        || key_id_for(&trusted.public_key) != trusted.key_id
    {
        return Err(ReceiptError::KeyMismatch);
    }
    let signature_bytes = lower_hex_decode(&envelope.signature_hex)
        .ok_or_else(|| ReceiptError::Malformed("signature is not lowercase hex".into()))?;
    let canonical_body = canonical_json(&envelope.receipt)?;
    let message = signing_message(RECEIPT_SIGNING_DOMAIN, &envelope.key_id, &canonical_body);
    signature::UnparsedPublicKey::new(&signature::ED25519, &trusted.public_key)
        .verify(&message, &signature_bytes)
        .map_err(|_| ReceiptError::BadSignature)?;
    // Only a body whose signature verified is interpreted.
    let schema_version = envelope
        .receipt
        .get("schema_version")
        .and_then(Value::as_u64)
        .and_then(|version| u32::try_from(version).ok())
        .ok_or_else(|| ReceiptError::Malformed("receipt has no schema version".into()))?;
    if schema_version != RECEIPT_SCHEMA_VERSION {
        return Err(ReceiptError::UnsupportedSchemaVersion(schema_version));
    }
    let receipt: RunReceipt = serde_json::from_value(envelope.receipt)
        .map_err(|error| ReceiptError::Malformed(error.to_string()))?;
    Ok(VerifiedReceipt {
        receipt,
        key_id: envelope.key_id,
        receipt_hash: receipt_hash(bytes),
    })
}

/// Verify an ordered run of one agent's receipts and the links between them.
///
/// Every receipt must verify on its own, belong to the same agent, carry the
/// sequence number that follows its predecessor, and name its predecessor's
/// hash as `previous_receipt_hash`. A receipt removed from the middle, or two
/// swapped, breaks a link. With `require_genesis` the first receipt must be
/// the start of the chain (sequence 1, no previous hash), which also detects
/// receipts removed from the front. Truncation at the end is only detectable
/// against a later receipt or an external record of the latest hash.
pub fn verify_receipt_chain(
    receipts: &[&[u8]],
    trusted_keys: &[TrustedReceiptKey],
    require_genesis: bool,
) -> Result<Vec<VerifiedReceipt>, ReceiptError> {
    let mut verified: Vec<VerifiedReceipt> = Vec::with_capacity(receipts.len());
    for (index, bytes) in receipts.iter().enumerate() {
        let current = verify_receipt(bytes, trusted_keys)?;
        let broken = |reason: String| ReceiptError::ChainBroken { index, reason };
        match verified.last() {
            None => {
                if require_genesis
                    && (current.receipt.sequence != 1
                        || current.receipt.previous_receipt_hash.is_some())
                {
                    return Err(broken(format!(
                        "expected the first receipt of the chain, found sequence {}",
                        current.receipt.sequence
                    )));
                }
                if (current.receipt.sequence == 1)
                    != current.receipt.previous_receipt_hash.is_none()
                {
                    return Err(broken(
                        "sequence and previous hash disagree about the chain start".into(),
                    ));
                }
            }
            Some(previous) => {
                if current.receipt.agent.id != previous.receipt.agent.id {
                    return Err(broken("receipt belongs to a different agent".into()));
                }
                if previous.receipt.sequence.checked_add(1) != Some(current.receipt.sequence) {
                    return Err(broken(format!(
                        "expected sequence {}, found {}",
                        previous.receipt.sequence.saturating_add(1),
                        current.receipt.sequence
                    )));
                }
                if current.receipt.previous_receipt_hash.as_deref()
                    != Some(previous.receipt_hash.as_str())
                {
                    return Err(broken(
                        "previous receipt hash does not match the preceding receipt".into(),
                    ));
                }
            }
        }
        verified.push(current);
    }
    Ok(verified)
}

/// A short human-readable account of a receipt: who ran, which tools, what
/// was denied, how it ended.
pub fn summarize_receipt(receipt: &RunReceipt) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "receipt   {}", receipt.receipt_id);
    let _ = writeln!(
        out,
        "agent     {} ({}) profile={} tenant={}",
        receipt.agent.name,
        receipt.agent.id,
        receipt.agent.permission_profile,
        receipt.tenant_id.as_deref().unwrap_or("-"),
    );
    if let Some(parent) = &receipt.agent.parent_agent_id {
        let _ = writeln!(
            out,
            "parent    agent {parent} receipt {}",
            receipt.parent_receipt_id.as_deref().unwrap_or("-")
        );
    }
    let _ = writeln!(
        out,
        "model     {}/{} tier={}",
        receipt.provider_id,
        receipt.model_id,
        receipt.tool_call_tier.as_deref().unwrap_or("-"),
    );
    let _ = writeln!(
        out,
        "window    {} -> {}",
        receipt.started_at, receipt.ended_at
    );
    let _ = writeln!(out, "policy    {}", receipt.policy_version);
    let denied: Vec<&ReceiptToolCall> = receipt
        .tool_calls
        .iter()
        .filter(|call| call.decision != "allowed")
        .collect();
    let _ = writeln!(
        out,
        "tools     {} call(s), {} not allowed",
        receipt.tool_calls.len(),
        denied.len()
    );
    for call in &receipt.tool_calls {
        let _ = writeln!(
            out,
            "  {:<13} {} ({} ms){}{}",
            call.decision,
            call.name,
            call.duration_ms,
            call.approval_used
                .as_deref()
                .map(|policy| match &call.approval_source {
                    Some(source) => format!(" approval={policy} from {source}"),
                    None => format!(" approval={policy}"),
                })
                .unwrap_or_default(),
            call.reason
                .as_deref()
                .map(|reason| format!(" — {reason}"))
                .unwrap_or_default(),
        );
    }
    let _ = writeln!(
        out,
        "usage     {} in / {} out tokens, {} request(s), {} malformed call(s), ${}.{:06}",
        receipt.usage.input_tokens,
        receipt.usage.output_tokens,
        receipt.usage.llm_requests,
        receipt.usage.malformed_tool_calls,
        receipt.usage.estimated_cost_micro_usd / 1_000_000,
        receipt.usage.estimated_cost_micro_usd % 1_000_000,
    );
    let _ = writeln!(
        out,
        "ended     {}{}{}",
        receipt.stop.reason,
        match receipt.stop.summary_produced {
            Some(true) => " (model summary)",
            Some(false) => " (fixed text)",
            None => "",
        },
        receipt
            .stop
            .detail
            .as_deref()
            .map(|detail| format!(": {detail}"))
            .unwrap_or_default(),
    );
    let _ = writeln!(
        out,
        "chain     #{} previous={}",
        receipt.sequence,
        receipt.previous_receipt_hash.as_deref().unwrap_or("-")
    );
    out
}

/// Start of `text` with likely secrets masked: at most
/// 200 characters, with long mixed letter/digit tokens and the values that
/// follow credential-like keys replaced by `[REDACTED]`. Best effort — the
/// default, digest-only receipt is the only mode that carries no content.
pub fn redacted_preview(text: &str) -> String {
    const MARKERS: [&str; 7] = [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
    ];
    let is_token_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '.');
    let mut out = String::new();
    let mut redact_next = false;
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String, redact_next: &mut bool| {
        if word.is_empty() {
            return;
        }
        let lower = word.to_ascii_lowercase();
        let looks_secret = word.len() >= 20
            && word.chars().any(|c| c.is_ascii_digit())
            && word.chars().any(|c| c.is_ascii_alphabetic());
        if *redact_next || looks_secret {
            out.push_str("[REDACTED]");
            *redact_next = false;
        } else {
            out.push_str(word);
            *redact_next = MARKERS.iter().any(|marker| lower.contains(marker))
                || lower == "bearer"
                || lower == "basic";
        }
        word.clear();
    };
    for c in text.chars().take(4 * CONTENT_PREVIEW_CHARS) {
        if is_token_char(c) {
            word.push(c);
        } else {
            flush(&mut word, &mut out, &mut redact_next);
            out.push(c);
        }
    }
    flush(&mut word, &mut out, &mut redact_next);
    out.chars().take(CONTENT_PREVIEW_CHARS).collect()
}

/// A gate reason safe to record. A MAC denial names the raw path, URL or
/// command it refused; that target is replaced by the same opaque
/// `sha256:<hex>` identity the gate's audit sink receives. Malformed-argument
/// reasons keep only the parser's error class, which never quotes input.
fn scrub_reason(reason: &str) -> String {
    const MAC_PREFIX: &str = "MAC policy denies ";
    const MAC_SUFFIX: &str = " (EACCES)";
    if let Some(rest) = reason.strip_prefix(MAC_PREFIX) {
        if let Some((action, resource)) = rest
            .strip_suffix(MAC_SUFFIX)
            .and_then(|rest| rest.split_once(" on "))
        {
            return format!(
                "{MAC_PREFIX}{action} on {}{MAC_SUFFIX}",
                crate::resources::opaque_identity(resource.as_bytes())
            );
        }
    }
    truncate_detail(reason)
}

fn truncate_detail(text: &str) -> String {
    text.chars().take(MAX_DETAIL_CHARS).collect()
}

fn timestamp(time: chrono::DateTime<chrono::Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

// ─── Storage records ─────────────────────────────────────────────────────────

/// Index row of a stored receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptListEntry {
    /// Receipt id.
    pub receipt_id: String,
    /// Agent the run belongs to.
    pub agent_id: String,
    /// Request id of the turn.
    pub request_id: String,
    /// Position in the agent's chain.
    pub sequence: u64,
    /// Start of the run.
    pub started_at: String,
    /// End of the run.
    pub ended_at: String,
    /// Stop reason.
    pub stop_reason: String,
    /// Id of the signing key.
    pub key_id: String,
    /// `sha256:<hex>` of the signed envelope.
    pub receipt_hash: String,
}

/// Time window for [`AgentKernelImpl::list_receipts`](crate::AgentKernelImpl::list_receipts).
/// Bounds compare against the end of the run; both are inclusive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptRange {
    /// Earliest end time.
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    /// Latest end time.
    pub until: Option<chrono::DateTime<chrono::Utc>>,
    /// Maximum rows (oldest first); `None` uses the store's bound of 1000.
    pub limit: Option<u32>,
}

// ─── Turn tap ────────────────────────────────────────────────────────────────

#[derive(Default)]
struct TapState {
    tool_calls: Vec<ReceiptToolCall>,
    tool_content: Vec<ReceiptToolContent>,
    /// Net file changes of the turn, by path.
    files_changed: std::collections::BTreeMap<String, ReceiptFileChange>,
    pending_arguments: Option<String>,
    stop: Option<TurnStop>,
    tool_call_tier: Option<crate::connector::ToolCallTier>,
    provider_id: Option<String>,
    model_id: Option<String>,
    compactions: Vec<ReceiptCompaction>,
    hooks: Vec<ReceiptHookRun>,
}

/// The kernel's internal event tap for one turn. It observes the executor
/// without changing what callers see, collecting the evidence a receipt needs
/// and driving the turn's trace spans.
pub(crate) struct TurnTap {
    state: Mutex<TapState>,
    tool_registry: Arc<crate::tools::ToolRegistry>,
    spans: Option<TurnSpans>,
    include_content: bool,
    dry_run: bool,
}

impl TurnTap {
    fn lock(&self) -> std::sync::MutexGuard<'_, TapState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl TurnObserver for TurnTap {
    fn on_event(&self, event: &StreamEvent) {
        match event {
            StreamEvent::ToolCallStarted {
                name, arguments, ..
            } => {
                if self.include_content {
                    self.lock().pending_arguments = Some(arguments.clone());
                }
                if let Some(spans) = &self.spans {
                    spans.tool_started(name, arguments);
                }
            }
            StreamEvent::ToolCallResult {
                name,
                result,
                receipt,
            } => {
                let security = self.tool_registry.security(name);
                let (decision, reason) = match &receipt.decision {
                    ToolGateDecision::Allowed => ("allowed", None),
                    ToolGateDecision::Denied { reason } => ("denied", Some(scrub_reason(reason))),
                    ToolGateDecision::NotEvaluated { reason } => {
                        ("not_evaluated", Some(scrub_reason(reason)))
                    }
                };
                let required_capabilities: Vec<String> = security
                    .as_ref()
                    .map(|security| {
                        security
                            .required_capabilities
                            .iter()
                            .map(|bit| crate::syscall_gate::capability_name(*bit))
                            .collect()
                    })
                    .unwrap_or_default();
                let approval_used =
                    security
                        .as_ref()
                        .filter(|_| receipt.executed)
                        .and_then(|security| match (decision, security.approval_policy) {
                            ("allowed", crate::tools::ApprovalPolicy::User) => {
                                Some("user".to_string())
                            }
                            ("allowed", crate::tools::ApprovalPolicy::Administrator) => {
                                Some("administrator".to_string())
                            }
                            _ => None,
                        });
                // Browser results lead with the kernel's action class.
                let browser_action_class = crate::browser::action_class_of_result(result);
                let approval_used = approval_used.or_else(|| {
                    (decision == "allowed"
                        && receipt.executed
                        && browser_action_class
                            .and_then(crate::browser::ActionClass::from_label)
                            .is_some_and(crate::browser::ActionClass::is_consequential))
                    .then(|| "user".to_string())
                });
                if let Some(spans) = &self.spans {
                    spans.tool_finished(ToolSpanData {
                        call_id: &receipt.call_id,
                        decision,
                        reason: reason.as_deref(),
                        required_capabilities: &required_capabilities,
                        approval_used: approval_used.as_deref(),
                        result_preview: result,
                        browser_action_class,
                    });
                }
                let mut state = self.lock();
                if self.include_content {
                    let arguments = state.pending_arguments.take().unwrap_or_default();
                    state.tool_content.push(ReceiptToolContent {
                        arguments_preview: redacted_preview(&arguments),
                        result_preview: redacted_preview(result),
                    });
                }
                state.tool_calls.push(ReceiptToolCall {
                    name: name.clone(),
                    call_id: receipt.call_id.clone(),
                    arguments_digest: receipt.arguments_digest.clone(),
                    result_digest: receipt.result_digest.clone(),
                    decision: decision.to_string(),
                    reason,
                    duration_ms: receipt.duration_ms,
                    required_capabilities,
                    approval_used,
                    executed: receipt.executed,
                    approval_source: receipt.approval_source.clone(),
                    hooks: receipt.hooks.iter().map(ReceiptHookRun::from).collect(),
                });
                for change in &receipt.files_changed {
                    state
                        .files_changed
                        .entry(change.path.clone())
                        .and_modify(|entry| entry.after_digest = change.after_digest.clone())
                        .or_insert_with(|| ReceiptFileChange {
                            path: change.path.clone(),
                            before_digest: change.before_digest.clone(),
                            after_digest: change.after_digest.clone(),
                        });
                }
            }
            StreamEvent::ContextCompacted(report) => {
                self.lock()
                    .compactions
                    .push(ReceiptCompaction::from(report));
            }
            StreamEvent::Paused { .. } => self.lock().stop = Some(TurnStop::Paused),
            _ => {}
        }
    }

    fn on_provider_call_started(&self, model_id: &str) {
        if let Some(spans) = &self.spans {
            spans.chat_started(model_id);
        }
    }

    fn on_provider_call_finished(&self, call: &ProviderCallObservation<'_>) {
        if let Some(spans) = &self.spans {
            spans.chat_finished(call);
        }
        let mut state = self.lock();
        if call.tool_tier.is_some() {
            state.tool_call_tier = call.tool_tier;
        }
        if call.error.is_none() {
            state.provider_id = Some(call.provider_id.to_string());
            state.model_id = Some(call.model_id.to_string());
        }
    }

    fn on_hook_run(&self, run: &crate::hooks::HookRun) {
        self.lock().hooks.push(ReceiptHookRun::from(run));
    }

    fn on_stop(&self, stop: TurnStop) {
        self.lock().stop = Some(stop);
    }
}

/// Parent-turn link published while a turn is running, so a cloned child's
/// turn can name the delegating run.
#[derive(Clone)]
pub(crate) struct ActiveTurnLink {
    receipt_id: String,
    span: Option<TurnSpanLink>,
}

/// Kernel-owned state of the receipt and span layer.
pub(crate) struct TurnAuditState {
    signer: OnceLock<Result<Arc<ReceiptSigner>, ReceiptError>>,
    /// Receipts that could not be signed or stored. The turn result is still
    /// returned; this counter is exported as
    /// `starlings_receipt_write_failures_total`.
    pub(crate) write_failures: AtomicU64,
    include_content: AtomicBool,
    tracepoints: RwLock<Arc<Tracepoints>>,
    active: dashmap::DashMap<AgentId, ActiveTurnLink>,
}

impl Default for TurnAuditState {
    fn default() -> Self {
        Self {
            signer: OnceLock::new(),
            write_failures: AtomicU64::new(0),
            include_content: AtomicBool::new(false),
            tracepoints: RwLock::new(Arc::new(Tracepoints::disabled())),
            active: dashmap::DashMap::new(),
        }
    }
}

impl TurnAuditState {
    /// Apply the receipt and span sections of the configuration.
    pub(crate) fn configure(&self, config: &crate::config::Config) {
        self.include_content
            .store(config.receipts.include_content, Ordering::Relaxed);
        self.set_tracepoints(Tracepoints::from_config(&config.otel));
    }

    pub(crate) fn set_include_content(&self, include: bool) {
        self.include_content.store(include, Ordering::Relaxed);
    }

    pub(crate) fn set_tracepoints(&self, tracepoints: Tracepoints) {
        let previous = std::mem::replace(
            &mut *self
                .tracepoints
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Arc::new(tracepoints),
        );
        previous.shutdown();
    }

    /// Flush queued spans and stop the exporter. Export blocks, so it runs
    /// off the async runtime; later turns produce no spans.
    pub(crate) async fn shutdown(&self) {
        let tracepoints = self.tracepoints();
        let _ = tokio::task::spawn_blocking(move || tracepoints.shutdown()).await;
    }

    pub(crate) fn tracepoints(&self) -> Arc<Tracepoints> {
        Arc::clone(
            &self
                .tracepoints
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// One turn's audit context: created before the executor runs, finished with
/// the turn's result. Dropping it unfinished (the request future was dropped)
/// still writes a `cancelled` receipt.
pub(crate) struct TurnAudit<'a> {
    kernel: &'a crate::AgentKernelImpl,
    agent_id: AgentId,
    tap: Arc<TurnTap>,
    started_at: chrono::DateTime<chrono::Utc>,
    receipt_id: String,
    request_id: String,
    tenant_id: Option<String>,
    agent: ReceiptAgent,
    parent_receipt_id: Option<String>,
    provider_id: String,
    model_id: String,
    policy_version: String,
    user_message_preview: Option<String>,
    finished: bool,
}

enum TurnOutcome<'a> {
    Completed(&'a AgentOutput),
    Failed(&'a KernelError),
    Dropped,
}

impl<'a> TurnAudit<'a> {
    /// The observer to install on the executor for this turn.
    pub(crate) fn observer(&self) -> Arc<dyn TurnObserver> {
        Arc::clone(&self.tap) as Arc<dyn TurnObserver>
    }

    /// Sign and store the receipt and close the turn's spans.
    pub(crate) fn finish(mut self, result: &Result<AgentOutput, KernelError>) {
        let outcome = match result {
            Ok(output) => TurnOutcome::Completed(output),
            Err(error) => TurnOutcome::Failed(error),
        };
        self.write(outcome);
    }

    /// Finish the audit of a resumed checkpoint. A turn that paused again is
    /// recorded with the usage accumulated so far.
    pub(crate) fn finish_resumed(
        mut self,
        result: &Result<crate::execution::TurnResult, KernelError>,
        provider_id: &str,
        model_id: &str,
    ) {
        match result {
            Ok(crate::execution::TurnResult::Completed(output)) => {
                self.write(TurnOutcome::Completed(output));
            }
            Ok(crate::execution::TurnResult::Paused(checkpoint)) => {
                let output = AgentOutput {
                    content: String::new(),
                    truncated: false,
                    tool_calls_made: checkpoint.tool_calls_made,
                    tokens_used: checkpoint.tokens_used,
                    provider_id: provider_id.to_string(),
                    model_id: model_id.to_string(),
                    estimated_cost_usd: checkpoint.usage.charged_cost_micros as f64 / 1_000_000.0,
                    usage: checkpoint.usage,
                };
                self.write(TurnOutcome::Completed(&output));
            }
            Err(error) => self.write(TurnOutcome::Failed(error)),
        }
    }

    fn write(&mut self, outcome: TurnOutcome<'_>) {
        if std::mem::replace(&mut self.finished, true) {
            return;
        }
        let kernel = self.kernel;
        kernel.turn_audit.active.remove(&self.agent_id);
        let compactions = std::mem::take(&mut self.tap.lock().compactions);
        let hooks;
        let (tool_calls, tool_content, files_changed, observed_stop, tier, provider_id, model_id) = {
            let mut state = self.tap.lock();
            hooks = std::mem::take(&mut state.hooks);
            (
                std::mem::take(&mut state.tool_calls),
                std::mem::take(&mut state.tool_content),
                std::mem::take(&mut state.files_changed),
                state.stop,
                state.tool_call_tier,
                state.provider_id.take(),
                state.model_id.take(),
            )
        };
        let (stop, output) = match (&outcome, observed_stop) {
            (TurnOutcome::Completed(output), Some(TurnStop::Paused)) => (
                ReceiptStop {
                    reason: "paused".into(),
                    summary_produced: None,
                    detail: None,
                },
                Some(*output),
            ),
            (TurnOutcome::Completed(output), observed) => {
                let (reason, summary_produced) = match observed {
                    Some(TurnStop::Budget { budget, summarized }) => (
                        match budget {
                            TurnBudget::Steps => "step_budget",
                            TurnBudget::ToolCalls => "tool_call_budget",
                            TurnBudget::WallTime => "wall_time_budget",
                            TurnBudget::Cost => "cost_budget",
                        },
                        (budget != TurnBudget::Cost).then_some(summarized),
                    ),
                    _ => ("final_answer", None),
                };
                (
                    ReceiptStop {
                        reason: reason.into(),
                        summary_produced,
                        detail: None,
                    },
                    Some(*output),
                )
            }
            (TurnOutcome::Failed(error), observed) => (
                ReceiptStop {
                    reason: if observed == Some(TurnStop::Paused) {
                        "cancelled"
                    } else {
                        "error"
                    }
                    .into(),
                    summary_produced: None,
                    detail: Some(truncate_detail(&error.to_string())),
                },
                None,
            ),
            (TurnOutcome::Dropped, _) => (
                ReceiptStop {
                    reason: "cancelled".into(),
                    summary_produced: None,
                    detail: Some("the request was dropped before the turn finished".into()),
                },
                None,
            ),
        };
        let usage = output
            .map(|output| ReceiptUsage {
                input_tokens: u64::from(output.usage.input_tokens),
                output_tokens: u64::from(output.usage.output_tokens),
                cached_tokens: u64::from(output.usage.cached_tokens),
                cache_write_tokens: u64::from(output.usage.cache_write_tokens),
                total_tokens: u64::from(output.tokens_used),
                llm_requests: u64::from(output.usage.llm_requests),
                retries: u64::from(output.usage.retries),
                tool_calls: output.tool_calls_made as u64,
                malformed_tool_calls: u64::from(output.usage.malformed_tool_calls),
                estimated_cost_micro_usd: output.usage.charged_cost_micros,
            })
            .unwrap_or_else(|| ReceiptUsage {
                tool_calls: tool_calls
                    .iter()
                    .filter(|call| call.decision != "not_evaluated")
                    .count() as u64,
                malformed_tool_calls: tool_calls
                    .iter()
                    .filter(|call| call.decision == "not_evaluated")
                    .count() as u64,
                ..ReceiptUsage::default()
            });
        let content = self
            .user_message_preview
            .take()
            .map(|user_message_preview| ReceiptContent {
                user_message_preview,
                output_preview: output.map(|output| redacted_preview(&output.content)),
                tool_calls: tool_content,
            });
        let mut receipt = RunReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION,
            receipt_id: self.receipt_id.clone(),
            request_id: self.request_id.clone(),
            tenant_id: self.tenant_id.clone(),
            principal: None,
            agent: self.agent.clone(),
            parent_receipt_id: self.parent_receipt_id.clone(),
            provider_id: output
                .map(|output| output.provider_id.clone())
                .or(provider_id)
                .unwrap_or_else(|| self.provider_id.clone()),
            model_id: output
                .map(|output| output.model_id.clone())
                .or(model_id)
                .unwrap_or_else(|| self.model_id.clone()),
            tool_call_tier: tier.and_then(|tier| {
                serde_json::to_value(tier)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
            }),
            started_at: timestamp(self.started_at),
            ended_at: timestamp(chrono::Utc::now()),
            tool_calls,
            policy_version: self.policy_version.clone(),
            stop,
            usage,
            files_changed: files_changed.into_values().collect(),
            mode: if self.tap.dry_run {
                RECEIPT_MODE_DRY_RUN
            } else {
                RECEIPT_MODE_NORMAL
            }
            .to_string(),
            sequence: 0,
            previous_receipt_hash: None,
            compactions,
            content,
            hooks,
            project_instructions: kernel
                .project_instructions()
                .map(|instructions| instructions.files.clone())
                .unwrap_or_default(),
        };
        let stored = kernel.sign_and_store_receipt(self.agent_id, &mut receipt);
        if let Err(error) = &stored {
            kernel
                .turn_audit
                .write_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                target: "starlings::audit",
                agent_id = %self.agent_id,
                receipt_id = %self.receipt_id,
                %error,
                "run receipt could not be written; the turn result is unaffected"
            );
        }
        if let Some(spans) = &self.tap.spans {
            spans.finish(&receipt, stored.is_ok());
        }
    }
}

impl Drop for TurnAudit<'_> {
    fn drop(&mut self) {
        self.write(TurnOutcome::Dropped);
    }
}

impl crate::AgentKernelImpl {
    fn receipt_signer(&self) -> Result<Arc<ReceiptSigner>, ReceiptError> {
        self.turn_audit
            .signer
            .get_or_init(|| {
                let signer = match self.context_manager.database_directory() {
                    Some(directory) => ReceiptSigner::load_or_create(&directory),
                    // In-memory kernel: an ephemeral key for this process.
                    None => ReceiptSigner::generate().map(|(signer, _)| signer),
                }?;
                self.record_receipt_key(&signer);
                Ok(Arc::new(signer))
            })
            .clone()
    }

    fn record_receipt_key(&self, signer: &ReceiptSigner) {
        if let Err(error) = self
            .context_manager
            .record_receipt_signing_key(&signer.public_key(), &signer.source())
        {
            tracing::warn!(
                target: "starlings::receipts",
                key_id = signer.key_id(),
                %error,
                "could not record the receipt signing key"
            );
        }
        tracing::info!(
            target: "starlings::receipts",
            key_id = signer.key_id(),
            source = %signer.source(),
            "receipt signing key active"
        );
    }

    /// Sign receipts with `signer` from now on: a key loaded from a mounted
    /// secret ([`ReceiptSigner::load_from_file`]) or an external backend
    /// ([`ReceiptSigner::from_backend`]). Must be called before the first
    /// receipt is written; afterwards the key in use cannot change until the
    /// kernel restarts, and the call is refused. The key is recorded in the
    /// key history ([`receipt_signing_keys`](Self::receipt_signing_keys)).
    pub fn set_receipt_signer(&self, signer: ReceiptSigner) -> Result<(), ReceiptError> {
        let mut installed = false;
        let current = self.turn_audit.signer.get_or_init(|| {
            installed = true;
            self.record_receipt_key(&signer);
            Ok(Arc::new(signer))
        });
        if installed {
            return Ok(());
        }
        Err(ReceiptError::Key(match current {
            Ok(current) => format!(
                "receipts are already being signed with key {}; the signing key changes only at start-up",
                current.key_id()
            ),
            Err(error) => error.to_string(),
        }))
    }

    /// Every key recorded as having signed receipts in this database, oldest
    /// first. After a rotation the earlier keys are still listed, so receipts
    /// they signed can be verified.
    pub fn receipt_signing_keys(&self) -> Result<Vec<ReceiptKeyRecord>, ReceiptError> {
        self.context_manager
            .receipt_signing_keys()
            .map_err(|error| ReceiptError::Storage(error.to_string()))
    }

    /// The installation's receipt-signing public key and key id.
    pub fn receipt_public_key(&self) -> Result<TrustedReceiptKey, ReceiptError> {
        Ok(self.receipt_signer()?.public_key())
    }

    /// Embed redacted content previews in receipts written from now on.
    /// Off by default; see `receipts.include_content` in the configuration.
    pub fn set_receipt_include_content(&self, include: bool) {
        self.turn_audit.set_include_content(include);
    }

    /// `sha256:<hex>` naming the policy that governs `agent_id` right now: the
    /// effective MAC policy for the agent, its capability set, and the
    /// security declarations of every registered tool.
    pub async fn policy_version(&self, agent_id: AgentId) -> String {
        let gate = self.syscall_gate.policy_material(agent_id).await;
        let mut catalog: Vec<(String, crate::tools::ToolSecurity)> =
            self.tool_registry.security_catalog().into_iter().collect();
        catalog.sort_by(|left, right| left.0.cmp(&right.0));
        let material = serde_json::json!({
            "version": 1,
            "gate": gate,
            "tool_security": catalog,
        });
        crate::resources::opaque_identity(&canonical_json(&material).unwrap_or_default())
    }

    /// Start auditing one turn. Never fails: missing identity fields are left
    /// empty rather than blocking the turn.
    pub(crate) async fn begin_turn_audit(
        &self,
        agent_id: AgentId,
        request_id: Option<&str>,
        message: &str,
        provider_id: &str,
        model_id: &str,
        conversation_id: &str,
    ) -> TurnAudit<'_> {
        let started_at = chrono::Utc::now();
        let receipt_id = uuid::Uuid::new_v4().to_string();
        let request_id = request_id
            .map(str::to_string)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let config = self.agent_manager.get_agent_config(agent_id);
        let tenant_id = self.context_manager.agent_tenant(agent_id).ok().flatten();
        let parent_agent = self
            .context_manager
            .agent_clone_parent(agent_id)
            .ok()
            .flatten();
        let parent_link = parent_agent
            .and_then(|parent| self.turn_audit.active.get(&parent).map(|link| link.clone()));
        let parent_receipt_id = match (&parent_link, parent_agent) {
            (Some(link), _) => Some(link.receipt_id.clone()),
            (None, Some(parent)) => self
                .context_manager
                .last_run_receipt_link(parent)
                .ok()
                .flatten()
                .map(|link| link.receipt_id),
            (None, None) => None,
        };
        let mut capabilities = self
            .syscall_gate
            .agent_info(agent_id)
            .map(|info| info.capabilities)
            .unwrap_or_default();
        capabilities.sort();
        let agent = ReceiptAgent {
            id: agent_id.to_string(),
            name: config
                .as_ref()
                .map(|config| config.name.clone())
                .unwrap_or_default(),
            permission_profile: config
                .as_ref()
                .map(|config| config.permission_profile.clone())
                .unwrap_or_default(),
            capabilities,
            parent_agent_id: parent_agent.map(|parent| parent.to_string()),
        };
        let policy_version = self.policy_version(agent_id).await;
        let include_content = self.turn_audit.include_content.load(Ordering::Relaxed);
        let spans = self.turn_audit.tracepoints().begin_turn(
            TurnSpanMeta {
                agent_id: &agent.id,
                agent_name: &agent.name,
                provider_id,
                model_id,
                conversation_id,
                request_id: &request_id,
                receipt_id: &receipt_id,
                policy_version: &policy_version,
                parent_agent_id: agent.parent_agent_id.as_deref(),
                parent_receipt_id: parent_receipt_id.as_deref(),
                user_message: message,
            },
            parent_link.as_ref().and_then(|link| link.span.clone()),
        );
        self.turn_audit.active.insert(
            agent_id,
            ActiveTurnLink {
                receipt_id: receipt_id.clone(),
                span: spans.as_ref().map(TurnSpans::link),
            },
        );
        TurnAudit {
            kernel: self,
            agent_id,
            tap: Arc::new(TurnTap {
                state: Mutex::new(TapState::default()),
                tool_registry: Arc::clone(&self.tool_registry),
                spans,
                include_content,
                dry_run: self.dry_run(agent_id),
            }),
            started_at,
            receipt_id,
            request_id,
            tenant_id,
            agent,
            parent_receipt_id,
            provider_id: provider_id.to_string(),
            model_id: model_id.to_string(),
            policy_version,
            user_message_preview: include_content.then(|| redacted_preview(message)),
            finished: false,
        }
    }

    /// Link the receipt into the agent's chain, sign it and persist it.
    fn sign_and_store_receipt(
        &self,
        agent_id: AgentId,
        receipt: &mut RunReceipt,
    ) -> Result<SignedReceipt, ReceiptError> {
        let signer = self.receipt_signer()?;
        let storage = |error: crate::ContextError| ReceiptError::Storage(error.to_string());
        // Same-agent turns are serialised by the executor lock; the unique
        // (agent, sequence) index turns any other writer into an error and one
        // retry re-reads the chain head.
        let mut last_error = ReceiptError::NotFound;
        for _ in 0..2 {
            let previous = self
                .context_manager
                .last_run_receipt_link(agent_id)
                .map_err(storage)?;
            receipt.sequence = previous.as_ref().map_or(1, |link| link.sequence + 1);
            receipt.previous_receipt_hash = previous.map(|link| link.receipt_hash);
            let signed = signer.sign(receipt)?;
            match self
                .context_manager
                .insert_run_receipt(agent_id, signer.key_id(), &signed)
            {
                Ok(()) => return Ok(signed),
                Err(error) => last_error = storage(error),
            }
        }
        Err(last_error)
    }

    /// The most recent receipt for one of an agent's request ids, as signed
    /// canonical JSON.
    pub fn receipt_for_request(
        &self,
        agent_id: AgentId,
        request_id: &str,
    ) -> Result<Option<Vec<u8>>, ReceiptError> {
        self.context_manager
            .run_receipt_for_request(agent_id, request_id)
            .map_err(|error| ReceiptError::Storage(error.to_string()))
    }

    /// Index rows of an agent's receipts, oldest first.
    pub fn list_receipts(
        &self,
        agent_id: AgentId,
        range: &ReceiptRange,
    ) -> Result<Vec<ReceiptListEntry>, ReceiptError> {
        self.context_manager
            .list_run_receipts(agent_id, range)
            .map_err(|error| ReceiptError::Storage(error.to_string()))
    }

    /// One receipt as signed canonical JSON, ready to write to a file and
    /// verify offline with [`verify_receipt`].
    pub fn export_receipt(&self, receipt_id: &str) -> Result<Vec<u8>, ReceiptError> {
        self.context_manager
            .run_receipt_envelope(receipt_id)
            .map_err(|error| ReceiptError::Storage(error.to_string()))?
            .ok_or(ReceiptError::NotFound)
    }

    /// The agent that owns a stored receipt.
    pub fn receipt_agent(&self, receipt_id: &str) -> Result<Option<AgentId>, ReceiptError> {
        self.context_manager
            .run_receipt_agent(receipt_id)
            .map_err(|error| ReceiptError::Storage(error.to_string()))
    }

    /// Verify an agent's whole stored chain against this installation's
    /// current key and the earlier keys recorded in the key history.
    ///
    /// The history lives in the same database as the receipts, so this is a
    /// consistency check, not independent evidence: verify exported receipts
    /// against public keys published outside the deployment for that.
    pub fn verify_stored_receipt_chain(
        &self,
        agent_id: AgentId,
    ) -> Result<Vec<VerifiedReceipt>, ReceiptError> {
        let envelopes = self
            .context_manager
            .run_receipt_envelopes(agent_id)
            .map_err(|error| ReceiptError::Storage(error.to_string()))?;
        let borrowed: Vec<&[u8]> = envelopes.iter().map(Vec::as_slice).collect();
        let mut trusted = vec![self.receipt_public_key()?];
        for record in self.receipt_signing_keys()? {
            if !trusted.contains(&record.key) {
                trusted.push(record.key);
            }
        }
        verify_receipt_chain(&borrowed, &trusted, true)
    }
}

mod verification;
pub use verification::{
    verify_verification_record, SignedVerificationRecord, VerificationCheck, VerificationEvidence,
    VerificationRecord, VerifiedVerificationRecord, VERIFICATION_RECORD_FORMAT,
    VERIFICATION_RECORD_SCHEMA_VERSION, VERIFICATION_RECORD_SIGNING_DOMAIN,
};

#[cfg(test)]
#[path = "receipt_tests.rs"]
pub(crate) mod tests;
