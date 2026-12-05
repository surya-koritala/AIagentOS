//! The durable record of a thread's current turn, so a turn that waits for
//! its client survives a server restart.
//!
//! One record per thread, in the thread agent's KV data under the reserved
//! `session:` prefix (agent tools cannot write there). It holds what is
//! needed to put the turn back after a restart: its id, mode, owner, what
//! the client declared it can answer, the next sequence number, and the
//! server request it is waiting on. The item log itself is not kept: a
//! client that re-attaches after a restart sees the items produced since.
//!
//! The record is written when a turn starts, when it raises a request and
//! when the request is resolved, and removed when the turn completes.
//! Failures are logged and otherwise ignored: losing the record only loses
//! the turn across a restart, which is what happened before it existed.

use std::sync::{Arc, Weak};

use kernel::conversation::{ClientCapabilities, ServerRequest, TurnMode, TurnOwner};
use kernel::{AgentId, AgentKernelImpl};
use serde::{Deserialize, Serialize};

/// KV key of the record in the thread agent's data.
pub(crate) const TURN_RECORD_KEY: &str = "session:conversation-turn";

/// Version of [`TurnRecord`] this build writes and reads.
const TURN_RECORD_VERSION: u32 = 1;

/// A turn as it is kept across a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TurnRecord {
    pub(crate) version: u32,
    pub(crate) turn_id: String,
    pub(crate) mode: TurnMode,
    pub(crate) owner: TurnOwner,
    pub(crate) client: ClientCapabilities,
    /// Sequence number the next item gets.
    pub(crate) next_sequence: u64,
    /// The request the turn is waiting on, with the sequence number of its
    /// `server_request` item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<PendingRecord>,
}

/// A server request a turn is waiting on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingRecord {
    pub(crate) request: ServerRequest,
    pub(crate) sequence: u64,
}

/// Where one thread's record is kept.
pub(crate) struct Journal {
    kernel: Weak<AgentKernelImpl>,
    agent: AgentId,
}

impl Journal {
    pub(crate) fn new(kernel: &Arc<AgentKernelImpl>, agent: AgentId) -> Self {
        Self {
            kernel: Arc::downgrade(kernel),
            agent,
        }
    }

    pub(crate) fn write(&self, record: &TurnRecord) {
        let Some(kernel) = self.kernel.upgrade() else {
            return;
        };
        let result = serde_json::to_string(record)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                kernel
                    .context_manager
                    .kv_put(self.agent, TURN_RECORD_KEY, &text)
                    .map_err(|error| error.to_string())
            });
        if let Err(error) = result {
            tracing::warn!(agent = %self.agent, %error, "could not record a conversation turn");
        }
    }

    pub(crate) fn clear(&self) {
        if let Some(kernel) = self.kernel.upgrade() {
            clear(&kernel, self.agent);
        }
    }
}

/// The record of `agent`'s turn, if one is kept and this build can read it.
pub(crate) fn read(kernel: &AgentKernelImpl, agent: AgentId) -> Option<TurnRecord> {
    let text = kernel
        .context_manager
        .kv_get(agent, TURN_RECORD_KEY)
        .ok()
        .flatten()?;
    serde_json::from_str::<TurnRecord>(&text)
        .ok()
        .filter(|record| record.version == TURN_RECORD_VERSION)
}

/// Remove `agent`'s record.
pub(crate) fn clear(kernel: &AgentKernelImpl, agent: AgentId) {
    if let Err(error) = kernel.context_manager.kv_delete(agent, TURN_RECORD_KEY) {
        tracing::warn!(agent = %agent, %error, "could not remove a conversation turn record");
    }
}

impl TurnRecord {
    pub(crate) fn new(
        turn_id: String,
        mode: TurnMode,
        owner: TurnOwner,
        client: ClientCapabilities,
        next_sequence: u64,
        pending: Option<PendingRecord>,
    ) -> Self {
        Self {
            version: TURN_RECORD_VERSION,
            turn_id,
            mode,
            owner,
            client,
            next_sequence,
            pending,
        }
    }
}
