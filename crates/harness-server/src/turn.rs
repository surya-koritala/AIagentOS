//! One turn: its item log, its pending server request and its interrupt.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use kernel::conversation::{
    ClientCapabilities, ConversationCaller, ConversationError, ServerRequest, ServerRequestAnswer,
    ServerRequestBody, StopReason, TimeoutPolicy, TurnFrame, TurnItem, TurnMode, TurnOwner,
    TurnState, TurnStatus,
};
use kernel::tools::ApprovalPolicy;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::journal::{Journal, PendingRecord, TurnRecord};

/// How a server request ended.
#[derive(Debug)]
pub(crate) enum Resolution {
    /// The client answered; `ApprovalPolicy` is the level the answerer holds.
    Answered(ServerRequestAnswer, ApprovalPolicy),
    /// Nobody answered in time.
    TimedOut,
    /// The turn was interrupted while waiting.
    Interrupted,
}

struct Log {
    frames: VecDeque<TurnFrame>,
    next_sequence: u64,
    state: TurnState,
    stop_reason: Option<StopReason>,
}

struct Pending {
    request: ServerRequest,
    reply: Option<oneshot::Sender<(ServerRequestAnswer, ApprovalPolicy)>>,
}

/// A turn of a thread.
pub(crate) struct Turn {
    pub(crate) id: String,
    pub(crate) thread_id: String,
    pub(crate) mode: TurnMode,
    pub(crate) owner: TurnOwner,
    pub(crate) client: ClientCapabilities,
    pub(crate) interrupt: CancellationToken,
    retained: usize,
    log: Mutex<Log>,
    changed: watch::Sender<u64>,
    pending: Mutex<Option<Pending>>,
    request_counter: AtomicU64,
    /// Where the turn is recorded so it survives a restart; `None` for a
    /// turn that is not kept (tests of the turn alone).
    journal: Option<Journal>,
    /// The request a turn recovered after a restart was waiting on. The
    /// first identical request it raises again keeps that request id.
    carried: Mutex<Option<ServerRequest>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Turn {
    pub(crate) fn new(
        id: String,
        thread_id: String,
        mode: TurnMode,
        owner: TurnOwner,
        client: ClientCapabilities,
        retained: usize,
    ) -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            id,
            thread_id,
            mode,
            owner,
            client,
            interrupt: CancellationToken::new(),
            retained: retained.max(16),
            log: Mutex::new(Log {
                frames: VecDeque::new(),
                next_sequence: 0,
                state: TurnState::Running,
                stop_reason: None,
            }),
            changed,
            pending: Mutex::new(None),
            request_counter: AtomicU64::new(0),
            journal: None,
            carried: Mutex::new(None),
        }
    }

    /// Keep this turn in `journal` from now on and record it there.
    pub(crate) fn with_journal(mut self, journal: Journal) -> Self {
        self.journal = Some(journal);
        self.record(None);
        self
    }

    /// The turn described by `record`, put back after a restart: same id,
    /// mode, owner and client, numbering items from where the record left
    /// off. The request it was waiting on, if any, is carried so the turn
    /// can raise it again under the same id.
    pub(crate) fn recovered(
        record: TurnRecord,
        thread_id: String,
        retained: usize,
        journal: Journal,
    ) -> Self {
        let mut turn = Self::new(
            record.turn_id,
            thread_id,
            record.mode,
            record.owner,
            record.client,
            retained,
        );
        let next_sequence = record
            .pending
            .as_ref()
            .map_or(record.next_sequence, |pending| pending.sequence);
        lock(&turn.log).next_sequence = next_sequence;
        *lock(&turn.carried) = record.pending.map(|pending| pending.request);
        turn.journal = Some(journal);
        turn
    }

    /// Write the turn's durable record, with the request it now waits on.
    fn record(&self, pending: Option<PendingRecord>) {
        let Some(journal) = &self.journal else {
            return;
        };
        let next_sequence = lock(&self.log).next_sequence;
        journal.write(&TurnRecord::new(
            self.id.clone(),
            self.mode,
            self.owner.clone(),
            self.client,
            next_sequence,
            pending,
        ));
    }

    /// Wait until the turn is waiting for its client or has completed, at
    /// most `limit`. Used after a restart so the re-raised request is
    /// visible before clients reconnect.
    pub(crate) async fn settled(&self, limit: Duration) {
        let mut changed = self.changed.subscribe();
        let _ = tokio::time::timeout(limit, async {
            loop {
                if lock(&self.pending).is_some() || self.is_completed() {
                    return;
                }
                if changed.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
    }

    /// Append an item and return its sequence number. Items after the
    /// terminal one are dropped.
    pub(crate) fn push(&self, item: TurnItem) -> Option<u64> {
        let mut log = lock(&self.log);
        if log.state == TurnState::Completed {
            return None;
        }
        let terminal = matches!(item, TurnItem::TurnCompleted { .. });
        if let TurnItem::TurnCompleted { stop_reason, .. } = &item {
            log.state = TurnState::Completed;
            log.stop_reason = Some(*stop_reason);
        }
        let sequence = log.next_sequence;
        log.next_sequence += 1;
        log.frames.push_back(TurnFrame { sequence, item });
        // Keep the newest frames. A client that falls further behind than
        // this sees a gap in the sequence numbers; `agent_message` and
        // `turn_completed` carry the full text regardless.
        while log.frames.len() > self.retained {
            log.frames.pop_front();
        }
        let next = log.next_sequence;
        drop(log);
        if terminal {
            if let Some(journal) = &self.journal {
                journal.clear();
            }
        }
        self.changed.send_replace(next);
        Some(sequence)
    }

    fn set_state(&self, state: TurnState) {
        let mut log = lock(&self.log);
        if log.state != TurnState::Completed {
            log.state = state;
        }
    }

    pub(crate) fn is_completed(&self) -> bool {
        lock(&self.log).state == TurnState::Completed
    }

    pub(crate) fn is_running(&self) -> bool {
        lock(&self.log).state == TurnState::Running
    }

    pub(crate) fn status(&self) -> TurnStatus {
        let log = lock(&self.log);
        TurnStatus {
            turn_id: self.id.clone(),
            mode: self.mode,
            state: log.state,
            last_sequence: log.next_sequence.saturating_sub(1),
            stop_reason: log.stop_reason,
        }
    }

    pub(crate) fn pending_requests(&self) -> Vec<ServerRequest> {
        lock(&self.pending)
            .as_ref()
            .map(|pending| vec![pending.request.clone()])
            .unwrap_or_default()
    }

    /// Stream the frames after `after` (all retained ones for `None`) and
    /// then the live ones, until the terminal frame.
    pub(crate) fn subscribe(
        self: &std::sync::Arc<Self>,
        after: Option<u64>,
    ) -> mpsc::Receiver<TurnFrame> {
        let (sender, receiver) = mpsc::channel(64);
        let turn = std::sync::Arc::clone(self);
        let mut changed = self.changed.subscribe();
        tokio::spawn(async move {
            let mut next = after.map_or(0, |sequence| sequence.saturating_add(1));
            loop {
                let (batch, done) = {
                    let log = lock(&turn.log);
                    let batch: Vec<TurnFrame> = log
                        .frames
                        .iter()
                        .filter(|frame| frame.sequence >= next)
                        .cloned()
                        .collect();
                    (batch, log.state == TurnState::Completed)
                };
                for frame in batch {
                    next = frame.sequence + 1;
                    let terminal = frame.item.is_terminal();
                    if sender.send(frame).await.is_err() || terminal {
                        return;
                    }
                }
                if done {
                    return;
                }
                tokio::select! {
                    result = changed.changed() => {
                        if result.is_err() {
                            return;
                        }
                    }
                    _ = sender.closed() => return,
                }
            }
        });
        receiver
    }

    /// Raise a server request and wait for its resolution.
    pub(crate) async fn ask(
        &self,
        body: ServerRequestBody,
        timeout: Duration,
        on_timeout: TimeoutPolicy,
    ) -> Resolution {
        // A turn put back after a restart raises the request it was waiting
        // on again; if this is that request, it keeps its id so a client
        // that saw it before the restart can still answer it.
        let carried = lock(&self.carried)
            .take()
            .filter(|carried| same_request(&carried.body, &body))
            .map(|carried| carried.request_id);
        let request = ServerRequest {
            request_id: carried.unwrap_or_else(|| {
                format!(
                    "req-{}-{}",
                    self.request_counter.fetch_add(1, Ordering::Relaxed) + 1,
                    uuid::Uuid::new_v4().simple()
                )
            }),
            thread_id: self.thread_id.clone(),
            turn_id: self.id.clone(),
            created_at: now(),
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            on_timeout,
            body,
        };
        let request_id = request.request_id.clone();
        let (reply, mut answered) = oneshot::channel();
        *lock(&self.pending) = Some(Pending {
            request: request.clone(),
            reply: Some(reply),
        });
        self.set_state(TurnState::WaitingForClient);
        if let Some(sequence) = self.push(TurnItem::ServerRequest {
            request: request.clone(),
        }) {
            self.record(Some(PendingRecord { request, sequence }));
        }
        let resolution = tokio::select! {
            biased;
            answer = &mut answered => match answer {
                Ok((answer, level)) => Resolution::Answered(answer, level),
                Err(_) => Resolution::Interrupted,
            },
            _ = self.interrupt.cancelled() => Resolution::Interrupted,
            _ = tokio::time::sleep(timeout) => Resolution::TimedOut,
        };
        // An answer that claimed the request just before the timeout or the
        // interrupt wins: its sender was told it succeeded.
        let claimed = lock(&self.pending)
            .take()
            .is_some_and(|pending| pending.reply.is_none());
        let resolution = match resolution {
            Resolution::Answered(..) => resolution,
            other if claimed => match answered.await {
                Ok((answer, level)) => Resolution::Answered(answer, level),
                Err(_) => other,
            },
            other => other,
        };
        self.set_state(TurnState::Running);
        if !self.is_completed() {
            self.record(None);
        }
        self.push(TurnItem::ServerRequestResolved {
            request_id,
            resolution: match &resolution {
                Resolution::Answered(answer, _) => answer.resolution(),
                Resolution::TimedOut => "timed_out",
                Resolution::Interrupted => "cancelled",
            }
            .to_string(),
        });
        resolution
    }

    /// Check that `caller` may give `answer` to the pending request, without
    /// answering it.
    pub(crate) fn check_answer(
        &self,
        caller: &ConversationCaller,
        request_id: &str,
        answer: &ServerRequestAnswer,
    ) -> Result<(), ConversationError> {
        let pending = lock(&self.pending);
        let Some(entry) = pending
            .as_ref()
            .filter(|entry| entry.request.request_id == request_id)
        else {
            return Err(ConversationError::not_found(
                "no such pending request (it may already have been answered)",
            ));
        };
        if !answer.applies_to(&entry.request.body) {
            return Err(ConversationError::invalid(format!(
                "this answer does not apply to a {} request",
                entry.request.body.kind()
            )));
        }
        kernel::conversation::authorize_answer(&self.owner, caller, &entry.request.body, answer)
            .map(|_| ())
            .map_err(|denied| ConversationError::denied(denied.to_string()))
    }

    /// Answer the pending request. At most one answer is ever accepted for a
    /// request: the first caller that passes authorization claims it, and
    /// every later one is refused.
    pub(crate) fn answer(
        &self,
        caller: &ConversationCaller,
        request_id: &str,
        answer: ServerRequestAnswer,
    ) -> Result<&'static str, ConversationError> {
        let mut pending = lock(&self.pending);
        let Some(entry) = pending
            .as_mut()
            .filter(|entry| entry.request.request_id == request_id)
        else {
            return Err(ConversationError::not_found(
                "no such pending request (it may already have been answered)",
            ));
        };
        if !answer.applies_to(&entry.request.body) {
            return Err(ConversationError::invalid(format!(
                "this answer does not apply to a {} request",
                entry.request.body.kind()
            )));
        }
        let level = kernel::conversation::authorize_answer(
            &self.owner,
            caller,
            &entry.request.body,
            &answer,
        )
        .map_err(|denied| ConversationError::denied(denied.to_string()))?;
        let Some(reply) = entry.reply.take() else {
            return Err(ConversationError::conflict(
                "the request has already been answered",
            ));
        };
        let resolution = answer.resolution();
        if reply.send((answer, level)).is_err() {
            return Err(ConversationError::conflict(
                "the request is no longer waiting",
            ));
        }
        Ok(resolution)
    }
}

/// Whether two requests ask the same thing: the same question, the same
/// paused call, or the same plan version and digest. Presentation fields
/// that may be rendered differently after a restart are not compared.
fn same_request(left: &ServerRequestBody, right: &ServerRequestBody) -> bool {
    match (left, right) {
        (
            ServerRequestBody::UserQuestion {
                question: left_question,
                choices: left_choices,
            },
            ServerRequestBody::UserQuestion {
                question: right_question,
                choices: right_choices,
            },
        ) => left_question == right_question && left_choices == right_choices,
        (
            ServerRequestBody::ToolApproval {
                call_id: left_call,
                tool: left_tool,
                arguments_digest: left_digest,
                policy: left_policy,
                origin: left_origin,
                ..
            },
            ServerRequestBody::ToolApproval {
                call_id: right_call,
                tool: right_tool,
                arguments_digest: right_digest,
                policy: right_policy,
                origin: right_origin,
                ..
            },
        ) => {
            left_call == right_call
                && left_tool == right_tool
                && left_digest == right_digest
                && left_policy == right_policy
                && left_origin == right_origin
        }
        (
            ServerRequestBody::PlanApproval {
                plan_version: left_version,
                digest: left_digest,
                ..
            },
            ServerRequestBody::PlanApproval {
                plan_version: right_version,
                digest: right_digest,
                ..
            },
        ) => left_version == right_version && left_digest == right_digest,
        _ => false,
    }
}

/// The current time, RFC 3339, UTC.
pub(crate) fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn turn() -> Arc<Turn> {
        Arc::new(Turn::new(
            "t1".into(),
            "thread".into(),
            TurnMode::Direct,
            TurnOwner::System,
            ClientCapabilities::interactive(),
            64,
        ))
    }

    fn question() -> ServerRequestBody {
        ServerRequestBody::UserQuestion {
            question: "which?".into(),
            choices: vec![],
        }
    }

    #[tokio::test]
    async fn a_subscriber_replays_retained_frames_and_follows_live_ones() {
        let turn = turn();
        turn.push(TurnItem::TurnStarted {
            mode: TurnMode::Direct,
        });
        turn.push(TurnItem::AgentMessageDelta { delta: "a".into() });
        let mut all = turn.subscribe(None);
        let mut tail = turn.subscribe(Some(0));
        assert_eq!(all.recv().await.unwrap().sequence, 0);
        assert_eq!(all.recv().await.unwrap().sequence, 1);
        assert_eq!(tail.recv().await.unwrap().sequence, 1);
        turn.push(TurnItem::TurnCompleted {
            stop_reason: StopReason::Completed,
            content: "done".into(),
            usage: Default::default(),
            receipt_id: None,
        });
        assert!(all.recv().await.unwrap().item.is_terminal());
        assert!(all.recv().await.is_none());
        assert!(tail.recv().await.unwrap().item.is_terminal());
        // Nothing follows the terminal item.
        turn.push(TurnItem::AgentMessageDelta { delta: "b".into() });
        assert_eq!(turn.status().last_sequence, 2);
        assert_eq!(turn.status().state, TurnState::Completed);
    }

    #[tokio::test]
    async fn a_request_times_out_and_is_no_longer_answerable() {
        let turn = turn();
        let resolution = turn
            .ask(
                question(),
                Duration::from_millis(20),
                TimeoutPolicy::ProceedUnanswered,
            )
            .await;
        assert!(matches!(resolution, Resolution::TimedOut));
        assert!(turn.pending_requests().is_empty());
        let error = turn
            .answer(
                &ConversationCaller::system(),
                "req-1",
                ServerRequestAnswer::Answer { text: "x".into() },
            )
            .unwrap_err();
        assert_eq!(error.code, kernel::syscall_server::WireErrorCode::NotFound);
    }

    #[tokio::test]
    async fn an_interrupt_cancels_a_waiting_request() {
        let turn = turn();
        let waiting = {
            let turn = Arc::clone(&turn);
            tokio::spawn(async move {
                turn.ask(question(), Duration::from_secs(30), TimeoutPolicy::Deny)
                    .await
            })
        };
        while turn.pending_requests().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(turn.status().state, TurnState::WaitingForClient);
        turn.interrupt.cancel();
        assert!(matches!(waiting.await.unwrap(), Resolution::Interrupted));
        assert_eq!(turn.status().state, TurnState::Running);
    }

    fn candidate(index: u8) -> ServerRequestAnswer {
        match index % 5 {
            0 => ServerRequestAnswer::Approve,
            1 => ServerRequestAnswer::Deny { reason: None },
            2 => ServerRequestAnswer::Answer {
                text: format!("answer {index}"),
            },
            3 => ServerRequestAnswer::RequestChanges {
                feedback: "again".into(),
            },
            _ => ServerRequestAnswer::Reject,
        }
    }

    fn body(kind: u8) -> ServerRequestBody {
        match kind % 3 {
            0 => question(),
            1 => ServerRequestBody::ToolApproval {
                call_id: "c1".into(),
                tool: "delete_file".into(),
                arguments_summary: "{}".into(),
                arguments_digest: "d".into(),
                action: None,
                policy: "user".into(),
                origin: None,
                session_rule: None,
            },
            _ => ServerRequestBody::PlanApproval {
                report: serde_json::Value::Null,
                plan_version: 1,
                digest: "d".into(),
                prompt: "approve?".into(),
            },
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

        /// However many answers race for a request, from however many
        /// threads, at most one is accepted, the waiting turn receives
        /// exactly that one, and the request is not answerable afterwards.
        #[test]
        fn a_server_request_is_answered_at_most_once(
            kind in 0u8..3,
            answers in proptest::collection::vec(0u8..5, 1..12),
            interrupt in proptest::bool::ANY,
        ) {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let turn = turn();
                let waiting = {
                    let turn = Arc::clone(&turn);
                    tokio::spawn(async move {
                        turn.ask(body(kind), Duration::from_secs(30), TimeoutPolicy::Deny)
                            .await
                    })
                };
                let request_id = loop {
                    if let Some(request) = turn.pending_requests().pop() {
                        break request.request_id;
                    }
                    tokio::task::yield_now().await;
                };
                let tasks: Vec<_> = answers
                    .iter()
                    .map(|index| {
                        let turn = Arc::clone(&turn);
                        let request_id = request_id.clone();
                        let answer = candidate(*index);
                        tokio::spawn(async move {
                            turn.answer(&ConversationCaller::system(), &request_id, answer.clone())
                                .ok()
                                .map(|_| answer)
                        })
                    })
                    .collect();
                if interrupt {
                    turn.interrupt.cancel();
                }
                let mut accepted = Vec::new();
                for task in tasks {
                    if let Some(answer) = task.await.unwrap() {
                        accepted.push(answer);
                    }
                }
                assert!(accepted.len() <= 1, "{accepted:?}");
                let applicable = answers
                    .iter()
                    .any(|index| candidate(*index).applies_to(&body(kind)));
                if !interrupt {
                    assert_eq!(accepted.len(), usize::from(applicable));
                }
                if accepted.is_empty() {
                    turn.interrupt.cancel();
                }
                match (waiting.await.unwrap(), accepted.pop()) {
                    // An accepted answer always reaches the turn, even when
                    // an interrupt raced with it.
                    (Resolution::Answered(received, _), Some(sent)) => assert_eq!(received, sent),
                    (Resolution::Interrupted, None) => {}
                    (resolution, sent) => panic!("{resolution:?} for accepted answer {sent:?}"),
                }
                assert!(turn.pending_requests().is_empty());
                for index in &answers {
                    assert!(turn
                        .answer(&ConversationCaller::system(), &request_id, candidate(*index))
                        .is_err());
                }
            });
        }
    }
}
