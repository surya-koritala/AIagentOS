//! Waiting out rate limits.
//!
//! The kernel refuses a model request that would exceed a token or request
//! window and says when the window ends. The orchestrator does not fail the
//! run on that: it waits (bounded, and cancellable) and sends the request
//! again.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedSender;

use crate::port::PortError;
use crate::state::OrchestratorEvent;

/// Cancels the orchestrator's waits.
#[derive(Debug, Clone, Default)]
pub struct CancelHandle(Arc<(AtomicBool, tokio::sync::Notify)>);

impl CancelHandle {
    /// End the wait in progress (and any later one, until the next command):
    /// the waiting request fails with a "cancelled" error and the run stops
    /// where it is; `Resume` continues it.
    pub fn cancel(&self) {
        self.0 .0.store(true, Ordering::SeqCst);
        self.0 .1.notify_waiters();
    }

    /// Whether a cancellation is pending.
    pub fn is_cancelled(&self) -> bool {
        self.0 .0.load(Ordering::SeqCst)
    }

    pub(crate) fn reset(&self) {
        self.0 .0.store(false, Ordering::SeqCst);
    }

    async fn cancelled(&self) {
        loop {
            let notified = self.0 .1.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Retries a kernel call that failed on a rate limit with a known reset.
#[derive(Clone)]
pub struct RateLimitWaiter {
    max_wait: Duration,
    events: Option<UnboundedSender<OrchestratorEvent>>,
    cancel: CancelHandle,
}

/// Added to every wait so the retry lands inside the new window.
const MARGIN: Duration = Duration::from_millis(50);

impl RateLimitWaiter {
    /// A waiter that waits at most `max_wait` in total for one call.
    pub fn new(
        max_wait: Duration,
        events: Option<UnboundedSender<OrchestratorEvent>>,
        cancel: CancelHandle,
    ) -> Self {
        Self {
            max_wait,
            events,
            cancel,
        }
    }

    /// The handle that cancels this waiter's waits.
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }

    /// Run `call`; while it fails with a [`PortError::retry_after`], wait
    /// that long and run it again. Fails with a clear message when the waits
    /// for this call would add up to more than the configured maximum, and
    /// when the wait is cancelled. Any other failure is returned as it is.
    pub async fn retry<T, F, Fut>(&self, mut call: F) -> Result<T, PortError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, PortError>>,
    {
        let mut waited = Duration::ZERO;
        loop {
            let error = match call().await {
                Err(error) if error.retry_after.is_some() => error,
                other => return other,
            };
            let asked = error.retry_after.unwrap_or_default();
            let wait = asked + MARGIN;
            // The margin is ours, not the provider's: a retry-after of
            // exactly the configured maximum is within it.
            if waited + asked > self.max_wait {
                return Err(PortError::new(format!(
                    "{}. The limit resets in {:.0} s, which is more than the orchestrator may wait ({} s configured, {:.0} s already waited). Raise [budgets] agent_tokens_per_min / tpm, or [orchestrator] max_rate_limit_wait_secs, then resume.",
                    error.message,
                    wait.as_secs_f64().ceil(),
                    self.max_wait.as_secs(),
                    waited.as_secs_f64(),
                )));
            }
            if let Some(events) = &self.events {
                let until = chrono::Utc::now()
                    + chrono::Duration::from_std(wait).unwrap_or_else(|_| chrono::Duration::zero());
                let _ = events.send(OrchestratorEvent::Waiting {
                    reason: error.message.clone(),
                    until: until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                });
            }
            tokio::select! {
                _ = tokio::time::sleep(wait) => waited += wait,
                _ = self.cancel.cancelled() => {
                    return Err(PortError::new(format!(
                        "cancelled while waiting for a rate limit to reset ({})",
                        error.message
                    )));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn limited(seconds: u64) -> PortError {
        PortError {
            message: "quota exhausted".into(),
            retry_after: Some(Duration::from_secs(seconds)),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_the_window_and_retries() {
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let waiter = RateLimitWaiter::new(
            Duration::from_secs(120),
            Some(sender),
            CancelHandle::default(),
        );
        let calls = AtomicU32::new(0);
        let started = tokio::time::Instant::now();
        let result = waiter
            .retry(|| async {
                match calls.fetch_add(1, Ordering::SeqCst) {
                    0 | 1 => Err(limited(40)),
                    _ => Ok("answer"),
                }
            })
            .await;
        assert_eq!(result, Ok("answer"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(started.elapsed() >= Duration::from_secs(80));
        let mut waits = 0;
        while let Ok(event) = receiver.try_recv() {
            assert!(matches!(event, OrchestratorEvent::Waiting { .. }));
            waits += 1;
        }
        assert_eq!(waits, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn fails_clearly_when_the_wait_exceeds_the_maximum() {
        let waiter = RateLimitWaiter::new(Duration::from_secs(30), None, CancelHandle::default());
        let calls = AtomicU32::new(0);
        let error = waiter
            .retry(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(limited(45))
            })
            .await
            .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "no wait, no second call");
        assert!(error
            .message
            .contains("more than the orchestrator may wait"));
        assert!(error.retry_after.is_none());
        // The bound is on the total for one call, not on each wait.
        let calls = AtomicU32::new(0);
        let error = waiter
            .retry(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(limited(20))
            })
            .await
            .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(error.message.contains("already waited"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_after_of_exactly_the_maximum_is_waited_on() {
        // Providers commonly answer `Retry-After: 120`, the default maximum.
        let waiter = RateLimitWaiter::new(Duration::from_secs(120), None, CancelHandle::default());
        let calls = AtomicU32::new(0);
        let result = waiter
            .retry(|| async {
                match calls.fetch_add(1, Ordering::SeqCst) {
                    0 => Err(limited(120)),
                    _ => Ok("answer"),
                }
            })
            .await;
        assert_eq!(result, Ok("answer"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_can_be_cancelled_and_other_errors_are_not_retried() {
        let cancel = CancelHandle::default();
        let waiter = RateLimitWaiter::new(Duration::from_secs(600), None, cancel.clone());
        let wait = tokio::spawn({
            let waiter = waiter.clone();
            async move { waiter.retry(|| async { Err::<(), _>(limited(300)) }).await }
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        cancel.cancel();
        let error = wait.await.unwrap().unwrap_err();
        assert!(error.message.starts_with("cancelled while waiting"));

        cancel.reset();
        let calls = AtomicU32::new(0);
        let error = waiter
            .retry(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(PortError::new("the provider is down"))
            })
            .await
            .unwrap_err();
        assert_eq!(error.message, "the provider is down");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
