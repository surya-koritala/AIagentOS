//! Durable-restart tests for the kernel's persistence story.
//!
//! These prove the headline guarantee: kill the process, restart from the same
//! data dir, and **agents + conversations + long-term memory + KV storage +
//! context snapshots all come back intact** — with enforcement re-armed for the
//! restored agents.
//!
//! Two restart flavors are covered:
//! - **Crash recovery** — the kernel is dropped WITHOUT calling `shutdown()`
//!   (simulated abrupt stop). SQLite's committed transactions are durable, so a
//!   fresh kernel on the same file recovers everything.
//! - **Graceful shutdown** — `shutdown()` checkpoints the WAL into the main DB
//!   file; a restart afterward recovers everything just the same.
//!
//! All state flows through the single `SqliteContextManager` handle owned by the
//! kernel (`kernel.context_manager`) — no second SQLite handle is opened.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use kernel::agent::AgentKernel;
use kernel::budget::BudgetEnforcer;
use kernel::config::{BudgetConfig, Config, TokenPricing};
use kernel::connector::{
    LlmProviderAdapter, LlmRequestOptions, LlmResponse, LlmSession, LlmUsage, ProviderType,
    StandardMessage, ToolDefinition,
};
use kernel::context::{ContextManager, Fact, FactCategory, SqliteContextManager, DEFAULT_TENANT};
use kernel::quota_clock::ManualQuotaClock;
use kernel::rate_limit::{RateLimitConfig, RateLimiter};
use kernel::syscall_gate::GateDenial;
use kernel::{AgentConfig, AgentId, AgentKernelImpl, ConnectorError, Priority, ProviderId};

/// A deterministic provider used by the restart-accounting regressions. It
/// reports provider-native token counts so the production executor, durable
/// usage ledger, and boot-time budget rehydration all participate in the test.
struct FixedUsageAdapter {
    id: ProviderId,
    model: String,
    input_tokens: u32,
    output_tokens: u32,
    cached_tokens: u32,
    calls: Arc<AtomicUsize>,
}

struct FixedUsageSession {
    id: ProviderId,
    model: String,
    input_tokens: u32,
    output_tokens: u32,
    cached_tokens: u32,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl LlmSession for FixedUsageSession {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, &[]).await
    }

    async fn send_with_tools(
        &self,
        _messages: Vec<StandardMessage>,
        _tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(LlmResponse {
            provider_metadata: None,
            content: "deterministic accounting response".into(),
            finish_reason: Some("stop".into()),
            tokens_used: self.input_tokens.saturating_add(self.output_tokens),
            usage: LlmUsage::reported(self.input_tokens, self.output_tokens, self.cached_tokens),
            tool_calls: Vec::new(),
        })
    }

    async fn send_with_options(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
    ) -> Result<LlmResponse, ConnectorError> {
        if let Some(limit) = options.max_output_tokens {
            assert!(
                self.output_tokens <= limit,
                "fixed test adapter output exceeds its declared kernel bound"
            );
        }
        self.send_with_tools(messages, tools).await
    }

    fn provider_id(&self) -> &ProviderId {
        &self.id
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn model_id(&self) -> &str {
        &self.model
    }
}

#[async_trait]
impl LlmProviderAdapter for FixedUsageAdapter {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn name(&self) -> &str {
        "fixed-usage"
    }

    fn provider_type(&self) -> ProviderType {
        ProviderType::Local
    }

    async fn is_available(&self) -> bool {
        true
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(FixedUsageSession {
            id: self.id.clone(),
            model: self.model.clone(),
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cached_tokens: self.cached_tokens,
            calls: Arc::clone(&self.calls),
        }))
    }

    fn translate_to_provider(&self, message: &StandardMessage) -> serde_json::Value {
        serde_json::json!({"role": message.role, "content": message.content})
    }

    fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
        Some(StandardMessage::assistant(value.get("content")?.as_str()?))
    }
}

fn fixed_usage_adapter(
    provider: &str,
    input_tokens: u32,
    output_tokens: u32,
) -> (Arc<FixedUsageAdapter>, Arc<AtomicUsize>) {
    detailed_usage_adapter(
        provider,
        "fixed-accounting-v1",
        input_tokens,
        output_tokens,
        0,
    )
}

fn detailed_usage_adapter(
    provider: &str,
    model: &str,
    input_tokens: u32,
    output_tokens: u32,
    cached_tokens: u32,
) -> (Arc<FixedUsageAdapter>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (
        Arc::new(FixedUsageAdapter {
            id: provider.into(),
            model: model.into(),
            input_tokens,
            output_tokens,
            cached_tokens,
            calls: Arc::clone(&calls),
        }),
        calls,
    )
}

pub(super) fn register_fixed_usage_provider(
    kernel: &AgentKernelImpl,
    provider: &str,
    input_tokens: u32,
    output_tokens: u32,
) -> Arc<AtomicUsize> {
    let (adapter, calls) = fixed_usage_adapter(provider, input_tokens, output_tokens);
    kernel
        .register_provider(adapter)
        .expect("register deterministic usage provider");
    calls
}

fn accounting_config(data_dir: &std::path::Path, price_per_1k: f64, global_ceiling: f64) -> Config {
    let mut config = Config {
        data_dir: data_dir.to_path_buf(),
        ..Config::default()
    };
    config.budgets.usd_per_1k_tokens = price_per_1k;
    config.budgets.max_usd = global_ceiling;
    config.budgets.per_agent_max_usd = 0.0;
    config.budgets.per_tenant_max_usd = 0.0;
    config
}

fn accounting_agent_cfg(name: &str, provider: &str) -> AgentConfig {
    AgentConfig {
        name: name.into(),
        task: "exercise durable accounting".into(),
        llm_provider: provider.into(),
        permission_profile: "standard".into(),
        priority: Priority::default(),
        sandbox_config: None,
    }
}

/// A unique temp DB path for one test (mirrors the repo's existing
/// `std::env::temp_dir() + uuid` pattern — no new dependency).
fn temp_db_path(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("persist_{tag}_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("starlings.db")
}

fn durable_cgroup_tokens(db_path: &std::path::Path, epoch: u64, scope_id: &str) -> u64 {
    let connection = rusqlite::Connection::open(db_path).expect("open quota database for audit");
    let bytes: Vec<u8> = connection
        .query_row(
            "SELECT tokens FROM quota_epochs
             WHERE scope_kind = 'cgroup' AND scope_id = ?1 AND epoch = ?2",
            rusqlite::params![scope_id, epoch.to_be_bytes().as_slice()],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("read quota scope {scope_id:?}: {error}"));
    let bytes: [u8; 8] = bytes
        .try_into()
        .unwrap_or_else(|bytes: Vec<u8>| panic!("quota token blob has {} bytes", bytes.len()));
    u64::from_be_bytes(bytes)
}

fn agent_cfg(name: &str, profile: &str) -> AgentConfig {
    AgentConfig {
        name: name.into(),
        task: format!("task for {name}"),
        llm_provider: "stub".into(),
        permission_profile: profile.into(),
        priority: kernel::Priority::new(2).unwrap(),
        sandbox_config: None,
    }
}

/// Populate a fresh persistent kernel with the full spread of durable state and
/// return the ids we'll assert on after restart.
struct Seeded {
    read_only_id: AgentId,
    full_access_id: AgentId,
    conversation_id: String,
    fact_id: uuid::Uuid,
}

async fn seed(kernel: &AgentKernelImpl) -> Seeded {
    // Two agents with DIFFERENT permission profiles so we can prove the restored
    // capability set (and thus gate enforcement) is profile-correct.
    let read_only = kernel
        .create_agent_full(agent_cfg("ro-agent", "read-only"))
        .await
        .expect("create read-only agent");
    let full_access = kernel
        .create_agent_full(agent_cfg("fa-agent", "full-access"))
        .await
        .expect("create full-access agent");

    // Conversation messages (durable conversation history).
    let conversation_id = uuid::Uuid::new_v4().to_string();
    let messages = vec![
        StandardMessage::user("remember the launch code is 1234"),
        StandardMessage::assistant("noted, stored the launch code"),
    ];
    kernel
        .context_manager
        .save_conversation(&conversation_id, read_only.id, &messages)
        .expect("save conversation");

    // A long-term-memory fact (with embedding computed on store).
    let fact_id = uuid::Uuid::new_v4();
    let fact = Fact {
        id: fact_id,
        content: "user prefers dark mode".into(),
        category: FactCategory::Preference,
        created_at: chrono::Utc::now(),
        last_accessed_at: chrono::Utc::now(),
        embedding: None,
        ..Fact::default()
    };
    ContextManager::store_fact(&*kernel.context_manager, full_access.id, fact)
        .await
        .expect("store fact");

    // A per-agent KV entry.
    kernel
        .context_manager
        .kv_put(read_only.id, "favorite_color", "blue")
        .expect("kv put");

    // A named context snapshot — first persist a context to snapshot from.
    let mut ctx = kernel
        .context_manager
        .get_context(full_access.id)
        .await
        .expect("get context");
    ctx.token_count = 42;
    ctx.working_state = serde_json::json!({"phase": "mid-flight"});
    ContextManager::persist_context(&*kernel.context_manager, full_access.id, &ctx)
        .await
        .expect("persist context");
    kernel
        .context_manager
        .snapshot_context(full_access.id, "checkpoint-1")
        .expect("snapshot");

    Seeded {
        read_only_id: read_only.id,
        full_access_id: full_access.id,
        conversation_id,
        fact_id,
    }
}

/// Assert that a freshly-booted kernel on the same DB recovered everything.
async fn assert_recovered(kernel: &AgentKernelImpl, seeded: &Seeded, expect_live: bool) {
    // 1. Both agents are back in the registry with the right names/profiles.
    let agents = kernel.agent_manager.list_agents(None);
    assert_eq!(agents.len(), 2, "both agents should rehydrate");
    let ro = agents
        .iter()
        .find(|a| a.id == seeded.read_only_id)
        .expect("read-only agent rehydrated");
    let fa = agents
        .iter()
        .find(|a| a.id == seeded.full_access_id)
        .expect("full-access agent rehydrated");
    assert_eq!(ro.name, "ro-agent");
    assert_eq!(fa.name, "fa-agent");
    // Priority survived.
    assert_eq!(ro.priority.value(), 2);

    // Task survived (config rehydration).
    assert_eq!(
        kernel.agent_manager.get_agent_task(seeded.read_only_id),
        Some("task for ro-agent".to_string())
    );

    // 2. Enforcement is re-armed and profile-correct for restored agents. The
    //    read-only agent must NOT be able to write a file; the full-access agent
    //    must be allowed. This proves the gate translation table + cgroup +
    //    capability set were rebuilt from the persisted profile.
    let ro_write = kernel
        .syscall_gate
        .check_tool_call(seeded.read_only_id, "write_file", "/tmp/x", 1)
        .await;
    let fa_write = kernel
        .syscall_gate
        .check_tool_call(seeded.full_access_id, "write_file", "/tmp/x", 1)
        .await;
    if expect_live {
        assert!(
            matches!(ro_write, Err(GateDenial::MissingCapability(_))),
            "crash-restored read-only agent must be denied write_file, got {ro_write:?}"
        );
        assert!(
            fa_write.is_ok(),
            "crash-restored full-access agent must be allowed write_file, got {fa_write:?}"
        );
    } else {
        assert!(matches!(ro_write, Err(GateDenial::UnknownAgent)));
        assert!(matches!(fa_write, Err(GateDenial::UnknownAgent)));
        assert_eq!(
            kernel.get_agent_status(seeded.read_only_id).unwrap(),
            kernel::AgentState::Stopped
        );
        assert_eq!(
            kernel.get_agent_status(seeded.full_access_id).unwrap(),
            kernel::AgentState::Stopped
        );
    }

    // 3. Conversation history is intact.
    let msgs = kernel
        .context_manager
        .load_conversation(&seeded.conversation_id)
        .expect("conversation recovered");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].content, "remember the launch code is 1234");

    // 4. Long-term memory fact is intact (queryable + correct content/category).
    let facts = ContextManager::query_memory(
        &*kernel.context_manager,
        seeded.full_access_id,
        "appearance preferences",
    )
    .await
    .expect("query memory");
    let found = facts
        .iter()
        .find(|f| f.id == seeded.fact_id)
        .expect("fact recovered");
    assert_eq!(found.content, "user prefers dark mode");
    assert_eq!(found.category, FactCategory::Preference);

    // 5. KV entry is intact.
    let color = kernel
        .context_manager
        .kv_get(seeded.read_only_id, "favorite_color")
        .expect("kv get");
    assert_eq!(color, Some("blue".to_string()));

    // 6. Context snapshot is intact and restores the captured working state.
    let labels = kernel
        .context_manager
        .list_snapshots(seeded.full_access_id)
        .expect("list snapshots");
    assert!(
        labels.contains(&"checkpoint-1".to_string()),
        "snapshot label recovered"
    );
    let restored_ctx = kernel
        .context_manager
        .restore_snapshot(seeded.full_access_id, "checkpoint-1")
        .expect("restore snapshot");
    assert_eq!(restored_ctx.token_count, 42);
    assert_eq!(
        restored_ctx.working_state,
        serde_json::json!({"phase": "mid-flight"})
    );
}

/// CRASH RECOVERY: seed a persistent kernel, then DROP it without calling
/// `shutdown()` (simulated abrupt process stop). A fresh kernel on the same DB
/// file must recover all committed state.
#[tokio::test(flavor = "multi_thread")]
async fn crash_recovery_restores_everything() {
    let db_path = temp_db_path("crash");

    let seeded = {
        let kernel = AgentKernelImpl::with_db_path(&db_path).expect("boot persistent kernel");
        let seeded = seed(&kernel).await;
        // Simulate a crash: drop the kernel WITHOUT graceful shutdown. No
        // checkpoint, no flush — relying purely on SQLite commit durability.
        drop(kernel);
        seeded
    };

    // Fresh kernel from the SAME path — this triggers boot-time rehydration.
    let kernel2 = AgentKernelImpl::with_db_path(&db_path).expect("reboot persistent kernel");
    assert_recovered(&kernel2, &seeded, true).await;

    std::fs::remove_dir_all(db_path.parent().unwrap()).ok();
}

/// GRACEFUL SHUTDOWN + RESTART: same seed, but call `shutdown()` (which
/// checkpoints the WAL) before dropping, then reboot from the same DB.
#[tokio::test(flavor = "multi_thread")]
async fn graceful_shutdown_then_restart_restores_everything() {
    let db_path = temp_db_path("graceful");

    let seeded = {
        let kernel = AgentKernelImpl::with_db_path(&db_path).expect("boot persistent kernel");
        let seeded = seed(&kernel).await;
        // Graceful: flush via shutdown (WAL checkpoint) before drop.
        kernel.shutdown().await.expect("graceful shutdown");
        drop(kernel);
        seeded
    };

    let kernel2 = AgentKernelImpl::with_db_path(&db_path).expect("reboot persistent kernel");
    // Coordinated shutdown persists agents as terminal history. Their durable
    // context remains available, but live gate/scheduler/sandbox state is not
    // re-armed on restart.
    assert_recovered(&kernel2, &seeded, false).await;

    std::fs::remove_dir_all(db_path.parent().unwrap()).ok();
}

/// A fresh DB with no prior agents must boot cleanly and rehydrate nothing
/// (backwards-compatible empty/new-schema case).
#[tokio::test(flavor = "multi_thread")]
async fn fresh_db_rehydrates_no_agents() {
    let db_path = temp_db_path("fresh");
    let kernel = AgentKernelImpl::with_db_path(&db_path).expect("boot fresh kernel");
    assert!(kernel.agent_manager.list_agents(None).is_empty());
    std::fs::remove_dir_all(db_path.parent().unwrap()).ok();
}

/// An explicit second `rehydrate_agents()` after agents already exist must be
/// idempotent (no duplicate registry rows / agents).
#[tokio::test(flavor = "multi_thread")]
async fn rehydrate_is_idempotent() {
    let db_path = temp_db_path("idem");
    let kernel = AgentKernelImpl::with_db_path(&db_path).expect("boot");
    kernel
        .create_agent_full(agent_cfg("solo", "standard"))
        .await
        .expect("create");
    assert_eq!(kernel.agent_manager.list_agents(None).len(), 1);
    // Re-run rehydration explicitly; must not duplicate the agent.
    let restored = kernel.rehydrate_agents().await.expect("rehydrate");
    assert_eq!(restored.len(), 1);
    assert_eq!(kernel.agent_manager.list_agents(None).len(), 1);
    std::fs::remove_dir_all(db_path.parent().unwrap()).ok();
}

/// A committed usage charge must survive an abrupt process stop in the exact
/// fixed-point unit used by enforcement. A later pricing change must not
/// reprice that historical row, and a ceiling reached before the stop must
/// reject the next provider request after boot.
#[tokio::test(flavor = "multi_thread")]
async fn abrupt_restart_restores_exact_spend_without_repricing_and_blocks_next_request() {
    const PROVIDER: &str = "fixed-abrupt-accounting";
    const CHARGE_MICROS: u64 = 50_000;

    let db_path = temp_db_path("budget_abrupt");
    let data_dir = db_path.parent().unwrap();
    let first_config = accounting_config(data_dir, 2.0, 1.0);
    let agent_id = {
        let kernel = AgentKernelImpl::from_config(&first_config).expect("first boot");
        let (adapter, calls) = fixed_usage_adapter(PROVIDER, 20, 5);
        kernel
            .register_provider(adapter)
            .expect("register provider");
        let agent = kernel
            .create_agent_full(accounting_agent_cfg("abrupt-accounting", PROVIDER))
            .await
            .expect("create agent");

        let output = kernel
            .send_message(agent.id, "charge the durable budget")
            .await
            .expect("first provider request");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(output.usage.charged_cost_micros, CHARGE_MICROS);
        assert_eq!(
            kernel
                .context_manager
                .latest_usage(agent.id)
                .expect("durable usage row")
                .cost_micros,
            CHARGE_MICROS
        );

        // No shutdown/WAL checkpoint: this is the abrupt-restart path.
        drop(kernel);
        agent.id
    };

    // Change the live price by 50x. Rehydration must read the immutable exact
    // charge stored with the historical row, not recalculate from its tokens.
    let restart_config = accounting_config(data_dir, 100.0, 0.05);
    let kernel = AgentKernelImpl::from_config(&restart_config).expect("restart");
    let snapshot = kernel
        .context_manager
        .load_budget_usage_snapshot()
        .expect("load exact usage snapshot");
    assert_eq!(snapshot.global_micros, CHARGE_MICROS);
    assert_eq!(
        snapshot.per_agent_micros.get(&agent_id),
        Some(&CHARGE_MICROS)
    );
    assert_eq!(
        snapshot.per_tenant_micros.get(DEFAULT_TENANT),
        Some(&CHARGE_MICROS)
    );
    assert_eq!(kernel.budget_enforcer.global_spent_usd(), 0.05);
    assert_eq!(kernel.budget_enforcer.agent_spent_usd(agent_id), 0.05);
    assert_eq!(
        kernel.budget_enforcer.tenant_spent_usd(DEFAULT_TENANT),
        0.05
    );

    let (adapter, calls) = fixed_usage_adapter(PROVIDER, 20, 5);
    kernel
        .register_provider(adapter)
        .expect("register after restart");
    let blocked = kernel
        .send_message(agent_id, "must be rejected before provider I/O")
        .await
        .expect("budget stop is a completed, non-provider turn");
    assert!(
        blocked.content.contains("global budget exhausted"),
        "restored ceiling should stop the request, got {:?}",
        blocked.content
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "provider must not be called after the restored ceiling is reached"
    );
    assert_eq!(
        kernel
            .context_manager
            .load_budget_usage_snapshot()
            .unwrap()
            .global_micros,
        CHARGE_MICROS,
        "a blocked request must not create or alter a charge"
    );

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

/// Provider RPM is a durable fixed-epoch quota, not a process-local timer.
/// Restarting in the same Unix-minute epoch must restore the exhausted request
/// count, keep the provider untouched, and return immediate retryable
/// backpressure. Advancing the injected clock to the exact next boundary must
/// admit the caller's retry without a real-time minute-long sleep.
#[tokio::test(flavor = "multi_thread")]
async fn abrupt_restart_restores_rpm_and_blocks_provider_until_exact_next_epoch() {
    const PROVIDER: &str = "fixed-rpm-restart";

    let db_path = temp_db_path("provider_rpm_restart");
    let data_dir = db_path.parent().unwrap();
    let clock = Arc::new(ManualQuotaClock::new(120_000));
    let budgets = BudgetConfig {
        rpm: 1,
        tpm: 100_000,
        max_concurrent: 1,
        ..BudgetConfig::default()
    };

    let agent_id = {
        let context = Arc::new(SqliteContextManager::new(&db_path).expect("create durable store"));
        let kernel = AgentKernelImpl::with_context_manager_and_clock(
            context,
            &budgets,
            false,
            &[],
            clock.clone(),
        )
        .expect("first boot");
        let (adapter, calls) = fixed_usage_adapter(PROVIDER, 20, 5);
        kernel
            .register_provider(adapter)
            .expect("register provider");
        let agent = kernel
            .create_agent_full(accounting_agent_cfg("rpm-restart", PROVIDER))
            .await
            .expect("create agent");

        kernel
            .send_message(agent.id, "consume this fixed epoch")
            .await
            .expect("first request");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(kernel.rate_limiter.try_stats().unwrap().epoch, 2);
        assert_eq!(
            kernel
                .rate_limiter
                .try_stats()
                .unwrap()
                .requests_this_minute,
            1
        );

        // No graceful shutdown: the reconciled receipt must already be durable.
        drop(kernel);
        agent.id
    };

    let context = Arc::new(SqliteContextManager::new(&db_path).expect("reopen durable store"));
    let kernel = Arc::new(
        AgentKernelImpl::with_context_manager_and_clock(
            context,
            &budgets,
            false,
            &[],
            clock.clone(),
        )
        .expect("restart"),
    );
    kernel
        .rehydrate_agents()
        .await
        .expect("rehydrate persisted agent");
    let (adapter, restart_calls) = fixed_usage_adapter(PROVIDER, 20, 5);
    kernel
        .register_provider(adapter)
        .expect("register provider after restart");

    let error = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        kernel.send_message(agent_id, "retry after quota backpressure"),
    )
    .await
    .expect("execution admission must not sleep until the boundary")
    .unwrap_err();
    assert!(error.to_string().contains("quota exhausted"));
    assert_eq!(
        restart_calls.load(Ordering::SeqCst),
        0,
        "same-epoch restart must block before provider I/O"
    );

    clock.set(180_000);
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        kernel.send_message(agent_id, "request after exact quota boundary"),
    )
    .await
    .expect("boundary wake must be prompt")
    .expect("request after boundary");
    assert_eq!(output.tokens_used, 25);
    assert_eq!(restart_calls.load(Ordering::SeqCst), 1);
    let stats = kernel.rate_limiter.try_stats().unwrap();
    assert_eq!(stats.epoch, 3);
    assert_eq!(stats.requests_this_minute, 1);

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

/// TPM follows the same restart and boundary semantics independently of RPM.
/// This lower-level integration test uses the public limiter API so the exact
/// up-front estimate and reconciliation values are under test control.
#[tokio::test(flavor = "multi_thread")]
async fn abrupt_restart_restores_exhausted_tpm_until_exact_next_epoch() {
    let db_path = temp_db_path("provider_tpm_restart");
    let data_dir = db_path.parent().unwrap();
    let clock = Arc::new(ManualQuotaClock::new(240_000));
    let config = RateLimitConfig {
        rpm: 0,
        tpm: 100,
        max_concurrent: 1,
    };

    {
        let store = Arc::new(SqliteContextManager::new(&db_path).expect("create durable store"));
        let limiter =
            RateLimiter::with_store(config.clone(), store, clock.clone()).expect("create limiter");
        let guard = limiter.acquire_tokens(100).await.expect("reserve all TPM");
        guard.reconcile(100).expect("persist actual usage");
        assert_eq!(limiter.try_stats().unwrap().tokens_this_minute, 100);
    }

    let store = Arc::new(SqliteContextManager::new(&db_path).expect("reopen durable store"));
    let limiter =
        Arc::new(RateLimiter::with_store(config, store, clock.clone()).expect("recover limiter"));
    let waiting = {
        let limiter = Arc::clone(&limiter);
        tokio::spawn(async move { limiter.acquire_tokens(1).await })
    };
    tokio::task::yield_now().await;
    assert_eq!(limiter.try_stats().unwrap().tokens_this_minute, 100);
    assert!(!waiting.is_finished(), "restored TPM must block admission");

    clock.set(300_000);
    let guard = tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
        .await
        .expect("boundary wake must be prompt")
        .expect("admission task")
        .expect("next epoch admission");
    assert_eq!(guard.admission_epoch(), 5);
    guard
        .reconcile(1)
        .expect("reconcile next-epoch test admission");

    drop(limiter);
    std::fs::remove_dir_all(data_dir).ok();
}

/// An agent that exceeds its own provider-token allowance cannot make another
/// provider call in the same epoch, while a sibling in the same tenant remains
/// usable. Every aggregate receives the provider-reported actual total.
#[tokio::test(flavor = "multi_thread")]
async fn provider_usage_enforces_per_agent_leaf_without_blocking_sibling() {
    const PROVIDER: &str = "fixed-agent-quota";
    const ACTUAL_TOKENS: u32 = 60_000;

    let db_path = temp_db_path("agent_leaf_quota");
    let data_dir = db_path.parent().unwrap();
    let clock = Arc::new(ManualQuotaClock::new(600_000));
    let budgets = BudgetConfig {
        agent_tokens_per_min: 50_000,
        tenant_tokens_per_min: 0,
        rpm: 0,
        tpm: 1_000_000,
        max_concurrent: 3,
        max_output_tokens_per_request: 10_000,
        ..BudgetConfig::default()
    };
    let context = Arc::new(SqliteContextManager::new(&db_path).expect("create durable store"));
    let kernel = Arc::new(
        AgentKernelImpl::with_context_manager_and_clock(context, &budgets, false, &[], clock)
            .expect("kernel"),
    );
    let (adapter, calls) =
        detailed_usage_adapter(PROVIDER, "cached-agent-quota", 50_000, 10_000, 40_000);
    kernel
        .register_provider(adapter)
        .expect("register provider");
    let tenant = kernel.create_tenant("shared-agent-quota").await.unwrap();
    let first = kernel
        .create_agent_for_tenant(&tenant, accounting_agent_cfg("first", PROVIDER))
        .await
        .unwrap();
    let sibling = kernel
        .create_agent_for_tenant(&tenant, accounting_agent_cfg("sibling", PROVIDER))
        .await
        .unwrap();

    kernel
        .send_message(first.id, "consume the first agent leaf")
        .await
        .expect("first provider call");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let blocked_error = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        kernel.send_message(first.id, "must stop at the exhausted agent leaf"),
    )
    .await
    .expect("execution quota backpressure must not hold turn admission")
    .unwrap_err();
    assert!(blocked_error.to_string().contains("quota exhausted"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "exhausted agent must be stopped before provider I/O"
    );

    kernel
        .send_message(sibling.id, "sibling remains independently admitted")
        .await
        .expect("sibling provider call");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let tenant_scope = format!("/tenant/{tenant}");
    let profile_scope = format!("{tenant_scope}/profile/standard");
    assert_eq!(
        durable_cgroup_tokens(&db_path, 10, "/"),
        u64::from(ACTUAL_TOKENS) * 2
    );
    assert_eq!(
        durable_cgroup_tokens(&db_path, 10, &tenant_scope),
        u64::from(ACTUAL_TOKENS) * 2
    );
    assert_eq!(
        durable_cgroup_tokens(&db_path, 10, &profile_scope),
        u64::from(ACTUAL_TOKENS) * 2
    );
    assert_eq!(
        durable_cgroup_tokens(&db_path, 10, &format!("{profile_scope}/agent/{}", first.id)),
        u64::from(ACTUAL_TOKENS)
    );
    assert_eq!(
        durable_cgroup_tokens(
            &db_path,
            10,
            &format!("{profile_scope}/agent/{}", sibling.id)
        ),
        u64::from(ACTUAL_TOKENS)
    );

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

/// Exhausted leaves return backpressure instead of occupying every global turn
/// slot. Three exhausted agents must not starve a fourth funded agent, even
/// when global turn admission has exactly three slots.
#[tokio::test(flavor = "multi_thread")]
async fn exhausted_leaf_backpressure_cannot_starve_an_independent_fourth_agent() {
    const PROVIDER: &str = "fixed-turn-isolation";

    let db_path = temp_db_path("turn_isolation");
    let data_dir = db_path.parent().unwrap();
    let clock = Arc::new(ManualQuotaClock::new(720_000));
    let budgets = BudgetConfig {
        agent_tokens_per_min: 50_000,
        tenant_tokens_per_min: 0,
        rpm: 0,
        tpm: 1_000_000,
        max_concurrent: 3,
        max_output_tokens_per_request: 10_000,
        ..BudgetConfig::default()
    };
    let context = Arc::new(SqliteContextManager::new(&db_path).expect("create durable store"));
    let kernel =
        AgentKernelImpl::with_context_manager_and_clock(context, &budgets, false, &[], clock)
            .expect("kernel");
    let calls = register_fixed_usage_provider(&kernel, PROVIDER, 50_000, 10_000);
    let tenant = kernel.create_tenant("turn-isolation").await.unwrap();
    let mut agents = Vec::new();
    for name in ["exhausted-a", "exhausted-b", "exhausted-c", "funded"] {
        agents.push(
            kernel
                .create_agent_for_tenant(&tenant, accounting_agent_cfg(name, PROVIDER))
                .await
                .unwrap(),
        );
    }
    for agent in &agents[..3] {
        kernel
            .send_message(agent.id, "consume this private leaf")
            .await
            .unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let (first, second, third, funded) = tokio::join!(
        kernel.send_message(agents[0].id, "exhausted retry"),
        kernel.send_message(agents[1].id, "exhausted retry"),
        kernel.send_message(agents[2].id, "exhausted retry"),
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            kernel.send_message(agents[3].id, "independently funded request")
        )
    );
    for result in [first, second, third] {
        assert!(result.unwrap_err().to_string().contains("quota exhausted"));
    }
    funded
        .expect("funded leaf must not wait for an epoch change")
        .expect("funded leaf provider call");
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

/// Tenant quota survives an abrupt restart in the same fixed epoch. Immediate
/// retryable backpressure for the exhausted tenant never reaches the provider,
/// while another tenant remains independently usable.
#[tokio::test(flavor = "multi_thread")]
async fn tenant_provider_quota_survives_restart_and_isolates_peer_tenant() {
    const PROVIDER: &str = "fixed-tenant-quota";
    const ACTUAL_TOKENS: u32 = 60_000;

    let db_path = temp_db_path("tenant_quota_restart");
    let data_dir = db_path.parent().unwrap();
    let clock = Arc::new(ManualQuotaClock::new(660_000));
    let budgets = BudgetConfig {
        agent_tokens_per_min: 0,
        tenant_tokens_per_min: 50_000,
        rpm: 0,
        tpm: 1_000_000,
        max_concurrent: 3,
        max_output_tokens_per_request: 10_000,
        ..BudgetConfig::default()
    };

    let (tenant_a, tenant_b, agent_a, agent_b) = {
        let context = Arc::new(SqliteContextManager::new(&db_path).expect("create durable store"));
        let kernel = AgentKernelImpl::with_context_manager_and_clock(
            context,
            &budgets,
            false,
            &[],
            clock.clone(),
        )
        .expect("first kernel");
        let (adapter, calls) = fixed_usage_adapter(PROVIDER, 50_000, 10_000);
        kernel
            .register_provider(adapter)
            .expect("register provider");
        let tenant_a = kernel.create_tenant("quota-a").await.unwrap();
        let tenant_b = kernel.create_tenant("quota-b").await.unwrap();
        let agent_a = kernel
            .create_agent_for_tenant(
                &tenant_a,
                AgentConfig {
                    permission_profile: "full-access".into(),
                    ..accounting_agent_cfg("tenant-a", PROVIDER)
                },
            )
            .await
            .unwrap();
        let agent_b = kernel
            .create_agent_for_tenant(
                &tenant_b,
                AgentConfig {
                    permission_profile: "full-access".into(),
                    ..accounting_agent_cfg("tenant-b", PROVIDER)
                },
            )
            .await
            .unwrap();
        kernel
            .send_message(agent_a.id, "exhaust tenant A")
            .await
            .expect("tenant A provider call");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        (tenant_a, tenant_b, agent_a.id, agent_b.id)
    };

    let context = Arc::new(SqliteContextManager::new(&db_path).expect("reopen durable store"));
    let kernel = Arc::new(
        AgentKernelImpl::with_context_manager_and_clock(context, &budgets, false, &[], clock)
            .expect("restart kernel"),
    );
    kernel.rehydrate_agents().await.expect("rehydrate agents");
    let (adapter, calls) = fixed_usage_adapter(PROVIDER, 50_000, 10_000);
    kernel
        .register_provider(adapter)
        .expect("register provider after restart");

    let blocked_error = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        kernel.send_message(agent_a, "same-epoch tenant quota must remain exhausted"),
    )
    .await
    .expect("tenant quota backpressure must not occupy turn admission")
    .unwrap_err();
    assert!(blocked_error.to_string().contains("quota exhausted"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    kernel
        .send_message(agent_b, "tenant B remains independent")
        .await
        .expect("tenant B provider call");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    assert_eq!(
        durable_cgroup_tokens(&db_path, 11, &format!("/tenant/{tenant_a}")),
        u64::from(ACTUAL_TOKENS)
    );
    assert_eq!(
        durable_cgroup_tokens(&db_path, 11, &format!("/tenant/{tenant_b}")),
        u64::from(ACTUAL_TOKENS)
    );

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

/// Graceful shutdown follows a different lifecycle path (agents become
/// terminal history), but its accounting state must restore with the same
/// exact global, per-agent, and per-tenant totals.
#[tokio::test(flavor = "multi_thread")]
async fn graceful_restart_restores_exact_global_agent_and_tenant_spend() {
    const PROVIDER: &str = "fixed-graceful-accounting";
    const PER_AGENT_MICROS: u64 = 37_000;

    let db_path = temp_db_path("budget_graceful");
    let data_dir = db_path.parent().unwrap();
    let first_config = accounting_config(data_dir, 1.0, 1.0);
    let (first_agent, second_agent) = {
        let kernel = AgentKernelImpl::from_config(&first_config).expect("first boot");
        let (adapter, calls) = fixed_usage_adapter(PROVIDER, 30, 7);
        kernel
            .register_provider(adapter)
            .expect("register provider");
        let first = kernel
            .create_agent_full(accounting_agent_cfg("graceful-one", PROVIDER))
            .await
            .expect("create first agent");
        let second = kernel
            .create_agent_full(accounting_agent_cfg("graceful-two", PROVIDER))
            .await
            .expect("create second agent");

        for agent in [first.id, second.id] {
            let output = kernel
                .send_message(agent, "record one exact charge")
                .await
                .expect("provider request");
            assert_eq!(output.usage.charged_cost_micros, PER_AGENT_MICROS);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        kernel.shutdown().await.expect("graceful shutdown");
        drop(kernel);
        (first.id, second.id)
    };

    // A different price on boot cannot alter the charges committed above.
    let restart_config = accounting_config(data_dir, 9.0, 1.0);
    let kernel = AgentKernelImpl::from_config(&restart_config).expect("restart");
    let snapshot = kernel
        .context_manager
        .load_budget_usage_snapshot()
        .expect("load exact usage snapshot");
    assert_eq!(snapshot.global_micros, PER_AGENT_MICROS * 2);
    assert_eq!(
        snapshot.per_agent_micros.get(&first_agent),
        Some(&PER_AGENT_MICROS)
    );
    assert_eq!(
        snapshot.per_agent_micros.get(&second_agent),
        Some(&PER_AGENT_MICROS)
    );
    assert_eq!(
        snapshot.per_tenant_micros.get(DEFAULT_TENANT),
        Some(&(PER_AGENT_MICROS * 2))
    );
    assert_eq!(kernel.budget_enforcer.global_spent_usd(), 0.074);
    assert_eq!(kernel.budget_enforcer.agent_spent_usd(first_agent), 0.037);
    assert_eq!(kernel.budget_enforcer.agent_spent_usd(second_agent), 0.037);
    assert_eq!(
        kernel.budget_enforcer.tenant_spent_usd(DEFAULT_TENANT),
        0.074
    );

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

fn token_pricing(input: f64, cached_input: f64, output: f64) -> TokenPricing {
    TokenPricing {
        input_usd_per_1k_tokens: input,
        cached_input_usd_per_1k_tokens: cached_input,
        output_usd_per_1k_tokens: output,
    }
}

/// Detailed prices resolve deterministically from the most-specific
/// provider/model entry down through both backwards-compatible scalar
/// fallbacks. Cached input remains a subset of input and is priced exactly once.
#[test]
fn detailed_pricing_precedence_and_zero_cache_rate_are_exact() {
    let mut budgets = BudgetConfig {
        usd_per_1k_tokens: 1.0,
        default_token_pricing: Some(token_pricing(2.0, 0.0, 6.0)),
        ..BudgetConfig::default()
    };
    budgets.provider_pricing.insert("tiered".into(), 3.0);
    budgets
        .provider_token_pricing
        .insert("tiered".into(), token_pricing(4.0, 0.5, 8.0));
    budgets.provider_model_token_pricing.insert(
        "tiered".into(),
        std::collections::HashMap::from([("exact-model".into(), token_pricing(5.0, 0.25, 10.0))]),
    );
    budgets
        .provider_pricing
        .insert("legacy-provider".into(), 3.0);

    let enforcer = BudgetEnforcer::from_config(&budgets);
    let usage = LlmUsage::reported(1_000, 500, 600);

    // (400 uncached input × $5 + 600 cached input × $0.25
    //  + 500 output × $10) / 1000 = $7.15.
    assert_eq!(enforcer.cost_of_usage("tiered", "exact-model", usage), 7.15);
    // The provider-level detailed rate outranks the legacy provider scalar.
    assert_eq!(enforcer.cost_of_usage("tiered", "other-model", usage), 5.9);
    // A legacy provider scalar still prices total input + output tokens.
    assert_eq!(
        enforcer.cost_of_usage("legacy-provider", "any-model", usage),
        4.5
    );
    // Detailed default outranks the legacy global scalar. A zero cache rate is
    // valid: (400 × $2 + 600 × $0 + 500 × $6) / 1000 = $3.80.
    assert_eq!(
        enforcer.cost_of_usage("unconfigured", "any-model", usage),
        3.8
    );

    budgets.default_token_pricing = None;
    let legacy_global = BudgetEnforcer::from_config(&budgets);
    assert_eq!(
        legacy_global.cost_of_usage("unconfigured", "any-model", usage),
        1.5
    );
}

/// The full executor and durable ledger must use provider/model-specific
/// input/output/cache rates and persist the exact rounded micro-dollar charge.
/// Restart rehydration must consume that immutable charge rather than repricing
/// the historical token counts with the new live configuration.
#[tokio::test(flavor = "multi_thread")]
async fn detailed_provider_model_charge_persists_exactly_without_restart_repricing() {
    const PROVIDER: &str = "detailed-provider";
    const MODEL: &str = "priced-model-v2";
    const CHARGE_MICROS: u64 = 1_850_000;

    let db_path = temp_db_path("detailed_pricing");
    let data_dir = db_path.parent().unwrap();
    let mut first_config = accounting_config(data_dir, 99.0, 10.0);
    first_config
        .budgets
        .provider_pricing
        .insert(PROVIDER.into(), 88.0);
    first_config
        .budgets
        .provider_token_pricing
        .insert(PROVIDER.into(), token_pricing(77.0, 66.0, 55.0));
    first_config.budgets.provider_model_token_pricing.insert(
        PROVIDER.into(),
        std::collections::HashMap::from([(MODEL.into(), token_pricing(1.5, 0.25, 4.0))]),
    );

    let agent_id = {
        let kernel = AgentKernelImpl::from_config(&first_config).expect("first boot");
        let (adapter, calls) = detailed_usage_adapter(PROVIDER, MODEL, 600, 300, 200);
        kernel
            .register_provider(adapter)
            .expect("register detailed provider");
        let agent = kernel
            .create_agent_full(accounting_agent_cfg("detailed-accounting", PROVIDER))
            .await
            .expect("create detailed accounting agent");

        let output = kernel
            .send_message(agent.id, "persist one detailed token charge")
            .await
            .expect("priced provider request");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(output.usage.charged_cost_micros, CHARGE_MICROS);

        let durable = kernel
            .context_manager
            .latest_usage(agent.id)
            .expect("durable detailed usage row");
        assert_eq!(durable.input_tokens, 600);
        assert_eq!(durable.output_tokens, 300);
        assert_eq!(durable.cached_tokens, 200);
        assert_eq!(durable.provider, PROVIDER);
        assert_eq!(durable.model, MODEL);
        assert_eq!(durable.cost_micros, CHARGE_MICROS);

        drop(kernel);
        agent.id
    };

    let mut restart_config = accounting_config(data_dir, 0.001, 10.0);
    restart_config.budgets.provider_model_token_pricing.insert(
        PROVIDER.into(),
        std::collections::HashMap::from([(MODEL.into(), token_pricing(999.0, 999.0, 999.0))]),
    );
    let restarted = AgentKernelImpl::from_config(&restart_config).expect("restart");
    let snapshot = restarted
        .context_manager
        .load_budget_usage_snapshot()
        .expect("load exact detailed usage snapshot");
    assert_eq!(snapshot.global_micros, CHARGE_MICROS);
    assert_eq!(
        snapshot.per_agent_micros.get(&agent_id),
        Some(&CHARGE_MICROS)
    );
    assert_eq!(restarted.budget_enforcer.global_spent_usd(), 1.85);

    drop(restarted);
    std::fs::remove_dir_all(data_dir).ok();
}

/// Existing scalar budget TOML remains accepted and follows its established
/// total-token formula when none of the new detailed tables are configured.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_scalar_pricing_toml_remains_compatible_end_to_end() {
    const PROVIDER: &str = "legacy-toml-provider";
    const CHARGE_MICROS: u64 = 4_000_000;

    let budgets: BudgetConfig = toml::from_str(
        r#"
usd_per_1k_tokens = 1.0
max_usd = 10.0

[provider_pricing]
legacy-toml-provider = 4.0
"#,
    )
    .expect("legacy scalar budget config remains valid");
    assert!(budgets.default_token_pricing.is_none());
    assert!(budgets.provider_token_pricing.is_empty());
    assert!(budgets.provider_model_token_pricing.is_empty());

    let db_path = temp_db_path("legacy_scalar_pricing");
    let data_dir = db_path.parent().unwrap();
    let config = Config {
        data_dir: data_dir.to_path_buf(),
        budgets,
        ..Config::default()
    };
    let kernel = AgentKernelImpl::from_config(&config).expect("boot from legacy pricing config");
    let (adapter, calls) = detailed_usage_adapter(PROVIDER, "legacy-model", 600, 400, 500);
    kernel
        .register_provider(adapter)
        .expect("register legacy provider");
    let agent = kernel
        .create_agent_full(accounting_agent_cfg("legacy-pricing", PROVIDER))
        .await
        .expect("create legacy pricing agent");

    let output = kernel
        .send_message(agent.id, "charge using legacy blended pricing")
        .await
        .expect("legacy priced provider request");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(output.usage.charged_cost_micros, CHARGE_MICROS);
    assert_eq!(
        kernel
            .context_manager
            .latest_usage(agent.id)
            .expect("legacy durable usage row")
            .cost_micros,
        CHARGE_MICROS
    );

    drop(kernel);
    std::fs::remove_dir_all(data_dir).ok();
}

/// Operator-supplied detailed prices are a policy boundary. Negative, NaN, and
/// infinite rates must reject startup rather than silently becoming free or
/// otherwise weakening a configured USD ceiling.
#[test]
fn invalid_detailed_pricing_fails_closed_at_kernel_startup() {
    for invalid in [-1.0, f64::NAN, f64::INFINITY] {
        let db_path = temp_db_path("invalid_detailed_pricing");
        let data_dir = db_path.parent().unwrap();
        let mut config = Config {
            data_dir: data_dir.to_path_buf(),
            ..Config::default()
        };
        config.budgets.default_token_pricing = Some(token_pricing(invalid, 0.0, 1.0));
        let error = AgentKernelImpl::from_config(&config)
            .err()
            .expect("invalid detailed pricing must reject startup");
        assert!(
            error.to_string().contains("pricing"),
            "startup error should identify pricing, got {error}"
        );
        std::fs::remove_dir_all(data_dir).ok();
    }
}
