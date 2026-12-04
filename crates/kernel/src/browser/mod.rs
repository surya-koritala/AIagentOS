//! Browser control: the kernel half of the `ResourceType::Browser` provider.
//!
//! Linux analogue: a device class with a pluggable low-level driver (the
//! input core in `drivers/input` and its hardware drivers). The kernel owns
//! the "device node" — one browser session per agent — and everything that is
//! policy: which hosts the browser may reach, how a page is presented to the
//! model, how an action is classified, and whether it needs an approval. The
//! hardware-specific part — speaking the DevTools protocol to a Chromium
//! process — is a [`BrowserDriver`] supplied from outside the kernel crate
//! (`starlings-resources`, feature `browser`). Without a driver, or without a
//! browser executable, every browser tool answers "browser unavailable".
//!
//! Enforcement points, in the order a call meets them:
//!
//! 1. the syscall gate (capability, MAC, and — for consequential actions —
//!    an exact single-use approval whose contract covers the kernel-computed
//!    [`ActionContext`]; see [`BrowserManager::assess`]);
//! 2. the domain policy on the top-level URL
//!    ([`EgressPolicy::check_target`]);
//! 3. the per-session egress proxy every byte of browser traffic goes
//!    through, which applies the same [`EgressPolicy`] to subresources,
//!    redirects, workers and the browser's own background requests;
//! 4. a re-check of the element against the live page immediately before the
//!    action is performed.

pub mod action;
pub mod outline;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

pub use action::{classify, ActionClass, ActionContext, ActionVerb, Classification, ElementFacts};
pub use outline::AxNode;

use crate::netfilter::{
    EgressDecision, EgressPolicy, EgressProxyContext, EgressResolver, LoopbackEgressProxy,
    SystemResolver,
};
use crate::observability::{AgentAction, ObservabilityEngine};
use crate::resources::{ResourceProvider, ResourceType};
use crate::sandbox::SandboxManager;
use crate::tools::{ApprovalPolicy, CallAssessment, CallAssessor};
use crate::{AgentId, ResourceError};

/// Marker placed on every result that carries page-derived text.
pub const UNTRUSTED_WEB_CONTENT: &str = "untrusted_web_content";
/// Environment variable naming the browser executable when the configuration
/// does not.
pub const BROWSER_EXECUTABLE_ENV: &str = "STARLINGS_BROWSER_EXECUTABLE";
/// Name of the request parameter that carries the kernel-computed action
/// context. A value supplied by the caller is always overwritten.
pub const ACTION_CONTEXT_PARAMETER: &str = "action_context";
/// Workspace directory screenshots are written to.
pub const SCREENSHOT_DIRECTORY: &str = "browser-screenshots";

const MAX_URL_BYTES: usize = 4 * 1024;
const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_READ_CHARS: usize = 16 * 1024;
const MAX_FACT_NODES: usize = 250;
const MAX_BLOCKED_REPORTED: usize = 32;
const MAX_WAIT: Duration = Duration::from_secs(15);
const DEFAULT_WAIT: Duration = Duration::from_secs(5);
const DRIVER_TIMEOUT: Duration = Duration::from_secs(20);

/// Browser operations the provider implements, with whether each is
/// read-only. This is the single list the tool table, the profile rules and
/// the provider share.
pub const BROWSER_OPERATIONS: &[(&str, bool)] = &[
    ("navigate", true),
    ("back", true),
    ("snapshot", true),
    ("read", true),
    ("wait", true),
    ("screenshot", true),
    ("click", false),
    ("type", false),
    ("select", false),
    ("press", false),
];

/// Whether `operation` acts on a page element and is therefore classified per
/// call: the gate asks for an approval exactly when the action is
/// consequential.
pub fn is_classified_operation(operation: &str) -> bool {
    matches!(operation, "click" | "type" | "select" | "press")
}

/// Whether `operation` neither changes page state nor sends anything beyond
/// a GET.
pub fn is_read_only_operation(operation: &str) -> bool {
    BROWSER_OPERATIONS
        .iter()
        .any(|(name, read_only)| *name == operation && *read_only)
}

/// Keys `browser_press` accepts. Enter and Space activate an element and so
/// need a `ref`.
pub const PRESSABLE_KEYS: &[&str] = &[
    "Enter",
    "Space",
    "Tab",
    "Escape",
    "Backspace",
    "Delete",
    "ArrowUp",
    "ArrowDown",
    "ArrowLeft",
    "ArrowRight",
    "Home",
    "End",
    "PageUp",
    "PageDown",
];

/// MAC rules that allow the `browser` action for the given permission
/// profiles. The default MAC policy has no such rule, so browser use is
/// switched on per profile by adding these (or the equivalent lines in a
/// policy file).
pub fn mac_allow_rules<'a>(
    profiles: impl IntoIterator<Item = &'a str>,
) -> Vec<crate::mac::PolicyRule> {
    profiles
        .into_iter()
        .map(|profile| crate::mac::PolicyRule {
            subject: format!("profile:{profile}"),
            action: crate::tools::SecurityAction::BrowserAutomation
                .as_str()
                .to_string(),
            object: "*".into(),
            decision: "allow".into(),
        })
        .collect()
}

/// Operator configuration for browser use (`[browser]` in `config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserSettings {
    /// Whether agents may use the browser at all. Off by default.
    pub enabled: bool,
    /// Path of the Chromium/Chrome executable. Falls back to the
    /// `STARLINGS_BROWSER_EXECUTABLE` environment variable. A browser is
    /// never downloaded.
    pub executable: Option<PathBuf>,
    /// Hosts the browser may reach (`example.com`, `*.example.com`, or an
    /// explicitly allowed IP literal). Empty allows nothing.
    pub allowed_hosts: Vec<String>,
    /// Hosts that are always refused. Deny wins over allow.
    pub denied_hosts: Vec<String>,
    /// Ports the browser may reach. Empty selects 80 and 443.
    pub allowed_ports: Vec<u16>,
    /// Seconds of inactivity after which an agent's browser is closed.
    pub idle_timeout_secs: u64,
    /// Launch Chromium without its own OS sandbox. Needed only where
    /// Chromium cannot create one (for example as root in a container);
    /// leave off elsewhere.
    pub no_sandbox: bool,
}

impl Default for BrowserSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            executable: None,
            allowed_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            allowed_ports: Vec::new(),
            idle_timeout_secs: 300,
            no_sandbox: false,
        }
    }
}

impl BrowserSettings {
    /// The domain policy these settings describe.
    pub fn policy(&self) -> EgressPolicy {
        EgressPolicy::new(
            self.allowed_hosts.iter().cloned(),
            self.denied_hosts.iter().cloned(),
            self.allowed_ports.iter().copied(),
        )
    }

    fn resolved_executable(&self) -> Option<PathBuf> {
        self.executable.clone().or_else(|| {
            std::env::var_os(BROWSER_EXECUTABLE_ENV)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
    }
}

/// What a driver needs to start one isolated browser.
#[derive(Debug, Clone)]
pub struct BrowserLaunch {
    /// Browser executable.
    pub executable: PathBuf,
    /// Empty, private profile directory for this session.
    pub profile_dir: PathBuf,
    /// Address of the kernel's egress proxy. The driver must route **all**
    /// browser traffic, including loopback, through it.
    pub proxy: std::net::SocketAddr,
    /// Disable Chromium's own OS sandbox (see [`BrowserSettings::no_sandbox`]).
    pub no_sandbox: bool,
}

/// Where a page is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageLocation {
    /// Current URL.
    pub url: String,
    /// Document title.
    pub title: String,
    /// Identity of the loaded document; changes on every navigation.
    pub document: String,
}

/// One element as it is on the live page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveElement {
    /// Accessibility role.
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// DOM facts.
    pub facts: ElementFacts,
}

/// Low-level browser driver. Implementations speak to a real browser; the
/// kernel never does.
#[async_trait::async_trait]
pub trait BrowserDriver: Send + Sync {
    /// Start a browser with one page, isolated as `launch` describes.
    async fn launch(&self, launch: BrowserLaunch) -> Result<Arc<dyn BrowserPage>, String>;
}

/// One page of a launched browser. Elements are addressed by backend DOM
/// node id, never by coordinates or selectors.
#[async_trait::async_trait]
pub trait BrowserPage: Send + Sync {
    /// Navigate the page and wait for the load.
    async fn navigate(&self, url: &str) -> Result<(), String>;
    /// Go back one history entry. `false` when there is none.
    async fn back(&self) -> Result<bool, String>;
    /// Current URL, title and document identity.
    async fn location(&self) -> Result<PageLocation, String>;
    /// The main frame's accessibility tree, in document order.
    async fn accessibility_tree(&self) -> Result<Vec<AxNode>, String>;
    /// DOM facts of one element.
    async fn element_facts(&self, node: i64) -> Result<ElementFacts, String>;
    /// Role, name and DOM facts of one element, read from the live page.
    async fn element(&self, node: i64) -> Result<LiveElement, String>;
    /// Click the element.
    async fn click(&self, node: i64) -> Result<(), String>;
    /// Replace the element's text; with `submit`, then submit its form.
    async fn type_text(&self, node: i64, text: &str, submit: bool) -> Result<(), String>;
    /// Choose the option whose value or label is `value`; returns the
    /// selected option's label.
    async fn select(&self, node: i64, value: &str) -> Result<String, String>;
    /// Press `key`, after focusing `node` when given.
    async fn press(&self, node: Option<i64>, key: &str) -> Result<(), String>;
    /// Visible text of the element, or of the page.
    async fn text(&self, node: Option<i64>, max_chars: usize) -> Result<String, String>;
    /// PNG of the element, or of the viewport.
    async fn screenshot(&self, node: Option<i64>) -> Result<Vec<u8>, String>;
    /// Close the browser and reap its process.
    async fn close(&self);
}

struct SnapshotElement {
    node: i64,
    role: String,
    name: String,
    facts: Option<ElementFacts>,
}

struct Snapshot {
    document: String,
    page_host: String,
    elements: HashMap<String, SnapshotElement>,
}

struct Live {
    page: Arc<dyn BrowserPage>,
    _proxy: LoopbackEgressProxy,
    profile_dir: PathBuf,
    policy: Arc<EgressPolicy>,
    refs: HashMap<i64, String>,
    refs_document: String,
    next_ref: u64,
    screenshots: u64,
}

impl Drop for Live {
    /// Remove the private profile. This also runs when a kernel is dropped
    /// without an orderly shutdown, so cookies never outlive the session.
    fn drop(&mut self) {
        if let Some(session) = self.profile_dir.parent() {
            let _ = std::fs::remove_dir_all(session);
            // The per-agent directory goes too once it is empty.
            if let Some(agent) = session.parent() {
                let _ = std::fs::remove_dir(agent);
            }
        }
    }
}

struct Slot {
    live: tokio::sync::Mutex<Option<Live>>,
    snapshot: Mutex<Option<Arc<Snapshot>>>,
    last_used: Mutex<Instant>,
    blocked: Arc<Mutex<VecDeque<String>>>,
}

impl Slot {
    fn new() -> Self {
        Self {
            live: tokio::sync::Mutex::new(None),
            snapshot: Mutex::new(None),
            last_used: Mutex::new(Instant::now()),
            blocked: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn touch(&self) {
        *lock(&self.last_used) = Instant::now();
    }

    fn drain_blocked(&self) -> Vec<String> {
        lock(&self.blocked).drain(..).collect()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unavailable(reason: &str) -> String {
    format!("browser unavailable: {reason}")
}

fn stale_ref(reference: &str) -> String {
    format!(
        "stale ref '{reference}': it is not part of the latest snapshot of the current page. Call browser_snapshot again and use a ref from its result."
    )
}

/// Host of `url`, with the port when it is not the scheme's default. Empty
/// when the URL has no host.
pub fn host_label(url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn parse_http_url(url: &str) -> Result<(reqwest::Url, String, u16), String> {
    if url.len() > MAX_URL_BYTES {
        return Err("URL is too long".into());
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| "URL is not valid".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http and https URLs can be opened".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URLs with embedded credentials are refused".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL has no host".to_string())?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL has no port".to_string())?;
    Ok((parsed, host, port))
}

fn verb_for(
    operation: &str,
    parameters: &serde_json::Value,
    role: &str,
    facts: Option<&ElementFacts>,
) -> ActionVerb {
    let text_entry = matches!(role, "textbox" | "searchbox" | "combobox" | "spinbutton")
        || facts.is_some_and(|facts| facts.tag == "textarea" || facts.editable);
    match operation {
        "type" => {
            if parameters
                .get("submit")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                ActionVerb::EnterAndSubmit
            } else {
                ActionVerb::Enter
            }
        }
        "select" => ActionVerb::Enter,
        "press" => match parameters.get("key").and_then(serde_json::Value::as_str) {
            Some("Enter") if text_entry => ActionVerb::EnterAndSubmit,
            Some("Enter" | "Space") => ActionVerb::Activate,
            _ => ActionVerb::Key,
        },
        _ => ActionVerb::Activate,
    }
}

fn build_context(
    verb: ActionVerb,
    page_url_host: &str,
    role: &str,
    name: &str,
    facts: &ElementFacts,
) -> ActionContext {
    ActionContext {
        verb,
        page_host: page_url_host.to_string(),
        role: role.to_string(),
        name: outline::bounded_label(name, outline::MAX_NAME_CHARS),
        input_type: facts.input_type.clone(),
        form_action_host: if facts.in_form {
            host_label(&facts.form_action)
        } else {
            String::new()
        },
        form_method: if facts.in_form {
            facts.form_method.clone()
        } else {
            String::new()
        },
        link_host: host_label(&facts.href),
        facts: facts.clone(),
    }
}

/// The value embedded in the gated request for one classified action.
fn assessment_value(
    context: Option<&ActionContext>,
    classification: &Classification,
) -> serde_json::Value {
    serde_json::json!({
        "class": classification.class.as_str(),
        "rule": classification.rule,
        "consequential": classification.class.is_consequential(),
        "element": context,
    })
}

fn assess_element(
    operation: &str,
    parameters: &serde_json::Value,
    page_host: &str,
    role: &str,
    name: &str,
    facts: Option<&ElementFacts>,
) -> (serde_json::Value, ActionClass) {
    match facts {
        Some(facts) => {
            let context = build_context(
                verb_for(operation, parameters, role, Some(facts)),
                page_host,
                role,
                name,
                facts,
            );
            let classification = classify(&context);
            (
                assessment_value(Some(&context), &classification),
                classification.class,
            )
        }
        None => {
            // No DOM facts: the element cannot be described, so the action
            // is consequential.
            let classification = Classification {
                class: ActionClass::Unknown,
                rule: "unknown.no-element-facts".into(),
            };
            let context = build_context(
                verb_for(operation, parameters, role, None),
                page_host,
                role,
                name,
                &ElementFacts::default(),
            );
            (
                assessment_value(Some(&context), &classification),
                classification.class,
            )
        }
    }
}

/// The action class a browser tool result starts with, read from a (possibly
/// truncated) result text. Browser results are JSON objects whose first key
/// is `action_class`.
pub fn action_class_of_result(result: &str) -> Option<&str> {
    let rest = result.strip_prefix("{\"action_class\":\"")?;
    let class = &rest[..rest.find('"')?];
    ActionClass::from_label(class).map(|_| class)
}

fn public_element(assessment: &serde_json::Value) -> serde_json::Value {
    let element = &assessment["element"];
    serde_json::json!({
        "role": element["role"],
        "name": element["name"],
        "page_host": element["page_host"],
        "input_type": element["input_type"],
        "form_action_host": element["form_action_host"],
        "link_host": element["link_host"],
    })
}

/// Per-agent browser sessions and the policy around them.
pub struct BrowserManager {
    driver: RwLock<Option<Arc<dyn BrowserDriver>>>,
    settings: RwLock<BrowserSettings>,
    sandbox: Arc<dyn SandboxManager>,
    audit: Arc<dyn ObservabilityEngine>,
    resolver: RwLock<Arc<dyn EgressResolver>>,
    slots: DashMap<AgentId, Arc<Slot>>,
}

impl BrowserManager {
    /// Build a manager with no driver and browser use disabled.
    pub fn new(sandbox: Arc<dyn SandboxManager>, audit: Arc<dyn ObservabilityEngine>) -> Arc<Self> {
        Arc::new(Self {
            driver: RwLock::new(None),
            settings: RwLock::new(BrowserSettings::default()),
            sandbox,
            audit,
            resolver: RwLock::new(Arc::new(SystemResolver)),
            slots: DashMap::new(),
        })
    }

    /// Install the low-level driver. The last installed driver is used for
    /// sessions started afterwards.
    pub fn install_driver(&self, driver: Arc<dyn BrowserDriver>) {
        *self
            .driver
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(driver);
    }

    /// Replace the operator settings. Running sessions keep the policy they
    /// were started with until they are closed.
    pub fn configure(&self, settings: BrowserSettings) {
        *self
            .settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
    }

    /// Replace the name resolver used by session proxies (tests).
    pub fn set_resolver(&self, resolver: Arc<dyn EgressResolver>) {
        *self
            .resolver
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = resolver;
    }

    /// Current operator settings.
    pub fn settings(&self) -> BrowserSettings {
        self.settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether browser tools can work: a driver is installed, browser use is
    /// enabled, and the configured executable exists. The error is the text
    /// returned to a caller.
    pub fn availability(&self) -> Result<PathBuf, String> {
        if self
            .driver
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
        {
            return Err(unavailable(
                "this build has no browser driver (build with the `browser` feature)",
            ));
        }
        let settings = self.settings();
        if !settings.enabled {
            return Err(unavailable(
                "browser use is not enabled (set `[browser] enabled = true`)",
            ));
        }
        let executable = settings.resolved_executable().ok_or_else(|| {
            unavailable(
                "no browser executable is configured (set `[browser] executable` or STARLINGS_BROWSER_EXECUTABLE); a browser is never downloaded",
            )
        })?;
        if !executable.is_file() {
            return Err(unavailable(
                "the configured browser executable was not found",
            ));
        }
        Ok(executable)
    }

    /// Whether `agent` currently has a running browser.
    pub async fn has_session(&self, agent: AgentId) -> bool {
        match self.slots.get(&agent).map(|slot| Arc::clone(slot.value())) {
            Some(slot) => slot.live.lock().await.is_some(),
            None => false,
        }
    }

    /// Close `agent`'s browser, if any, and remove its profile directory.
    pub async fn close_agent(&self, agent: AgentId) {
        let Some((_, slot)) = self.slots.remove(&agent) else {
            return;
        };
        lock(&slot.snapshot).take();
        let live = slot.live.lock().await.take();
        if let Some(live) = live {
            Self::close_live(live).await;
        }
    }

    /// Close every browser.
    pub async fn shutdown(&self) {
        let agents: Vec<AgentId> = self.slots.iter().map(|slot| *slot.key()).collect();
        for agent in agents {
            self.close_agent(agent).await;
        }
    }

    async fn close_live(live: Live) {
        let _ = tokio::time::timeout(DRIVER_TIMEOUT, live.page.close()).await;
        // Dropping the session removes the profile, after the browser exited.
        drop(live);
    }

    fn slot(&self, agent: AgentId) -> Arc<Slot> {
        Arc::clone(
            self.slots
                .entry(agent)
                .or_insert_with(|| Arc::new(Slot::new()))
                .value(),
        )
    }

    fn profile_root() -> PathBuf {
        std::env::temp_dir().join("starlings-browser")
    }

    async fn start(self: &Arc<Self>, agent: AgentId, slot: &Arc<Slot>) -> Result<Live, String> {
        let executable = self.availability()?;
        let driver = self
            .driver
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| unavailable("no browser driver is installed"))?;
        let settings = self.settings();
        let policy = Arc::new(settings.policy());
        let blocked = Arc::clone(&slot.blocked);
        let resolver = Arc::clone(
            &self
                .resolver
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let proxy = LoopbackEgressProxy::bind(EgressProxyContext {
            policy: Arc::clone(&policy),
            resolver,
            audit: Arc::new(move |decision: &EgressDecision| {
                if let Some(denial) = &decision.denial {
                    let mut blocked = lock(&blocked);
                    if blocked.len() >= MAX_BLOCKED_REPORTED {
                        blocked.pop_front();
                    }
                    blocked.push_back(format!("{}:{} ({denial})", decision.host, decision.port));
                }
            }),
        })
        .await
        .map_err(|_| unavailable("the egress proxy could not be started"))?;

        // One private directory per session, outside the workspace tree the
        // agent's file tools can read, so cookies and site data are not
        // reachable through `read_file`.
        let session_dir = Self::profile_root()
            .join(agent.to_string())
            .join(uuid::Uuid::new_v4().to_string());
        let profile_dir = session_dir.join("profile");
        std::fs::create_dir_all(&profile_dir)
            .map_err(|_| unavailable("the browser profile directory could not be created"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for directory in [Self::profile_root(), session_dir.clone()] {
                let _ =
                    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700));
            }
        }
        let launched = tokio::time::timeout(
            DRIVER_TIMEOUT,
            driver.launch(BrowserLaunch {
                executable,
                profile_dir: profile_dir.clone(),
                proxy: proxy.address(),
                no_sandbox: settings.no_sandbox,
            }),
        )
        .await
        .unwrap_or_else(|_| Err("browser launch timed out".into()));
        let page = match launched {
            Ok(page) => page,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&session_dir);
                return Err(unavailable(&error));
            }
        };

        let idle = Duration::from_secs(settings.idle_timeout_secs.max(1));
        let manager = Arc::downgrade(self);
        tokio::spawn(async move {
            let tick = (idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(15));
            loop {
                tokio::time::sleep(tick).await;
                let Some(manager) = manager.upgrade() else {
                    return;
                };
                if manager.reap_if_idle(agent, idle).await {
                    return;
                }
            }
        });

        Ok(Live {
            page,
            _proxy: proxy,
            profile_dir,
            policy,
            refs: HashMap::new(),
            refs_document: String::new(),
            next_ref: 1,
            screenshots: 0,
        })
    }

    /// Close the session when it has been idle for `idle`. Returns `true`
    /// when there is nothing left to watch.
    async fn reap_if_idle(&self, agent: AgentId, idle: Duration) -> bool {
        let Some(slot) = self.slots.get(&agent).map(|slot| Arc::clone(slot.value())) else {
            return true;
        };
        if lock(&slot.last_used).elapsed() < idle {
            return false;
        }
        let Ok(mut guard) = slot.live.try_lock() else {
            // An operation is running; it is not idle.
            return false;
        };
        lock(&slot.snapshot).take();
        if let Some(live) = guard.take() {
            Self::close_live(live).await;
        }
        true
    }

    fn log(&self, agent: AgentId, operation: &str, class: &str, page_host: &str, detail: &str) {
        self.audit.log_action(
            agent,
            AgentAction {
                id: uuid::Uuid::new_v4(),
                action_type: "browser_action".into(),
                description: format!(
                    "starlings.browser.action_class={class} operation={operation} page_host={page_host}{detail}"
                ),
                resources_accessed: vec![page_host.to_string()],
                reasoning: None,
                plan_context: None,
                timestamp: chrono::Utc::now(),
            },
        );
    }

    /// Run one browser operation for `agent`.
    pub async fn execute(
        self: &Arc<Self>,
        agent: AgentId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        if self.sandbox.get_sandbox_for_agent(agent).is_none() {
            return Err("browser use requires an agent sandbox".into());
        }
        let slot = self.slot(agent);
        let mut guard = slot.live.lock().await;
        slot.touch();
        let result = match operation {
            "navigate" => self.navigate(agent, &slot, &mut guard, parameters).await,
            _ => {
                // Everything else needs an open page; report unavailability
                // first so the cause is clear.
                self.availability()?;
                match guard.as_mut() {
                    None => Err("no page is open; call browser_navigate first".into()),
                    Some(live) => match operation {
                        "back" => self.back(agent, &slot, live).await,
                        "snapshot" => self.snapshot(agent, &slot, live).await,
                        "read" => self.read(agent, &slot, live, parameters).await,
                        "wait" => self.wait(agent, &slot, live, parameters).await,
                        "screenshot" => self.screenshot(agent, &slot, live, parameters).await,
                        "click" | "type" | "select" | "press" => {
                            self.act(agent, &slot, live, operation, parameters).await
                        }
                        other => Err(format!("unsupported browser operation '{other}'")),
                    },
                }
            }
        };
        slot.touch();
        result
    }

    async fn navigate(
        self: &Arc<Self>,
        agent: AgentId,
        slot: &Arc<Slot>,
        guard: &mut Option<Live>,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = parameters
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "'url' must be a string".to_string())?;
        let (parsed, host, port) = parse_http_url(url)?;
        // Check the policy before a browser is started or touched.
        self.availability()?;
        let policy = match guard.as_ref() {
            Some(live) => Arc::clone(&live.policy),
            None => Arc::new(self.settings().policy()),
        };
        if let Err(denial) = policy.check_target(&host, port) {
            self.log(
                agent,
                "navigate",
                "navigate",
                &host_label(url),
                " decision=denied",
            );
            return Err(format!(
                "navigation denied by the browser domain policy: {denial}"
            ));
        }
        if guard.is_none() {
            *guard = Some(self.start(agent, slot).await?);
        }
        let live = guard
            .as_mut()
            .ok_or_else(|| "browser did not start".to_string())?;
        lock(&slot.snapshot).take();
        slot.drain_blocked();
        tokio::time::timeout(DRIVER_TIMEOUT, live.page.navigate(parsed.as_str()))
            .await
            .unwrap_or_else(|_| Err("navigation timed out".into()))?;
        self.landed(agent, slot, live, "navigate").await
    }

    /// Report where the page ended up after a navigation, refusing a final
    /// location the policy denies (a redirect).
    async fn landed(
        &self,
        agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
        operation: &str,
    ) -> Result<serde_json::Value, String> {
        let location = live.page.location().await?;
        let blocked = slot.drain_blocked();
        if let Ok((_, host, port)) = parse_http_url(&location.url) {
            if let Err(denial) = live.policy.check_target(&host, port) {
                let _ = live.page.navigate("about:blank").await;
                self.log(
                    agent,
                    operation,
                    "navigate",
                    &host_label(&location.url),
                    " decision=denied",
                );
                return Err(format!(
                    "navigation was redirected to a host the browser domain policy denies: {denial}"
                ));
            }
        }
        self.log(agent, operation, "navigate", &host_label(&location.url), "");
        Ok(serde_json::json!({
            "action_class": ActionClass::Navigate.as_str(),
            "url": location.url,
            "title": outline::bounded_label(&location.title, 200),
            "blocked_requests": blocked,
            "trust": UNTRUSTED_WEB_CONTENT,
        }))
    }

    async fn back(
        &self,
        agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
    ) -> Result<serde_json::Value, String> {
        lock(&slot.snapshot).take();
        if !live.page.back().await? {
            return Err("there is no earlier page in this tab's history".into());
        }
        self.landed(agent, slot, live, "back").await
    }

    async fn snapshot(
        &self,
        agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
    ) -> Result<serde_json::Value, String> {
        let location = live.page.location().await?;
        let nodes = live.page.accessibility_tree().await?;
        let (entries, mut truncated) = outline::outline_entries(&nodes);
        if live.refs_document != location.document {
            live.refs.clear();
            live.refs_document = location.document.clone();
        }
        let page_host = host_label(&location.url);
        let mut elements = HashMap::new();
        let mut by_node: HashMap<i64, (String, Option<String>)> = HashMap::new();
        let mut described = 0_usize;
        for entry in &entries {
            let Some(node) = entry.dom_node else {
                continue;
            };
            if by_node.contains_key(&node) {
                continue;
            }
            let interactive = outline::is_interactive(&entry.role);
            let facts = if interactive && described < MAX_FACT_NODES {
                described += 1;
                live.page.element_facts(node).await.ok()
            } else {
                if interactive {
                    truncated = true;
                }
                None
            };
            if interactive && facts.is_none() {
                // Not referenceable: without facts every action on it would
                // need an approval that describes nothing.
                continue;
            }
            let reference = match live.refs.get(&node) {
                Some(reference) => reference.clone(),
                None => {
                    let reference = format!("e{}", live.next_ref);
                    live.next_ref += 1;
                    live.refs.insert(node, reference.clone());
                    reference
                }
            };
            let link_host = facts
                .as_ref()
                .map(|facts| host_label(&facts.href))
                .filter(|host| !host.is_empty());
            by_node.insert(node, (reference.clone(), link_host));
            elements.insert(
                reference,
                SnapshotElement {
                    node,
                    role: entry.role.clone(),
                    name: entry.name.clone(),
                    facts,
                },
            );
        }
        let (text, cut) = outline::render_outline(&entries, |entry| {
            match entry.dom_node.and_then(|node| by_node.get(&node)) {
                Some((reference, link_host)) => (Some(reference.clone()), link_host.clone()),
                None => (None, None),
            }
        });
        let node_count = text.lines().count();
        *lock(&slot.snapshot) = Some(Arc::new(Snapshot {
            document: location.document,
            page_host: page_host.clone(),
            elements,
        }));
        self.log(agent, "snapshot", "read", &page_host, "");
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "url": location.url,
            "title": outline::bounded_label(&location.title, 200),
            "outline": text,
            "node_count": node_count,
            "truncated": truncated || cut,
            "blocked_requests": slot.drain_blocked(),
            "trust": UNTRUSTED_WEB_CONTENT,
        }))
    }

    /// Resolve `reference` against the latest snapshot and the live page.
    async fn resolve(
        slot: &Arc<Slot>,
        live: &Live,
        reference: &str,
    ) -> Result<(Arc<Snapshot>, PageLocation), String> {
        let snapshot = lock(&slot.snapshot)
            .clone()
            .ok_or_else(|| stale_ref(reference))?;
        if !snapshot.elements.contains_key(reference) {
            return Err(stale_ref(reference));
        }
        let location = live.page.location().await?;
        if location.document != snapshot.document {
            return Err(stale_ref(reference));
        }
        Ok((snapshot, location))
    }

    async fn optional_node(
        slot: &Arc<Slot>,
        live: &Live,
        parameters: &serde_json::Value,
    ) -> Result<Option<i64>, String> {
        match parameters.get("ref") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(reference)) => {
                let (snapshot, _) = Self::resolve(slot, live, reference).await?;
                Ok(snapshot.elements.get(reference).map(|element| element.node))
            }
            Some(_) => Err("'ref' must be a string".into()),
        }
    }

    async fn read(
        &self,
        agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let node = Self::optional_node(slot, live, parameters).await?;
        let limit = parameters
            .get("max_chars")
            .and_then(serde_json::Value::as_u64)
            .map_or(MAX_READ_CHARS, |limit| {
                usize::try_from(limit)
                    .unwrap_or(MAX_READ_CHARS)
                    .clamp(1, MAX_READ_CHARS)
            });
        let text = live.page.text(node, limit + 1).await?;
        let truncated = text.chars().count() > limit;
        let text: String = text.chars().take(limit).collect();
        let location = live.page.location().await?;
        self.log(agent, "read", "read", &host_label(&location.url), "");
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "url": location.url,
            "text": text,
            "truncated": truncated,
            "trust": UNTRUSTED_WEB_CONTENT,
        }))
    }

    async fn wait(
        &self,
        _agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let started = Instant::now();
        let millis = |name: &str| {
            parameters
                .get(name)
                .and_then(serde_json::Value::as_u64)
                .map(Duration::from_millis)
        };
        if let Some(pause) = millis("ms") {
            tokio::time::sleep(pause.min(MAX_WAIT)).await;
            return Ok(serde_json::json!({
                "action_class": ActionClass::Read.as_str(),
                "waited_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "found": true,
            }));
        }
        let deadline = millis("timeout_ms").unwrap_or(DEFAULT_WAIT).min(MAX_WAIT);
        let wanted_text = parameters.get("text").and_then(serde_json::Value::as_str);
        let node = Self::optional_node(slot, live, parameters).await?;
        if wanted_text.is_none() && node.is_none() {
            return Err("give one of 'text', 'ref' or 'ms'".into());
        }
        let found = loop {
            let present = match (wanted_text, node) {
                (Some(text), _) => live
                    .page
                    .text(None, MAX_READ_CHARS * 4)
                    .await
                    .is_ok_and(|page| page.contains(text)),
                (None, Some(node)) => live.page.element(node).await.is_ok(),
                (None, None) => false,
            };
            if present || started.elapsed() >= deadline {
                break present;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "waited_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "found": found,
        }))
    }

    async fn screenshot(
        &self,
        agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        use base64::Engine;
        let node = Self::optional_node(slot, live, parameters).await?;
        let bytes = live.page.screenshot(node).await?;
        let sandbox = self
            .sandbox
            .get_sandbox_for_agent(agent)
            .ok_or_else(|| "browser use requires an agent sandbox".to_string())?;
        live.screenshots += 1;
        let relative = format!(
            "{SCREENSHOT_DIRECTORY}/screenshot-{:04}.png",
            live.screenshots
        );
        let denied = |_| "the screenshot could not be written to the workspace".to_string();
        let directory = self
            .sandbox
            .resolve_file_path(sandbox, std::path::Path::new(SCREENSHOT_DIRECTORY))
            .map_err(denied)?;
        // The directory may already exist.
        let _ = self.sandbox.execute_filesystem(
            sandbox,
            "create_dir",
            &serde_json::json!({"path": directory}),
        );
        let path = self
            .sandbox
            .resolve_file_path(sandbox, std::path::Path::new(&relative))
            .map_err(denied)?;
        self.sandbox
            .execute_filesystem(
                sandbox,
                "write_bytes",
                &serde_json::json!({
                    "path": path,
                    "data_base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
                }),
            )
            .map_err(denied)?;
        let location = live.page.location().await?;
        self.log(agent, "screenshot", "read", &host_label(&location.url), "");
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "path": relative,
            "bytes": bytes.len(),
            "sha256": crate::resources::opaque_identity(&bytes),
            "media_type": "image/png",
            "trust": UNTRUSTED_WEB_CONTENT,
        }))
    }

    async fn act(
        &self,
        agent: AgentId,
        slot: &Arc<Slot>,
        live: &mut Live,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        // The gate admitted this call against the context the kernel put in
        // the request. A request without one never passed the gate's
        // classification, so it does not run.
        let gated = parameters
            .get(ACTION_CONTEXT_PARAMETER)
            .filter(|context| context.is_object())
            .ok_or_else(|| "browser action has no kernel action context".to_string())?;
        let reference = parameters.get("ref").and_then(serde_json::Value::as_str);
        let before = live.page.location().await?;
        let (node, live_assessment) = match reference {
            Some(reference) => {
                let (snapshot, location) = Self::resolve(slot, live, reference).await?;
                let element = snapshot
                    .elements
                    .get(reference)
                    .ok_or_else(|| stale_ref(reference))?;
                // Recompute the context from the page as it is now.
                let current = live
                    .page
                    .element(element.node)
                    .await
                    .map_err(|_| stale_ref(reference))?;
                let facts = element.facts.as_ref().map(|_| &current.facts);
                let (assessment, _) = assess_element(
                    operation,
                    parameters,
                    &host_label(&location.url),
                    &current.role,
                    &current.name,
                    facts,
                );
                (Some(element.node), assessment)
            }
            None => (None, Self::assess_without_element(operation, parameters)?.0),
        };
        if &live_assessment != gated {
            return Err(
                "the element or page changed since the last snapshot, so the action was not performed. Call browser_snapshot again."
                    .into(),
            );
        }
        let class = gated["class"].as_str().unwrap_or("unknown").to_string();
        let page_host = host_label(&before.url);
        let mut result = serde_json::json!({
            "action_class": class,
            "rule": gated["rule"],
            "approval": if gated["consequential"] == true { "user" } else { "none" },
            "performed": operation,
            "trust": UNTRUSTED_WEB_CONTENT,
        });
        if node.is_some() {
            result["element"] = public_element(gated);
        }
        match (operation, node) {
            ("click", Some(node)) => live.page.click(node).await?,
            ("type", Some(node)) => {
                let text = parameters
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "'text' must be a string".to_string())?;
                if text.len() > MAX_INPUT_BYTES || text.contains('\0') {
                    return Err("'text' is too long or contains NUL".into());
                }
                let submit = parameters
                    .get("submit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                live.page.type_text(node, text, submit).await?;
                // The text is never echoed: only its size and digest.
                result["text_bytes"] = text.len().into();
                result["text_sha256"] = crate::resources::opaque_identity(text.as_bytes()).into();
                result["submitted"] = submit.into();
            }
            ("select", Some(node)) => {
                let value = parameters
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "'value' must be a string".to_string())?;
                let selected = live.page.select(node, value).await?;
                result["selected"] = outline::bounded_label(&selected, 200).into();
            }
            ("press", node) => {
                let key = parameters
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                live.page.press(node, key).await?;
                result["key"] = key.into();
            }
            _ => return Err(format!("browser_{operation} needs a 'ref'")),
        }
        let after = live.page.location().await?;
        let navigated = after.document != before.document;
        if navigated {
            lock(&slot.snapshot).take();
            if let Ok((_, host, port)) = parse_http_url(&after.url) {
                if live.policy.check_target(&host, port).is_err() {
                    let _ = live.page.navigate("about:blank").await;
                }
            }
        }
        result["url"] = after.url.into();
        result["navigated"] = navigated.into();
        result["blocked_requests"] = slot.drain_blocked().into();
        self.log(
            agent,
            operation,
            &class,
            &page_host,
            &format!(
                " role={} approval={}",
                gated["element"]["role"].as_str().unwrap_or("-"),
                result["approval"].as_str().unwrap_or("none")
            ),
        );
        Ok(result)
    }

    fn assess_without_element(
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<(serde_json::Value, ActionClass), String> {
        let key = parameters
            .get("key")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if operation != "press" {
            return Err(format!(
                "browser_{operation} needs a 'ref' from browser_snapshot"
            ));
        }
        if matches!(key, "Enter" | "Space") {
            return Err(format!(
                "browser_press with '{key}' activates an element: pass the element's 'ref'"
            ));
        }
        let classification = Classification {
            class: ActionClass::Input,
            rule: "key.no-element".into(),
        };
        Ok((
            assessment_value(None, &classification),
            classification.class,
        ))
    }
}

impl CallAssessor for BrowserManager {
    /// Classify one element action from the latest snapshot. Synchronous by
    /// design: it reads only what `browser_snapshot` cached, so approval
    /// grants, approval queries and execution all compute the same context.
    /// The live page is compared against it again before the action runs.
    fn assess(
        &self,
        agent: AgentId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<CallAssessment, String> {
        self.availability()?;
        if operation == "press" {
            let key = parameters
                .get("key")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if !PRESSABLE_KEYS.contains(&key) {
                return Err(format!(
                    "unsupported key '{key}'; supported keys: {}",
                    PRESSABLE_KEYS.join(", ")
                ));
            }
        }
        let (context, class) = match parameters.get("ref") {
            None | Some(serde_json::Value::Null) => {
                Self::assess_without_element(operation, parameters)?
            }
            Some(serde_json::Value::String(reference)) => {
                let snapshot = self
                    .slots
                    .get(&agent)
                    .and_then(|slot| lock(&slot.snapshot).clone())
                    .ok_or_else(|| stale_ref(reference))?;
                let element = snapshot
                    .elements
                    .get(reference)
                    .ok_or_else(|| stale_ref(reference))?;
                assess_element(
                    operation,
                    parameters,
                    &snapshot.page_host,
                    &element.role,
                    &element.name,
                    element.facts.as_ref(),
                )
            }
            Some(_) => return Err("'ref' must be a string".into()),
        };
        // Text typed under a consequential class (a password, a card number,
        // a message being sent) is shown to observers as a digest only.
        let secret = operation == "type" && class.is_consequential();
        Ok(CallAssessment {
            context,
            approval: if class.is_consequential() {
                ApprovalPolicy::User
            } else {
                ApprovalPolicy::None
            },
            redact: if secret {
                vec!["text".into()]
            } else {
                Vec::new()
            },
        })
    }
}

/// `ResourceProvider` for [`ResourceType::Browser`].
pub struct BrowserResourceProvider {
    manager: Arc<BrowserManager>,
}

impl BrowserResourceProvider {
    /// Wrap the kernel's browser manager.
    pub fn new(manager: Arc<BrowserManager>) -> Self {
        Self { manager }
    }
}

#[async_trait::async_trait]
impl ResourceProvider for BrowserResourceProvider {
    fn resource_type(&self) -> ResourceType {
        ResourceType::Browser
    }

    fn supported_operations(&self) -> Vec<String> {
        BROWSER_OPERATIONS
            .iter()
            .map(|(operation, _)| (*operation).to_string())
            .collect()
    }

    async fn execute(
        &self,
        operation: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, ResourceError> {
        let agent = params
            .get("agent")
            .and_then(serde_json::Value::as_str)
            .and_then(|agent| uuid::Uuid::parse_str(agent).ok())
            .ok_or_else(|| {
                ResourceError::OperationFailed("browser request has no agent identity".into())
            })?;
        self.manager
            .execute(agent, operation, params)
            .await
            .map_err(ResourceError::OperationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_labels_keep_non_default_ports_only() {
        assert_eq!(host_label("https://example.com/a?b"), "example.com");
        assert_eq!(host_label("http://127.0.0.1:8080/"), "127.0.0.1:8080");
        assert_eq!(host_label("not a url"), "");
        assert_eq!(host_label(""), "");
    }

    #[test]
    fn only_http_urls_without_credentials_are_navigable() {
        assert!(parse_http_url("https://example.com/").is_ok());
        for refused in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,x",
            "chrome://settings",
            "https://user:pw@example.com/",
            "example.com",
        ] {
            assert!(parse_http_url(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_action_class_is_read_from_a_truncated_result() {
        assert_eq!(
            action_class_of_result("{\"action_class\":\"delete\",\"approval\":\"us"),
            Some("delete")
        );
        assert_eq!(action_class_of_result("{\"action_class\":\"bogus\"}"), None);
        assert_eq!(action_class_of_result("Tool failed"), None);
    }

    #[test]
    fn operation_tables_agree() {
        for (operation, read_only) in BROWSER_OPERATIONS {
            assert_eq!(is_read_only_operation(operation), *read_only);
            assert_eq!(is_classified_operation(operation), !*read_only);
        }
        assert!(!is_read_only_operation("upload"));
    }

    #[test]
    fn an_element_without_facts_is_unknown_and_consequential() {
        let (assessment, class) = assess_element(
            "click",
            &serde_json::json!({}),
            "example.com",
            "paragraph",
            "Hi",
            None,
        );
        assert_eq!(class, ActionClass::Unknown);
        assert_eq!(assessment["consequential"], true);
    }
}
