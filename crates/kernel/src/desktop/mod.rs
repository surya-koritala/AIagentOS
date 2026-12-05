//! Desktop control: the kernel half of the `ResourceType::Desktop` provider.
//!
//! Linux analogue: the input subsystem and seat management. The kernel owns
//! the *seat* — at most one agent drives the desktop at a time, as logind
//! hands a seat's input devices to one session — and everything that is
//! policy: which applications may be controlled, how a window is presented to
//! the model, how an action is classified, whether it needs an approval, how
//! many actions a minute are allowed, and the kill switch. The part that
//! touches the operating system's accessibility bus and synthesises input
//! (the `evdev`/`uinput` side) is a [`DesktopDriver`]. In production that
//! driver is a separate helper process ([`helper::HelperLauncher`], speaking
//! [`protocol`]) so the operating system's accessibility permission attaches
//! to one small binary and killing it halts every UI action.
//!
//! Layering, most structured first:
//!
//! 1. named-element actions on the accessibility tree (`ui_tree`, `ui_act`);
//! 2. vision grounding ([`grounding::Grounder`]) whose coordinates are
//!    resolved back to named elements (`ui_locate`);
//! 3. raw pointer and keyboard input (`ui_click_at`, `ui_type_text`,
//!    `ui_key`), off unless `[desktop] raw_input = true`.
//!
//! Enforcement points, in the order a call meets them:
//!
//! 1. the syscall gate (capability, MAC action `desktop`, and — for
//!    consequential actions — an exact single-use approval whose contract
//!    covers the kernel-computed [`DesktopActionContext`]);
//! 2. availability: driver installed, enabled, not stopped, and an
//!    interactive approver or an isolated session;
//! 3. the application policy ([`action::app_policy`]);
//! 4. the seat, the action rate limit and the maximum run duration;
//! 5. a re-check of the window and element against the live desktop
//!    immediately before the action is performed.

pub mod action;
pub mod grounding;
pub mod helper;
pub mod protocol;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

pub use action::{
    app_policy, classify, ActionClass, AppDenial, Classification, DesktopActionContext,
    DesktopVerb, ValueKind,
};
pub use grounding::{
    Candidate, CoordinateFormat, CoordinateHint, Grounder, Screenshot, ScriptedGrounder,
};

use crate::browser::outline::bounded_label;
use crate::connector::ImagePart;
use crate::observability::{AgentAction, ObservabilityEngine};
use crate::resources::{ResourceProvider, ResourceType};
use crate::sandbox::SandboxManager;
use crate::tools::{ApprovalPolicy, CallAssessment, CallAssessor};
use crate::vision::AttachmentStore;
use crate::{AgentId, ResourceError};

/// Marker placed on every result that carries text read from the screen.
pub const UNTRUSTED_SCREEN_CONTENT: &str = "untrusted_screen_content";
/// Environment variable naming the helper executable when the configuration
/// does not.
pub const DESKTOP_HELPER_ENV: &str = "STARLINGS_DESKTOP_HELPER";
/// File name of the helper executable.
pub const DESKTOP_HELPER_BINARY: &str = "starlings-desktop-helper";
/// Name of the request parameter that carries the kernel-computed action
/// context. A value supplied by the caller is always overwritten.
pub const ACTION_CONTEXT_PARAMETER: &str = crate::browser::ACTION_CONTEXT_PARAMETER;
/// Workspace directory screenshots are written to.
pub const SCREENSHOT_DIRECTORY: &str = "desktop-screenshots";

const MAX_TREE_DEPTH: usize = 12;
const MAX_TREE_NODES: usize = 400;
const MAX_OUTLINE_BYTES: usize = 24 * 1024;
const MAX_NAME_CHARS: usize = 120;
const MAX_VALUE_CHARS: usize = 80;
const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_READ_CHARS: usize = 16 * 1024;
const MAX_INSTRUCTION_BYTES: usize = 1024;
const MAX_SCREENSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_CANDIDATES: usize = 8;
const UNRESOLVED_REGION: u32 = 96;
const DRIVER_TIMEOUT: Duration = Duration::from_secs(20);

/// Desktop operations the provider implements, with whether each is
/// read-only. This is the single list the tool table, the profile rules and
/// the provider share.
pub const DESKTOP_OPERATIONS: &[(&str, bool)] = &[
    ("apps", true),
    ("tree", true),
    ("read", true),
    ("screenshot", true),
    ("locate", true),
    ("act", false),
    ("focus", false),
    ("click_at", false),
    ("type_text", false),
    ("key", false),
];

/// Operations that synthesise pointer or keyboard input. They exist only
/// while `[desktop] raw_input = true`.
pub const RAW_INPUT_OPERATIONS: &[&str] = &["click_at", "type_text", "key"];

/// Whether `operation` changes desktop state and is therefore classified per
/// call: the gate asks for an approval exactly when the action is
/// consequential.
pub fn is_classified_operation(operation: &str) -> bool {
    DESKTOP_OPERATIONS
        .iter()
        .any(|(name, read_only)| *name == operation && !*read_only)
}

/// Whether `operation` only reads the desktop.
pub fn is_read_only_operation(operation: &str) -> bool {
    DESKTOP_OPERATIONS
        .iter()
        .any(|(name, read_only)| *name == operation && *read_only)
}

/// Roles that only group other elements. They get no ref, and a point that
/// lands on nothing deeper is unresolved.
pub const CONTAINER_ROLES: &[&str] = &[
    "",
    "application",
    "frame",
    "window",
    "dialog",
    "alert",
    "file chooser",
    "filler",
    "panel",
    "layered pane",
    "root pane",
    "glass pane",
    "scroll pane",
    "split pane",
    "viewport",
    "canvas",
    "drawing area",
    "section",
    "unknown",
    "redundant object",
];

/// MAC rules that allow the `desktop` action for the given permission
/// profiles. The default MAC policy has no such rule, so desktop control is
/// switched on per profile by adding these (or the equivalent lines in a
/// policy file).
pub fn mac_allow_rules<'a>(
    profiles: impl IntoIterator<Item = &'a str>,
) -> Vec<crate::mac::PolicyRule> {
    profiles
        .into_iter()
        .map(|profile| crate::mac::PolicyRule {
            subject: format!("profile:{profile}"),
            action: crate::tools::SecurityAction::DesktopAutomation
                .as_str()
                .to_string(),
            object: "*".into(),
            decision: "allow".into(),
        })
        .collect()
}

/// Which graphical session the helper drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopSessionMode {
    /// The user's own session. Needs an interactive approver.
    #[default]
    Current,
    /// A separate display with its own session and accessibility bus,
    /// started for the helper. Required for unattended runs.
    Isolated,
}

/// Vision grounding configuration (`[desktop.grounding]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GroundingSettings {
    /// Registered provider that serves the grounding model. Unset disables
    /// `ui_locate`.
    pub provider: Option<String>,
    /// Model name sent to an OpenAI-compatible endpoint.
    pub model: Option<String>,
    /// Base URL of an OpenAI-compatible endpoint (`…/v1`). When set, entry
    /// points register a dedicated provider for it under `provider`.
    pub base_url: Option<String>,
    /// Grounding calls allowed per minute, across all agents.
    pub max_calls_per_minute: u32,
    /// The coordinate convention the grounding model is asked for and
    /// read in (`auto`, `normalized_1000`, `normalized_1`, `pixels`). With
    /// `auto` the convention comes from `coordinate_hints`, then the shipped
    /// hint table, then one calibration request per model.
    pub coordinate_format: grounding::CoordinateFormat,
    /// Conventions by model id pattern, checked before the shipped table
    /// (`[[desktop.grounding.coordinate_hints]]`).
    pub coordinate_hints: Vec<grounding::CoordinateHint>,
}

impl Default for GroundingSettings {
    fn default() -> Self {
        Self {
            provider: None,
            model: None,
            base_url: None,
            max_calls_per_minute: 10,
            coordinate_format: grounding::CoordinateFormat::Auto,
            coordinate_hints: Vec::new(),
        }
    }
}

/// Operator configuration for desktop control (`[desktop]` in `config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopSettings {
    /// Whether agents may control the desktop at all. Off by default.
    pub enabled: bool,
    /// Path of the helper executable. Falls back to the
    /// `STARLINGS_DESKTOP_HELPER` environment variable, then to
    /// `starlings-desktop-helper` beside the running executable.
    pub helper: Option<PathBuf>,
    /// Applications that may be controlled, by accessibility application
    /// name. Empty (the default) allows nothing.
    pub allowed_apps: Vec<String>,
    /// Applications that are always refused. Deny wins over allow.
    pub denied_apps: Vec<String>,
    /// Applications in which raw input that resolves to no named element
    /// may run without an approval (canvas applications).
    pub allow_unresolved_in: Vec<String>,
    /// Whether the raw pointer and keyboard tools exist. Off by default.
    pub raw_input: bool,
    /// Which graphical session the helper drives.
    pub session: DesktopSessionMode,
    /// Changing actions allowed per minute.
    pub max_actions_per_minute: u32,
    /// Seconds one agent may hold the desktop before every further call is
    /// refused until an operator resumes desktop control.
    pub max_run_secs: u64,
    /// Vision grounding.
    pub grounding: GroundingSettings,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            helper: None,
            allowed_apps: Vec::new(),
            denied_apps: Vec::new(),
            allow_unresolved_in: Vec::new(),
            raw_input: false,
            session: DesktopSessionMode::Current,
            max_actions_per_minute: 30,
            max_run_secs: 900,
            grounding: GroundingSettings::default(),
        }
    }
}

impl DesktopSettings {
    /// The helper executable these settings select, if any exists on disk.
    pub fn resolved_helper(&self) -> Option<PathBuf> {
        self.helper
            .clone()
            .or_else(|| {
                std::env::var_os(DESKTOP_HELPER_ENV)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                let sibling = std::env::current_exe()
                    .ok()?
                    .parent()?
                    .join(DESKTOP_HELPER_BINARY);
                sibling.is_file().then_some(sibling)
            })
    }

    fn unresolved_allowed(&self, app: &str) -> bool {
        let key = crate::browser::action::normalize_label(app);
        self.allow_unresolved_in
            .iter()
            .any(|entry| crate::browser::action::normalize_label(entry) == key)
    }
}

/// A rectangle in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Rect {
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
    /// Width.
    pub w: u32,
    /// Height.
    pub h: u32,
}

impl Rect {
    /// Whether the point is inside the rectangle.
    pub fn contains(&self, x: i32, y: i32) -> bool {
        let right = i64::from(self.x) + i64::from(self.w);
        let bottom = i64::from(self.y) + i64::from(self.h);
        x >= self.x && y >= self.y && i64::from(x) < right && i64::from(y) < bottom
    }

    /// Whether the two rectangles share any pixel.
    pub fn intersects(&self, other: &Rect) -> bool {
        let overlap = |a: i32, a_len: u32, b: i32, b_len: u32| {
            i64::from(a) < i64::from(b) + i64::from(b_len)
                && i64::from(b) < i64::from(a) + i64::from(a_len)
        };
        self.w > 0
            && self.h > 0
            && other.w > 0
            && other.h > 0
            && overlap(self.x, self.w, other.x, other.w)
            && overlap(self.y, self.h, other.y, other.h)
    }

    fn area(&self) -> u64 {
        u64::from(self.w) * u64::from(self.h)
    }
}

/// One top-level window of a running application.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppWindow {
    /// Driver-assigned window id, stable while the window exists.
    pub id: String,
    /// Application name as the accessibility bus reports it.
    pub app: String,
    /// Window title.
    pub title: String,
    /// Accessibility role of the window (`frame`, `dialog`, `file chooser`).
    pub role: String,
    /// Process id of the application (0 when unknown).
    pub pid: u32,
    /// Whether the window has keyboard focus.
    pub focused: bool,
    /// Window bounds in screen coordinates.
    pub bounds: Rect,
}

/// States of one user-interface element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiStates {
    /// The element reacts to input.
    pub enabled: bool,
    /// The element has keyboard focus.
    pub focused: bool,
    /// Checked state of a checkable element.
    pub checked: Option<bool>,
    /// The element is selected.
    pub selected: bool,
    /// Expanded state of an expandable element.
    pub expanded: Option<bool>,
    /// The element's text can be edited.
    pub editable: bool,
    /// The element hides its text (a password field).
    pub protected: bool,
}

/// One node of a window's accessibility tree.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiNode {
    /// Driver-assigned node id, stable while the element exists.
    pub id: u64,
    /// Depth below the window (the window's children are at depth 1).
    pub depth: u16,
    /// Accessibility role (`push button`, `text`, `menu item`).
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Current value or text, when the element has one. Drivers must leave
    /// this empty for protected fields.
    pub value: Option<String>,
    /// Element states.
    pub states: UiStates,
    /// Bounds relative to the window's top-left corner.
    pub bounds: Option<Rect>,
    /// Names of the accessibility actions the element offers.
    pub actions: Vec<String>,
}

/// A window and its accessibility tree, in document (pre-)order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiOutline {
    /// The window the tree belongs to, read at the same moment.
    pub window: AppWindow,
    /// Nodes in pre-order.
    pub nodes: Vec<UiNode>,
    /// Whether a limit cut the tree.
    pub truncated: bool,
}

/// Limits a driver applies while walking a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeLimits {
    /// Deepest level to descend to.
    pub max_depth: u16,
    /// Most nodes to return.
    pub max_nodes: u32,
}

/// An accessibility action on one named element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiAction {
    /// The element's default action (click, activate, toggle).
    Press,
    /// Replace the element's text or value.
    SetValue(String),
    /// Select the element within its container.
    Select,
    /// Give the element keyboard focus.
    Focus,
    /// Expand or collapse the element.
    Expand,
    /// Scroll the element into view.
    Scroll,
}

/// Synthesised input, the last-resort layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawInput {
    /// A primary-button click at window-relative coordinates.
    Click {
        /// Horizontal offset from the window's left edge.
        x: i32,
        /// Vertical offset from the window's top edge.
        y: i32,
    },
    /// Type text into whatever has keyboard focus.
    Text(String),
    /// Press one key chord, for example `["ctrl", "s"]`.
    Keys(Vec<String>),
}

/// Low-level desktop driver. Implementations speak to the operating system's
/// accessibility bus and input synthesis; the kernel never does. The trait
/// is platform-neutral: Linux AT-SPI, macOS `AXUIElement` and Windows UI
/// Automation all expose applications, windows, a tree of role/name/state
/// nodes and per-element actions.
#[async_trait::async_trait]
pub trait DesktopDriver: Send + Sync {
    /// Whether the driver can work in `session` right now (the helper
    /// executable exists, the platform is supported). The error is shown to
    /// the caller.
    fn availability(&self, _session: DesktopSessionMode) -> Result<(), String> {
        Ok(())
    }
    /// Make the driver ready for `session` (start the helper). Idempotent.
    async fn start(&self, _session: DesktopSessionMode) -> Result<(), String> {
        Ok(())
    }
    /// Top-level windows of running applications.
    async fn apps(&self) -> Result<Vec<AppWindow>, String>;
    /// The accessibility tree of one window.
    async fn tree(&self, window: &str, limits: TreeLimits) -> Result<UiOutline, String>;
    /// One node of the latest tree, read again from the live element. An
    /// error means the element is gone.
    async fn node(&self, window: &str, node: u64) -> Result<UiNode, String>;
    /// Perform an accessibility action on a node.
    async fn act(&self, window: &str, node: u64, action: &UiAction) -> Result<(), String>;
    /// Text of a node, at most `max_chars` characters.
    async fn read(&self, window: &str, node: u64, max_chars: usize) -> Result<String, String>;
    /// PNG of a window, or of a window-relative region of it.
    async fn screenshot(&self, window: &str, region: Option<Rect>) -> Result<Vec<u8>, String>;
    /// Bring a window to the front and give it keyboard focus.
    async fn focus_window(&self, window: &str) -> Result<(), String>;
    /// Synthesise input for a window. Implementations must check that the
    /// window still has focus immediately before synthesising and fail
    /// otherwise.
    async fn raw_input(&self, window: &str, input: &RawInput) -> Result<(), String>;
    /// The kill switch: stop everything now. A helper-backed driver kills
    /// the helper process.
    async fn stop(&self);
}

struct Element {
    node: u64,
    depth: u16,
    role: String,
    name: String,
    value_kind: ValueKind,
    focused: bool,
    bounds: Option<Rect>,
}

struct WindowSnapshot {
    window: AppWindow,
    elements: HashMap<String, Element>,
    /// Refs in tree order, for hit-testing and focus lookup.
    order: Vec<String>,
    /// Depth the tree was read to, so a re-read sees the same elements.
    depth: usize,
}

#[derive(Default)]
struct AgentState {
    windows: HashMap<String, AppWindow>,
    trees: HashMap<String, Arc<WindowSnapshot>>,
    refs: HashMap<(String, u64), String>,
    next_ref: u64,
    screenshots: u64,
}

struct Seat {
    agent: AgentId,
    since: Instant,
    cancel: CancellationToken,
    actions: VecDeque<Instant>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unavailable(reason: &str) -> String {
    format!("desktop unavailable: {reason}")
}

fn stale_ref(reference: &str) -> String {
    format!(
        "stale ref '{reference}': it is not part of the latest tree of its window. Re-read the tree with ui_tree and use a ref from its result."
    )
}

fn unknown_window(window: &str) -> String {
    format!(
        "unknown window '{}': call ui_apps and use a window id from its result",
        bounded_label(window, 40)
    )
}

fn value_kind(node: &UiNode) -> ValueKind {
    if node.states.protected || matches!(node.role.as_str(), "password text" | "password-text") {
        ValueKind::Secret
    } else if node.states.editable || node.value.is_some() {
        ValueKind::Plain
    } else {
        ValueKind::None
    }
}

fn is_container(role: &str) -> bool {
    CONTAINER_ROLES.contains(&role)
}

/// Whether a node can be named by a ref: it has a role that is not a pure
/// container, or it has a name.
fn referenceable(node: &UiNode) -> bool {
    !is_container(&node.role) || !node.name.trim().is_empty()
}

/// Normalise a key chord such as `Ctrl+Shift+S` to `ctrl+shift+s`, refusing
/// anything that is not a known key.
pub fn normalize_keys(keys: &str) -> Result<Vec<String>, String> {
    const NAMED: &[&str] = &[
        "enter",
        "tab",
        "escape",
        "backspace",
        "delete",
        "space",
        "up",
        "down",
        "left",
        "right",
        "home",
        "end",
        "pageup",
        "pagedown",
        "insert",
        "f1",
        "f2",
        "f3",
        "f4",
        "f5",
        "f6",
        "f7",
        "f8",
        "f9",
        "f10",
        "f11",
        "f12",
    ];
    const MODIFIERS: &[&str] = &["ctrl", "alt", "shift", "super"];
    let mut parts = Vec::new();
    for raw in keys.split('+') {
        let lower = raw.trim().to_lowercase();
        let part = match lower.as_str() {
            "return" => "enter",
            "esc" => "escape",
            "control" => "ctrl",
            "cmd" | "meta" | "win" | "command" => "super",
            "arrowup" => "up",
            "arrowdown" => "down",
            "arrowleft" => "left",
            "arrowright" => "right",
            "del" => "delete",
            other => other,
        }
        .to_string();
        let single = part.chars().count() == 1
            && part
                .chars()
                .all(|character| character.is_ascii_alphanumeric());
        if !(single || NAMED.contains(&part.as_str()) || MODIFIERS.contains(&part.as_str())) {
            return Err(format!(
                "unsupported key '{}'; use letters, digits, {} and the modifiers {}",
                bounded_label(raw, 24),
                NAMED.join(", "),
                MODIFIERS.join(", ")
            ));
        }
        parts.push(part);
    }
    let keys_only = parts
        .iter()
        .filter(|part| !MODIFIERS.contains(&part.as_str()))
        .count();
    if parts.is_empty() || parts.len() > 4 || keys_only != 1 {
        return Err("a key chord is zero to three modifiers and exactly one key".into());
    }
    if parts
        .last()
        .is_some_and(|part| MODIFIERS.contains(&part.as_str()))
    {
        return Err("the key of a chord comes last, after its modifiers".into());
    }
    Ok(parts)
}

/// The deepest named element of `snapshot` whose bounds contain the
/// window-relative point; `None` when the point lands only on containers.
fn hit_test(snapshot: &WindowSnapshot, x: i32, y: i32) -> Option<&str> {
    let mut best: Option<(&str, u16, u64)> = None;
    for reference in &snapshot.order {
        let Some(element) = snapshot.elements.get(reference) else {
            continue;
        };
        let Some(bounds) = element.bounds else {
            continue;
        };
        if bounds.area() == 0 || !bounds.contains(x, y) || is_container(&element.role) {
            continue;
        }
        let better = match best {
            None => true,
            Some((_, depth, area)) => {
                element.depth > depth || (element.depth == depth && bounds.area() <= area)
            }
        };
        if better {
            best = Some((reference.as_str(), element.depth, bounds.area()));
        }
    }
    best.map(|(reference, _, _)| reference)
}

fn png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[..8] != b"\x89PNG\r\n\x1a\n" || &png[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(png[20..24].try_into().ok()?);
    Some((width, height))
}

/// The verb of a `ui_act` call, with its `value` validated.
fn act_verb(parameters: &serde_json::Value) -> Result<DesktopVerb, String> {
    let text_of = |name: &str| parameters.get(name).and_then(serde_json::Value::as_str);
    let verb = match text_of("action") {
        Some("press") => DesktopVerb::Press,
        Some("set_value") => DesktopVerb::SetValue,
        Some("select") => DesktopVerb::Select,
        Some("focus") => DesktopVerb::Focus,
        Some("expand") => DesktopVerb::Expand,
        Some("scroll") => DesktopVerb::Scroll,
        _ => {
            return Err(
                "'action' must be one of press, set_value, select, focus, expand, scroll".into(),
            )
        }
    };
    if verb == DesktopVerb::SetValue {
        let value =
            text_of("value").ok_or_else(|| "'value' must be a string for set_value".to_string())?;
        if value.len() > MAX_INPUT_BYTES || value.contains('\0') {
            return Err("'value' is too long or contains NUL".into());
        }
    }
    Ok(verb)
}

/// The context of an action on one named element of `window`.
fn element_context(
    verb: DesktopVerb,
    window: &AppWindow,
    element: &Element,
    via: &str,
) -> DesktopActionContext {
    DesktopActionContext {
        verb,
        app: bounded_label(&window.app, MAX_NAME_CHARS),
        window: bounded_label(&window.title, MAX_NAME_CHARS),
        window_role: window.role.clone(),
        role: element.role.clone(),
        name: bounded_label(&element.name, MAX_NAME_CHARS),
        value_kind: element.value_kind,
        resolved: true,
        unresolved_allowed: false,
        via: via.into(),
        region: element.bounds,
        keys: String::new(),
        submits: false,
    }
}

/// The value embedded in the gated request for one classified action.
fn assessment_value(
    context: &DesktopActionContext,
    classification: &Classification,
) -> serde_json::Value {
    serde_json::json!({
        "class": classification.class.as_str(),
        "rule": classification.rule,
        "consequential": classification.class.is_consequential(),
        "element": context,
    })
}

fn public_element(assessment: &serde_json::Value) -> serde_json::Value {
    let element = &assessment["element"];
    serde_json::json!({
        "app": element["app"],
        "window": element["window"],
        "role": element["role"],
        "name": element["name"],
        "resolved": element["resolved"],
        "region": element["region"],
    })
}

/// The seat, per-agent trees and the policy around desktop control.
pub struct DesktopManager {
    driver: RwLock<Option<Arc<dyn DesktopDriver>>>,
    grounder: RwLock<Option<Arc<dyn Grounder>>>,
    settings: RwLock<DesktopSettings>,
    sandbox: Arc<dyn SandboxManager>,
    audit: Arc<dyn ObservabilityEngine>,
    attachments: Arc<AttachmentStore>,
    states: DashMap<AgentId, Arc<Mutex<AgentState>>>,
    seat: Mutex<Option<Seat>>,
    stopped: AtomicBool,
    attended: AtomicBool,
    cancel: Mutex<CancellationToken>,
    grounding_calls: Mutex<VecDeque<Instant>>,
    /// Called whenever availability may have changed, so the tool registry
    /// can stop or start offering the desktop tools.
    on_change: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

/// Which groups of desktop tools can currently work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DesktopOffer {
    /// The accessibility tools (`ui_apps` … `ui_focus`).
    pub accessibility: bool,
    /// `ui_locate` (a grounder is installed).
    pub grounding: bool,
    /// The raw input tools.
    pub raw_input: bool,
}

impl DesktopManager {
    /// Build a manager with no driver and desktop control disabled.
    pub fn new(
        sandbox: Arc<dyn SandboxManager>,
        audit: Arc<dyn ObservabilityEngine>,
        attachments: Arc<AttachmentStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            driver: RwLock::new(None),
            grounder: RwLock::new(None),
            settings: RwLock::new(DesktopSettings::default()),
            sandbox,
            audit,
            attachments,
            states: DashMap::new(),
            seat: Mutex::new(None),
            stopped: AtomicBool::new(false),
            attended: AtomicBool::new(false),
            cancel: Mutex::new(CancellationToken::new()),
            grounding_calls: Mutex::new(VecDeque::new()),
            on_change: std::sync::OnceLock::new(),
        })
    }

    pub(crate) fn set_change_listener(&self, listener: Box<dyn Fn() + Send + Sync>) {
        let _ = self.on_change.set(listener);
    }

    fn changed(&self) {
        if let Some(listener) = self.on_change.get() {
            listener();
        }
    }

    /// Install the low-level driver (normally a
    /// [`helper::HelperLauncher`]). The last installed driver is used.
    pub fn install_driver(&self, driver: Arc<dyn DesktopDriver>) {
        *self
            .driver
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(driver);
        self.changed();
    }

    /// Install the vision grounder used by `ui_locate`.
    pub fn install_grounder(&self, grounder: Arc<dyn Grounder>) {
        *self
            .grounder
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(grounder);
        self.changed();
    }

    /// Replace the operator settings.
    pub fn configure(&self, settings: DesktopSettings) {
        *self
            .settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
        self.changed();
    }

    /// Current operator settings.
    pub fn settings(&self) -> DesktopSettings {
        self.settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Declare whether a person is present to approve actions. Entry points
    /// with an interactive user set this; headless and scheduled runs leave
    /// it unset, and may then only use an isolated session.
    pub fn set_attended(&self, attended: bool) {
        self.attended.store(attended, Ordering::Release);
        self.changed();
    }

    /// Whether a person is present to approve actions.
    pub fn is_attended(&self) -> bool {
        self.attended.load(Ordering::Acquire)
    }

    fn driver(&self) -> Option<Arc<dyn DesktopDriver>> {
        self.driver
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn grounder(&self) -> Option<Arc<dyn Grounder>> {
        self.grounder
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether desktop tools can work: a driver is installed, desktop
    /// control is enabled and not stopped, the session mode is usable, and
    /// the helper is available. The error is the text returned to a caller.
    pub fn availability(&self) -> Result<(), String> {
        let driver = self.driver().ok_or_else(|| {
            unavailable("this build has no desktop driver (build with the `desktop` feature)")
        })?;
        let settings = self.settings();
        if !settings.enabled {
            return Err(unavailable(
                "desktop control is not enabled (set `[desktop] enabled = true`)",
            ));
        }
        if self.stopped.load(Ordering::Acquire) {
            return Err(unavailable(
                "desktop control was stopped by the kill switch; an operator must resume it (`/desktop resume` in the CLI, or `AgentKernelImpl::desktop_resume`)",
            ));
        }
        if settings.session == DesktopSessionMode::Current && !self.is_attended() {
            return Err(unavailable(
                "this run has no interactive approver, and an unattended run may not control the current session; set `[desktop] session = \"isolated\"`",
            ));
        }
        driver
            .availability(settings.session)
            .map_err(|reason| unavailable(&reason))
    }

    /// Which groups of desktop tools can currently work.
    pub fn offer(&self) -> DesktopOffer {
        let available = self.availability().is_ok();
        let settings = self.settings();
        DesktopOffer {
            accessibility: available,
            grounding: available && self.grounder().is_some(),
            raw_input: available && settings.raw_input,
        }
    }

    /// Whether the kill switch is latched.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// The agent that holds the desktop seat, if any.
    pub fn seat_holder(&self) -> Option<AgentId> {
        lock(&self.seat).as_ref().map(|seat| seat.agent)
    }

    /// The kill switch. Every in-flight desktop call fails now, the helper
    /// process is killed, and every later call fails closed until
    /// [`resume`](Self::resume).
    pub async fn stop(&self, reason: &str) {
        self.stopped.store(true, Ordering::Release);
        lock(&self.cancel).cancel();
        let holder = lock(&self.seat).take().map(|seat| {
            seat.cancel.cancel();
            seat.agent
        });
        self.states.clear();
        if let Some(driver) = self.driver() {
            let _ = tokio::time::timeout(Duration::from_secs(5), driver.stop()).await;
        }
        self.audit.log_action(
            holder.unwrap_or_else(uuid::Uuid::nil),
            AgentAction {
                id: uuid::Uuid::new_v4(),
                action_type: "desktop_stop".into(),
                description: format!(
                    "desktop control stopped by the kill switch: {}",
                    bounded_label(reason, 120)
                ),
                resources_accessed: Vec::new(),
                reasoning: None,
                plan_context: None,
                timestamp: chrono::Utc::now(),
            },
        );
        self.changed();
    }

    /// Stop desktop control because the kernel is shutting down. A kernel
    /// that never had a driver has nothing to stop.
    pub async fn shutdown(&self) {
        if self.driver().is_some() {
            self.stop("kernel shutdown").await;
        }
    }

    /// Lift the kill switch and start a new run: the seat is free and the
    /// run-duration clock starts again. Only an operator path calls this;
    /// nothing an agent can do reaches it.
    pub fn resume(&self) {
        *lock(&self.cancel) = CancellationToken::new();
        if let Some(seat) = lock(&self.seat).take() {
            seat.cancel.cancel();
        }
        self.stopped.store(false, Ordering::Release);
        self.changed();
    }

    /// Stop `agent`'s desktop session: fail its in-flight call, release the
    /// seat and forget its trees. Other agents are unaffected.
    pub fn close_agent(&self, agent: AgentId) {
        let mut seat = lock(&self.seat);
        if seat.as_ref().is_some_and(|seat| seat.agent == agent) {
            if let Some(seat) = seat.take() {
                seat.cancel.cancel();
            }
        }
        drop(seat);
        self.states.remove(&agent);
    }

    fn state(&self, agent: AgentId) -> Arc<Mutex<AgentState>> {
        Arc::clone(
            self.states
                .entry(agent)
                .or_insert_with(|| {
                    Arc::new(Mutex::new(AgentState {
                        next_ref: 1,
                        ..AgentState::default()
                    }))
                })
                .value(),
        )
    }

    /// Take (or keep) the seat for `agent`, enforcing the run duration and,
    /// for changing operations, the action rate.
    fn acquire_seat(&self, agent: AgentId, changing: bool) -> Result<CancellationToken, String> {
        let settings = self.settings();
        let mut seat = lock(&self.seat);
        match seat.as_mut() {
            Some(held) if held.agent != agent => {
                return Err(
                    "the desktop seat is held by another agent; only one agent controls the desktop at a time"
                        .into(),
                );
            }
            Some(_) => {}
            None => {
                *seat = Some(Seat {
                    agent,
                    since: Instant::now(),
                    cancel: lock(&self.cancel).child_token(),
                    actions: VecDeque::new(),
                });
            }
        }
        let held = seat
            .as_mut()
            .ok_or_else(|| "the desktop seat could not be taken".to_string())?;
        if settings.max_run_secs > 0
            && held.since.elapsed() >= Duration::from_secs(settings.max_run_secs)
        {
            return Err(format!(
                "the maximum desktop run duration ({} s) is reached; an operator must resume desktop control",
                settings.max_run_secs
            ));
        }
        if changing && settings.max_actions_per_minute > 0 {
            let window = Duration::from_secs(60);
            while held
                .actions
                .front()
                .is_some_and(|at| at.elapsed() >= window)
            {
                held.actions.pop_front();
            }
            if held.actions.len() >= settings.max_actions_per_minute as usize {
                return Err(format!(
                    "desktop action rate limit reached ({} actions per minute); wait before acting again",
                    settings.max_actions_per_minute
                ));
            }
            held.actions.push_back(Instant::now());
        }
        Ok(held.cancel.clone())
    }

    fn log(&self, agent: AgentId, operation: &str, class: &str, target: &LogTarget<'_>) {
        let field = |text: &str| bounded_label(text, 80).replace(' ', "_");
        self.audit.log_action(
            agent,
            AgentAction {
                id: uuid::Uuid::new_v4(),
                action_type: "desktop_action".into(),
                description: format!(
                    "starlings.desktop.action_class={class} operation={operation} app={} window={} role={} name={} approval={} decision={}",
                    field(target.app),
                    field(target.window),
                    field(target.role),
                    field(target.name),
                    target.approval,
                    target.decision,
                ),
                resources_accessed: vec![bounded_label(target.app, 80)],
                reasoning: None,
                plan_context: None,
                timestamp: chrono::Utc::now(),
            },
        );
    }

    fn check_app(&self, agent: AgentId, operation: &str, window: &AppWindow) -> Result<(), String> {
        let settings = self.settings();
        app_policy(
            &window.app,
            &window.title,
            &settings.allowed_apps,
            &settings.denied_apps,
        )
        .map_err(|denial| {
            self.log(
                agent,
                operation,
                "read",
                &LogTarget {
                    app: &window.app,
                    window: "",
                    role: "",
                    name: "",
                    approval: "none",
                    decision: "denied",
                },
            );
            format!(
                "application '{}' may not be controlled: {denial}",
                bounded_label(&window.app, 60)
            )
        })
    }

    /// Run one desktop operation for `agent`.
    pub async fn execute(
        self: &Arc<Self>,
        agent: AgentId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        if self.sandbox.get_sandbox_for_agent(agent).is_none() {
            return Err("desktop control requires an agent sandbox".into());
        }
        self.availability()?;
        let settings = self.settings();
        if RAW_INPUT_OPERATIONS.contains(&operation) && !settings.raw_input {
            return Err(unavailable(
                "raw input is not enabled (set `[desktop] raw_input = true`)",
            ));
        }
        let driver = self
            .driver()
            .ok_or_else(|| unavailable("no desktop driver is installed"))?;
        let cancel = self.acquire_seat(agent, is_classified_operation(operation))?;
        let stopped = || {
            unavailable(
                "desktop control was stopped while this call was running; nothing further was done",
            )
        };
        let run = async {
            tokio::time::timeout(DRIVER_TIMEOUT, driver.start(settings.session))
                .await
                .unwrap_or_else(|_| Err("the desktop helper did not start in time".into()))
                .map_err(|reason| unavailable(&reason))?;
            let call = Call {
                manager: self,
                driver: &driver,
                settings: &settings,
                agent,
                state: self.state(agent),
            };
            match operation {
                "apps" => call.apps().await,
                "tree" => call.tree(parameters).await,
                "read" => call.read(parameters).await,
                "screenshot" => call.screenshot(parameters).await,
                "locate" => call.locate(parameters).await,
                "act" | "focus" | "click_at" | "type_text" | "key" => {
                    call.change(operation, parameters).await
                }
                other => Err(format!("unsupported desktop operation '{other}'")),
            }
        };
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(stopped()),
            result = tokio::time::timeout(DRIVER_TIMEOUT * 3, run) => {
                result.unwrap_or_else(|_| Err("the desktop operation timed out".into()))
            }
        };
        // A stop that raced the driver wins: the result of an action that
        // may not have completed is never reported as a success.
        if cancel.is_cancelled() || self.is_stopped() {
            return Err(stopped());
        }
        result
    }

    /// Capture the window-relative `region` a pending approval refers to,
    /// store it for `agent`, and return a reference a UI can display.
    pub async fn preview_region(
        self: &Arc<Self>,
        agent: AgentId,
        window: &str,
        region: Rect,
    ) -> Result<ImagePart, String> {
        self.availability()?;
        let driver = self
            .driver()
            .ok_or_else(|| unavailable("no desktop driver is installed"))?;
        let known = lock(&self.state(agent))
            .windows
            .get(window)
            .cloned()
            .ok_or_else(|| unknown_window(window))?;
        self.check_app(agent, "preview", &known)?;
        let png = tokio::time::timeout(DRIVER_TIMEOUT, driver.screenshot(window, Some(region)))
            .await
            .unwrap_or_else(|_| Err("the screenshot timed out".into()))?;
        if png.len() > MAX_SCREENSHOT_BYTES {
            return Err("the screenshot is too large".into());
        }
        self.attachments.put(agent, "image/png", &png)
    }

    fn cached_window(&self, agent: AgentId, window: &str) -> Result<AppWindow, String> {
        self.states
            .get(&agent)
            .and_then(|state| lock(state.value()).windows.get(window).cloned())
            .ok_or_else(|| unknown_window(window))
    }

    fn find_ref(
        &self,
        agent: AgentId,
        reference: &str,
    ) -> Result<(Arc<WindowSnapshot>, String), String> {
        let state = self
            .states
            .get(&agent)
            .map(|state| Arc::clone(state.value()))
            .ok_or_else(|| stale_ref(reference))?;
        let state = lock(&state);
        state
            .trees
            .iter()
            .find(|(_, snapshot)| snapshot.elements.contains_key(reference))
            .map(|(window, snapshot)| (Arc::clone(snapshot), window.clone()))
            .ok_or_else(|| stale_ref(reference))
    }

    /// Build the context of one changing operation from cached state. The
    /// same function runs at the gate (from the latest tree) and at
    /// execution (after the tree and window were re-read), so both compute
    /// the same value or the action is refused.
    fn context_for(
        &self,
        agent: AgentId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<(DesktopActionContext, String), String> {
        let settings = self.settings();
        let text_of = |name: &str| parameters.get(name).and_then(serde_json::Value::as_str);
        let element_context =
            |verb: DesktopVerb, snapshot: &WindowSnapshot, element: &Element, via: &str| {
                element_context(verb, &snapshot.window, element, via)
            };
        let unresolved =
            |verb: DesktopVerb, window: &AppWindow, via: &str, region: Option<Rect>| {
                DesktopActionContext {
                    verb,
                    app: bounded_label(&window.app, MAX_NAME_CHARS),
                    window: bounded_label(&window.title, MAX_NAME_CHARS),
                    window_role: window.role.clone(),
                    role: String::new(),
                    name: String::new(),
                    value_kind: ValueKind::None,
                    resolved: false,
                    unresolved_allowed: settings.unresolved_allowed(&window.app),
                    via: via.into(),
                    region,
                    keys: String::new(),
                    submits: false,
                }
            };
        match operation {
            "act" => {
                let reference = text_of("ref")
                    .ok_or_else(|| "'ref' must be a string from ui_tree".to_string())?;
                let (snapshot, window) = self.find_ref(agent, reference)?;
                let element = snapshot
                    .elements
                    .get(reference)
                    .ok_or_else(|| stale_ref(reference))?;
                let verb = act_verb(parameters)?;
                Ok((element_context(verb, &snapshot, element, "element"), window))
            }
            "focus" => {
                let window = text_of("window")
                    .ok_or_else(|| "'window' must be a window id from ui_apps".to_string())?;
                let known = self.cached_window(agent, window)?;
                let mut context = unresolved(DesktopVerb::FocusWindow, &known, "element", None);
                // Focusing names the window itself, which is always resolved.
                context.resolved = true;
                context.role = known.role.clone();
                Ok((context, window.to_string()))
            }
            "click_at" => {
                let window = text_of("window")
                    .ok_or_else(|| "'window' must be a window id from ui_apps".to_string())?;
                let coordinate = |name: &str| {
                    parameters
                        .get(name)
                        .and_then(serde_json::Value::as_i64)
                        .and_then(|value| i32::try_from(value).ok())
                        .ok_or_else(|| format!("'{name}' must be an integer"))
                };
                let (x, y) = (coordinate("x")?, coordinate("y")?);
                let known = self.cached_window(agent, window)?;
                if x < 0
                    || y < 0
                    || i64::from(x) >= i64::from(known.bounds.w)
                    || i64::from(y) >= i64::from(known.bounds.h)
                {
                    return Err(format!(
                        "({x}, {y}) is outside the window ({} x {}); coordinates are relative to the window's top-left corner",
                        known.bounds.w, known.bounds.h
                    ));
                }
                let snapshot = self
                    .states
                    .get(&agent)
                    .and_then(|state| lock(state.value()).trees.get(window).cloned());
                let hit = snapshot.as_ref().and_then(|snapshot| {
                    hit_test(snapshot, x, y)
                        .and_then(|reference| snapshot.elements.get(reference))
                        .map(|element| {
                            element_context(DesktopVerb::Press, snapshot, element, "pointer")
                        })
                });
                let context = hit.unwrap_or_else(|| {
                    let half = i32::try_from(UNRESOLVED_REGION / 2).unwrap_or(48);
                    unresolved(
                        DesktopVerb::Press,
                        &known,
                        "pointer",
                        Some(Rect {
                            x: (x - half).max(0),
                            y: (y - half).max(0),
                            w: UNRESOLVED_REGION,
                            h: UNRESOLVED_REGION,
                        }),
                    )
                });
                Ok((context, window.to_string()))
            }
            "type_text" | "key" => {
                let window = text_of("window")
                    .ok_or_else(|| "'window' must be a window id from ui_apps".to_string())?;
                let known = self.cached_window(agent, window)?;
                let snapshot = self
                    .states
                    .get(&agent)
                    .and_then(|state| lock(state.value()).trees.get(window).cloned());
                let focused = snapshot.as_ref().and_then(|snapshot| {
                    snapshot
                        .order
                        .iter()
                        .filter_map(|reference| snapshot.elements.get(reference))
                        .filter(|element| element.focused)
                        .max_by_key(|element| element.depth)
                        .map(|element| (Arc::clone(snapshot), element.node))
                });
                let build = |verb: DesktopVerb| match &focused {
                    Some((snapshot, node)) => snapshot
                        .elements
                        .values()
                        .find(|element| element.node == *node)
                        .map(|element| element_context(verb, snapshot, element, "keyboard"))
                        .unwrap_or_else(|| unresolved(verb, &known, "keyboard", None)),
                    None => unresolved(verb, &known, "keyboard", None),
                };
                let context = if operation == "type_text" {
                    let text =
                        text_of("text").ok_or_else(|| "'text' must be a string".to_string())?;
                    if text.is_empty() || text.len() > MAX_INPUT_BYTES || text.contains('\0') {
                        return Err("'text' is empty, too long or contains NUL".into());
                    }
                    let mut context = build(DesktopVerb::TypeText);
                    context.submits = text.contains(['\n', '\r']);
                    context
                } else {
                    let keys = normalize_keys(
                        text_of("keys").ok_or_else(|| "'keys' must be a string".to_string())?,
                    )?
                    .join("+");
                    let probe = build(DesktopVerb::Key);
                    let text_entry = probe.value_kind != ValueKind::None;
                    let mut context = match keys.as_str() {
                        // Enter in a field submits; Enter or Space on a
                        // control activates it.
                        "enter" if probe.resolved && text_entry => {
                            let mut context = build(DesktopVerb::TypeText);
                            context.submits = true;
                            context
                        }
                        "enter" | "space" if probe.resolved && !text_entry => {
                            build(DesktopVerb::Press)
                        }
                        _ => probe,
                    };
                    context.keys = keys;
                    context
                };
                Ok((context, window.to_string()))
            }
            other => Err(format!("'{other}' is not a classified desktop operation")),
        }
    }
}

struct LogTarget<'a> {
    app: &'a str,
    window: &'a str,
    role: &'a str,
    name: &'a str,
    approval: &'a str,
    decision: &'a str,
}

/// One operation in progress.
struct Call<'a> {
    manager: &'a Arc<DesktopManager>,
    driver: &'a Arc<dyn DesktopDriver>,
    settings: &'a DesktopSettings,
    agent: AgentId,
    state: Arc<Mutex<AgentState>>,
}

impl Call<'_> {
    fn text<'p>(parameters: &'p serde_json::Value, name: &str) -> Result<&'p str, String> {
        parameters
            .get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("'{name}' must be a string"))
    }

    fn log_read(&self, operation: &str, window: &AppWindow) {
        self.manager.log(
            self.agent,
            operation,
            "read",
            &LogTarget {
                app: &window.app,
                window: &window.title,
                role: "",
                name: "",
                approval: "none",
                decision: "allowed",
            },
        );
    }

    /// The window as it is now, checked against the application policy. A
    /// window that is gone, or one the policy no longer admits (its title
    /// became an authentication prompt), is refused.
    async fn live_window(&self, operation: &str, window: &str) -> Result<AppWindow, String> {
        if !lock(&self.state).windows.contains_key(window) {
            return Err(unknown_window(window));
        }
        let live = self
            .driver
            .apps()
            .await?
            .into_iter()
            .find(|candidate| candidate.id == window)
            .ok_or_else(|| {
                format!(
                    "window '{}' no longer exists; call ui_apps again",
                    bounded_label(window, 40)
                )
            })?;
        self.manager.check_app(self.agent, operation, &live)?;
        lock(&self.state)
            .windows
            .insert(window.to_string(), live.clone());
        Ok(live)
    }

    /// Refuse when a window that may never be controlled overlaps `region`
    /// (screen coordinates): a capture or a click there could reach it.
    async fn refuse_protected_overlap(&self, region: Rect) -> Result<(), String> {
        let protected = self.driver.apps().await?.into_iter().any(|window| {
            app_policy(
                &window.app,
                &window.title,
                std::slice::from_ref(&window.app),
                &[],
            ) == Err(AppDenial::AlwaysDenied)
                && window.bounds.intersects(&region)
        });
        if protected {
            return Err(
                "a credential, authentication or password-manager window overlaps the target; nothing was captured or clicked"
                    .into(),
            );
        }
        Ok(())
    }

    async fn apps(&self) -> Result<serde_json::Value, String> {
        let windows = self.driver.apps().await?;
        let mut controllable = Vec::new();
        let mut refused: Vec<(String, String)> = Vec::new();
        let mut known = HashMap::new();
        for window in windows {
            match app_policy(
                &window.app,
                &window.title,
                &self.settings.allowed_apps,
                &self.settings.denied_apps,
            ) {
                Ok(()) => {
                    controllable.push(serde_json::json!({
                        "window": window.id,
                        "app": bounded_label(&window.app, MAX_NAME_CHARS),
                        "title": bounded_label(&window.title, MAX_NAME_CHARS),
                        "role": window.role,
                        "pid": window.pid,
                        "focused": window.focused,
                        "width": window.bounds.w,
                        "height": window.bounds.h,
                    }));
                    known.insert(window.id.clone(), window);
                }
                Err(denial) => {
                    // Titles of windows that may not be controlled are not
                    // shown: only that the application exists and why.
                    let entry = (
                        bounded_label(&window.app, MAX_NAME_CHARS),
                        denial.to_string(),
                    );
                    if !refused.contains(&entry) {
                        refused.push(entry);
                    }
                }
            }
        }
        {
            let mut state = lock(&self.state);
            state.trees.retain(|window, _| known.contains_key(window));
            state.windows = known;
        }
        self.manager.log(
            self.agent,
            "apps",
            "read",
            &LogTarget {
                app: "*",
                window: "",
                role: "",
                name: "",
                approval: "none",
                decision: "allowed",
            },
        );
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "windows": controllable,
            "not_controllable": refused
                .into_iter()
                .map(|(app, reason)| serde_json::json!({"app": app, "reason": reason}))
                .collect::<Vec<_>>(),
            "trust": UNTRUSTED_SCREEN_CONTENT,
        }))
    }

    /// Read a window's tree and cache it as the latest snapshot.
    async fn refresh(
        &self,
        operation: &str,
        window: &str,
        depth: usize,
    ) -> Result<(Arc<WindowSnapshot>, UiOutline), String> {
        self.live_window(operation, window).await?;
        let outline = self
            .driver
            .tree(
                window,
                TreeLimits {
                    max_depth: u16::try_from(depth.clamp(1, MAX_TREE_DEPTH)).unwrap_or(12),
                    max_nodes: u32::try_from(MAX_TREE_NODES).unwrap_or(400),
                },
            )
            .await?;
        // The tree is read after the window; apply the policy to the window
        // the driver actually walked.
        self.manager
            .check_app(self.agent, operation, &outline.window)?;
        let credential_prompt = matches!(outline.window.role.as_str(), "dialog" | "alert")
            && outline
                .nodes
                .iter()
                .any(|node| value_kind(node) == ValueKind::Secret);
        if credential_prompt {
            lock(&self.state).trees.remove(window);
            self.manager.log(
                self.agent,
                operation,
                "read",
                &LogTarget {
                    app: &outline.window.app,
                    window: "",
                    role: "dialog",
                    name: "",
                    approval: "none",
                    decision: "denied",
                },
            );
            return Err(
                "this window is a dialog asking for a password; credential prompts can never be read or controlled"
                    .into(),
            );
        }
        let mut state = lock(&self.state);
        let mut elements = HashMap::new();
        let mut order = Vec::new();
        for node in outline.nodes.iter().take(MAX_TREE_NODES) {
            if !referenceable(node) {
                continue;
            }
            let key = (window.to_string(), node.id);
            let reference = match state.refs.get(&key) {
                Some(reference) => reference.clone(),
                None => {
                    let reference = format!("u{}", state.next_ref);
                    state.next_ref += 1;
                    state.refs.insert(key, reference.clone());
                    reference
                }
            };
            order.push(reference.clone());
            elements.insert(
                reference,
                Element {
                    node: node.id,
                    depth: node.depth,
                    role: node.role.clone(),
                    name: node.name.clone(),
                    value_kind: value_kind(node),
                    focused: node.states.focused,
                    bounds: node.bounds,
                },
            );
        }
        let snapshot = Arc::new(WindowSnapshot {
            window: outline.window.clone(),
            elements,
            order,
            depth,
        });
        state
            .windows
            .insert(window.to_string(), outline.window.clone());
        state
            .trees
            .insert(window.to_string(), Arc::clone(&snapshot));
        Ok((snapshot, outline))
    }

    fn render(snapshot: &WindowSnapshot, outline: &UiOutline) -> (String, bool) {
        let by_node: HashMap<u64, &str> = snapshot
            .elements
            .iter()
            .map(|(reference, element)| (element.node, reference.as_str()))
            .collect();
        let mut text = String::new();
        let mut cut = outline.nodes.len() > MAX_TREE_NODES;
        for node in outline.nodes.iter().take(MAX_TREE_NODES) {
            let Some(reference) = by_node.get(&node.id) else {
                continue;
            };
            let mut line = format!(
                "{}- {} \"{}\" [ref={reference}]",
                "  ".repeat(usize::from(node.depth.saturating_sub(1)).min(MAX_TREE_DEPTH)),
                bounded_label(&node.role, 40),
                bounded_label(&node.name, MAX_NAME_CHARS),
            );
            if value_kind(node) == ValueKind::Secret {
                line.push_str(" value=(hidden)");
            } else if let Some(value) = node.value.as_deref().filter(|value| !value.is_empty()) {
                line.push_str(&format!(
                    " value=\"{}\"",
                    bounded_label(value, MAX_VALUE_CHARS)
                ));
            }
            if node.states.focused {
                line.push_str(" focused");
            }
            match node.states.checked {
                Some(true) => line.push_str(" checked"),
                Some(false) => line.push_str(" unchecked"),
                None => {}
            }
            if node.states.selected {
                line.push_str(" selected");
            }
            match node.states.expanded {
                Some(true) => line.push_str(" expanded"),
                Some(false) => line.push_str(" collapsed"),
                None => {}
            }
            if !node.states.enabled {
                line.push_str(" disabled");
            }
            if !node.actions.is_empty() {
                let actions: Vec<String> = node
                    .actions
                    .iter()
                    .take(4)
                    .map(|action| bounded_label(action, 24).replace([' ', ']', '['], "_"))
                    .collect();
                line.push_str(&format!(" actions={}", actions.join(",")));
            }
            line.push('\n');
            if text.len() + line.len() > MAX_OUTLINE_BYTES {
                cut = true;
                break;
            }
            text.push_str(&line);
        }
        (text, cut)
    }

    async fn tree(&self, parameters: &serde_json::Value) -> Result<serde_json::Value, String> {
        let window = Self::text(parameters, "window")?;
        let depth = parameters
            .get("depth")
            .and_then(serde_json::Value::as_u64)
            .map_or(MAX_TREE_DEPTH, |depth| {
                usize::try_from(depth).unwrap_or(MAX_TREE_DEPTH)
            });
        let (snapshot, outline) = self.refresh("tree", window, depth).await?;
        let (text, cut) = Self::render(&snapshot, &outline);
        self.log_read("tree", &outline.window);
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "window": window,
            "app": bounded_label(&outline.window.app, MAX_NAME_CHARS),
            "title": bounded_label(&outline.window.title, MAX_NAME_CHARS),
            "focused": outline.window.focused,
            "outline": text,
            "node_count": text.lines().count(),
            "truncated": outline.truncated || cut,
            "trust": UNTRUSTED_SCREEN_CONTENT,
        }))
    }

    async fn read(&self, parameters: &serde_json::Value) -> Result<serde_json::Value, String> {
        let reference = Self::text(parameters, "ref")?;
        let (snapshot, window) = self.manager.find_ref(self.agent, reference)?;
        let element = snapshot
            .elements
            .get(reference)
            .ok_or_else(|| stale_ref(reference))?;
        let live = self.live_window("read", &window).await?;
        let node = self
            .driver
            .node(&window, element.node)
            .await
            .map_err(|_| stale_ref(reference))?;
        if value_kind(&node) == ValueKind::Secret || element.value_kind == ValueKind::Secret {
            return Err("the value of a password field is never read".into());
        }
        let text = self
            .driver
            .read(&window, element.node, MAX_READ_CHARS + 1)
            .await?;
        let truncated = text.chars().count() > MAX_READ_CHARS;
        let text: String = text.chars().take(MAX_READ_CHARS).collect();
        self.manager.log(
            self.agent,
            "read",
            "read",
            &LogTarget {
                app: &live.app,
                window: &live.title,
                role: &node.role,
                name: &node.name,
                approval: "none",
                decision: "allowed",
            },
        );
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "role": bounded_label(&node.role, 40),
            "name": bounded_label(&node.name, MAX_NAME_CHARS),
            "text": text,
            "truncated": truncated,
            "trust": UNTRUSTED_SCREEN_CONTENT,
        }))
    }

    /// Capture a window (or a window-relative region), refusing when a
    /// protected window overlaps it.
    async fn capture(
        &self,
        operation: &str,
        window: &str,
        region: Option<Rect>,
    ) -> Result<(AppWindow, Vec<u8>), String> {
        let live = self.live_window(operation, window).await?;
        let on_screen = match region {
            Some(region) => Rect {
                x: live.bounds.x.saturating_add(region.x),
                y: live.bounds.y.saturating_add(region.y),
                w: region.w,
                h: region.h,
            },
            None => live.bounds,
        };
        self.refuse_protected_overlap(on_screen).await?;
        let png = self.driver.screenshot(window, region).await?;
        if png.len() > MAX_SCREENSHOT_BYTES || png_dimensions(&png).is_none() {
            return Err("the screenshot is not a PNG or exceeds the size limit".into());
        }
        Ok((live, png))
    }

    async fn screenshot(
        &self,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        use base64::Engine;
        let (window, region) = match parameters.get("ref").and_then(serde_json::Value::as_str) {
            Some(reference) => {
                let (snapshot, window) = self.manager.find_ref(self.agent, reference)?;
                let bounds = snapshot
                    .elements
                    .get(reference)
                    .and_then(|element| element.bounds)
                    .filter(|bounds| bounds.area() > 0)
                    .ok_or_else(|| "this element has no on-screen bounds".to_string())?;
                (window, Some(bounds))
            }
            None => (Self::text(parameters, "window")?.to_string(), None),
        };
        let (live, png) = self.capture("screenshot", &window, region).await?;
        let sandbox = self
            .manager
            .sandbox
            .get_sandbox_for_agent(self.agent)
            .ok_or_else(|| "desktop control requires an agent sandbox".to_string())?;
        let number = {
            let mut state = lock(&self.state);
            state.screenshots += 1;
            state.screenshots
        };
        let relative = format!("{SCREENSHOT_DIRECTORY}/screenshot-{number:04}.png");
        let denied = |_| "the screenshot could not be written to the workspace".to_string();
        let directory = self
            .manager
            .sandbox
            .resolve_file_path(sandbox, std::path::Path::new(SCREENSHOT_DIRECTORY))
            .map_err(denied)?;
        // The directory may already exist.
        let _ = self.manager.sandbox.execute_filesystem(
            sandbox,
            "create_dir",
            &serde_json::json!({"path": directory}),
        );
        let path = self
            .manager
            .sandbox
            .resolve_file_path(sandbox, std::path::Path::new(&relative))
            .map_err(denied)?;
        self.manager
            .sandbox
            .execute_filesystem(
                sandbox,
                "write_bytes",
                &serde_json::json!({
                    "path": path,
                    "data_base64": base64::engine::general_purpose::STANDARD.encode(&png),
                }),
            )
            .map_err(denied)?;
        let image = self
            .manager
            .attachments
            .put(self.agent, "image/png", &png)?;
        let (width, height) = png_dimensions(&png).unwrap_or((0, 0));
        self.log_read("screenshot", &live);
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "path": relative,
            "bytes": png.len(),
            "sha256": crate::resources::opaque_identity(&png),
            "media_type": "image/png",
            "width": width,
            "height": height,
            "image": {"media_type": image.media_type, "data_ref": image.data_ref},
            "trust": UNTRUSTED_SCREEN_CONTENT,
        }))
    }

    async fn locate(&self, parameters: &serde_json::Value) -> Result<serde_json::Value, String> {
        let window = Self::text(parameters, "window")?;
        let instruction = Self::text(parameters, "instruction")?;
        if instruction.trim().is_empty() || instruction.len() > MAX_INSTRUCTION_BYTES {
            return Err("'instruction' is empty or too long".into());
        }
        let grounder = self.manager.grounder().ok_or_else(|| {
            unavailable(
                "no vision grounding model is configured (set `[desktop.grounding] provider`)",
            )
        })?;
        {
            let limit = self.settings.grounding.max_calls_per_minute;
            let mut calls = lock(&self.manager.grounding_calls);
            while calls
                .front()
                .is_some_and(|at| at.elapsed() >= Duration::from_secs(60))
            {
                calls.pop_front();
            }
            if limit > 0 && calls.len() >= limit as usize {
                return Err(format!(
                    "vision grounding quota reached ({limit} calls per minute)"
                ));
            }
            calls.push_back(Instant::now());
        }
        // The tree first, so candidates resolve against what is on screen.
        let (snapshot, _) = self.refresh("locate", window, MAX_TREE_DEPTH).await?;
        let (live, png) = self.capture("locate", window, None).await?;
        let (width, height) =
            png_dimensions(&png).ok_or_else(|| "the screenshot is not a PNG".to_string())?;
        let found = grounder
            .locate(
                self.agent,
                &Screenshot {
                    png: &png,
                    width,
                    height,
                },
                instruction,
            )
            .await?;
        let mut candidates = Vec::new();
        for candidate in found.into_iter().take(MAX_CANDIDATES) {
            let center_x = candidate
                .x
                .saturating_add(i32::try_from(candidate.w / 2).unwrap_or(0));
            let center_y = candidate
                .y
                .saturating_add(i32::try_from(candidate.h / 2).unwrap_or(0));
            let inside = center_x >= 0
                && center_y >= 0
                && i64::from(center_x) < i64::from(width)
                && i64::from(center_y) < i64::from(height);
            if !inside || !candidate.confidence.is_finite() {
                continue;
            }
            let mut entry = serde_json::json!({
                "x": center_x,
                "y": center_y,
                "box": {"x": candidate.x, "y": candidate.y, "w": candidate.w, "h": candidate.h},
                "confidence": f64::from(candidate.confidence.clamp(0.0, 1.0)),
                "label": bounded_label(&candidate.label, MAX_NAME_CHARS),
                "resolved": false,
            });
            if let Some(reference) = hit_test(&snapshot, center_x, center_y) {
                if let Some(element) = snapshot.elements.get(reference) {
                    entry["resolved"] = true.into();
                    entry["ref"] = reference.into();
                    entry["role"] = bounded_label(&element.role, 40).into();
                    entry["name"] = bounded_label(&element.name, MAX_NAME_CHARS).into();
                }
            }
            candidates.push(entry);
        }
        self.log_read("locate", &live);
        Ok(serde_json::json!({
            "action_class": ActionClass::Read.as_str(),
            "window": window,
            "candidates": candidates,
            "note": "Prefer ui_act with a candidate's ref. A candidate without a ref is not a named element: ui_click_at there needs an approval.",
            "trust": UNTRUSTED_SCREEN_CONTENT,
        }))
    }

    async fn change(
        &self,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        // The gate admitted this call against the context the kernel put in
        // the request. A request without one never passed the gate's
        // classification, so it does not run.
        let gated = parameters
            .get(ACTION_CONTEXT_PARAMETER)
            .filter(|context| context.is_object())
            .ok_or_else(|| "desktop action has no kernel action context".to_string())?;
        let changed = || {
            "the window or element changed since the tree was read, so the action was not performed. Re-read the tree with ui_tree."
                .to_string()
        };
        // Recompute the context from the desktop as it is now.
        let window = match operation {
            "act" => {
                let reference = Self::text(parameters, "ref")?;
                let (snapshot, window) = self.manager.find_ref(self.agent, reference)?;
                let node = snapshot
                    .elements
                    .get(reference)
                    .map(|element| element.node)
                    .ok_or_else(|| stale_ref(reference))?;
                let live_window = self.live_window(operation, &window).await?;
                let live = self
                    .driver
                    .node(&window, node)
                    .await
                    .map_err(|_| stale_ref(reference))?;
                if !live.states.enabled {
                    return Err("the element is disabled".into());
                }
                let context = element_context(
                    act_verb(parameters)?,
                    &live_window,
                    &Element {
                        node,
                        depth: live.depth,
                        role: live.role.clone(),
                        name: live.name.clone(),
                        value_kind: value_kind(&live),
                        focused: live.states.focused,
                        bounds: snapshot
                            .elements
                            .get(reference)
                            .and_then(|element| element.bounds),
                    },
                    "element",
                );
                if &assessment_value(&context, &classify(&context)) != gated {
                    return Err(changed());
                }
                window
            }
            "focus" => {
                let window = Self::text(parameters, "window")?.to_string();
                self.live_window(operation, &window).await?;
                let (context, _) = self
                    .manager
                    .context_for(self.agent, operation, parameters)?;
                if &assessment_value(&context, &classify(&context)) != gated {
                    return Err(changed());
                }
                window
            }
            _ => {
                // Raw input: the tree is read again so the element under the
                // pointer, or the one holding focus, is the live one.
                let window = Self::text(parameters, "window")?.to_string();
                let depth = lock(&self.state)
                    .trees
                    .get(&window)
                    .map(|snapshot| snapshot.depth);
                if let Some(depth) = depth {
                    self.refresh(operation, &window, depth).await?;
                }
                let live = self.live_window(operation, &window).await?;
                let (context, _) = self
                    .manager
                    .context_for(self.agent, operation, parameters)?;
                if &assessment_value(&context, &classify(&context)) != gated {
                    return Err(changed());
                }
                // Synthesised input goes to whatever has focus: the target
                // must be that window, now.
                if !live.focused {
                    return Err(format!(
                        "focus changed: window '{}' does not have keyboard focus, so no input was sent. Use ui_focus, then re-read the tree.",
                        bounded_label(&live.title, 60)
                    ));
                }
                if operation == "click_at" {
                    let x = parameters["x"].as_i64().unwrap_or(-1);
                    let y = parameters["y"].as_i64().unwrap_or(-1);
                    self.refuse_protected_overlap(Rect {
                        x: live.bounds.x.saturating_add(i32::try_from(x).unwrap_or(0)),
                        y: live.bounds.y.saturating_add(i32::try_from(y).unwrap_or(0)),
                        w: 1,
                        h: 1,
                    })
                    .await?;
                } else {
                    self.refuse_protected_overlap(live.bounds).await?;
                }
                window
            }
        };

        let class = gated["class"].as_str().unwrap_or("unknown").to_string();
        let approval = if gated["consequential"] == true {
            "user"
        } else {
            "none"
        };
        let mut result = serde_json::json!({
            "action_class": class,
            "rule": gated["rule"],
            "approval": approval,
            "performed": operation,
            "element": public_element(gated),
            "trust": UNTRUSTED_SCREEN_CONTENT,
        });
        let digest = |text: &str, result: &mut serde_json::Value| {
            // Typed text is never echoed: only its size and digest.
            result["text_bytes"] = text.len().into();
            result["text_sha256"] = crate::resources::opaque_identity(text.as_bytes()).into();
        };
        let performed = match operation {
            "act" => {
                let reference = Self::text(parameters, "ref")?;
                let (snapshot, _) = self.manager.find_ref(self.agent, reference)?;
                let node = snapshot
                    .elements
                    .get(reference)
                    .map(|element| element.node)
                    .ok_or_else(|| stale_ref(reference))?;
                let action = match Self::text(parameters, "action")? {
                    "press" => UiAction::Press,
                    "set_value" => {
                        let value = Self::text(parameters, "value")?;
                        digest(value, &mut result);
                        UiAction::SetValue(value.to_string())
                    }
                    "select" => UiAction::Select,
                    "focus" => UiAction::Focus,
                    "expand" => UiAction::Expand,
                    "scroll" => UiAction::Scroll,
                    other => return Err(format!("unsupported action '{other}'")),
                };
                result["action"] = parameters["action"].clone();
                self.driver.act(&window, node, &action).await
            }
            "focus" => self.driver.focus_window(&window).await,
            "click_at" => {
                let coordinate = |name: &str| {
                    parameters[name]
                        .as_i64()
                        .and_then(|value| i32::try_from(value).ok())
                        .ok_or_else(|| format!("'{name}' must be an integer"))
                };
                let (x, y) = (coordinate("x")?, coordinate("y")?);
                result["x"] = x.into();
                result["y"] = y.into();
                self.driver
                    .raw_input(&window, &RawInput::Click { x, y })
                    .await
            }
            "type_text" => {
                let text = Self::text(parameters, "text")?;
                digest(text, &mut result);
                self.driver
                    .raw_input(&window, &RawInput::Text(text.to_string()))
                    .await
            }
            "key" => {
                let keys = normalize_keys(Self::text(parameters, "keys")?)?;
                result["keys"] = keys.join("+").into();
                self.driver.raw_input(&window, &RawInput::Keys(keys)).await
            }
            other => Err(format!("unsupported desktop operation '{other}'")),
        };
        let element = &gated["element"];
        self.manager.log(
            self.agent,
            operation,
            &class,
            &LogTarget {
                app: element["app"].as_str().unwrap_or(""),
                window: element["window"].as_str().unwrap_or(""),
                role: element["role"].as_str().unwrap_or(""),
                name: element["name"].as_str().unwrap_or(""),
                approval,
                decision: if performed.is_ok() {
                    "performed"
                } else {
                    "failed"
                },
            },
        );
        performed?;
        Ok(result)
    }
}

impl CallAssessor for DesktopManager {
    /// Classify one changing desktop call from the latest tree. Synchronous
    /// by design: it reads only what `ui_apps` and `ui_tree` cached, so
    /// approval grants, approval queries and execution all compute the same
    /// context. The live desktop is compared against it again before the
    /// action runs.
    fn assess(
        &self,
        agent: AgentId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<CallAssessment, String> {
        self.availability()?;
        let settings = self.settings();
        if RAW_INPUT_OPERATIONS.contains(&operation) && !settings.raw_input {
            return Err(unavailable(
                "raw input is not enabled (set `[desktop] raw_input = true`)",
            ));
        }
        let (context, window) = self.context_for(agent, operation, parameters)?;
        // The application policy is part of the assessment: a call against
        // an application that may not be controlled never reaches approval.
        let known = self.cached_window(agent, &window)?;
        app_policy(
            &known.app,
            &known.title,
            &settings.allowed_apps,
            &settings.denied_apps,
        )
        .map_err(|denial| {
            format!(
                "application '{}' may not be controlled: {denial}",
                bounded_label(&known.app, 60)
            )
        })?;
        let classification = classify(&context);
        let consequential = classification.class.is_consequential();
        // Text entered under a consequential class (a password, a shell
        // command, a message being sent) is shown to observers as a digest.
        let redact = if consequential {
            match operation {
                "act" => vec!["value".to_string()],
                "type_text" => vec!["text".to_string()],
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        Ok(CallAssessment {
            context: assessment_value(&context, &classification),
            approval: if consequential {
                ApprovalPolicy::User
            } else {
                ApprovalPolicy::None
            },
            redact,
        })
    }
}

/// `ResourceProvider` for [`ResourceType::Desktop`].
pub struct DesktopResourceProvider {
    manager: Arc<DesktopManager>,
}

impl DesktopResourceProvider {
    /// Wrap the kernel's desktop manager.
    pub fn new(manager: Arc<DesktopManager>) -> Self {
        Self { manager }
    }
}

#[async_trait::async_trait]
impl ResourceProvider for DesktopResourceProvider {
    fn resource_type(&self) -> ResourceType {
        ResourceType::Desktop
    }

    fn supported_operations(&self) -> Vec<String> {
        DESKTOP_OPERATIONS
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
                ResourceError::OperationFailed("desktop request has no agent identity".into())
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
    fn operation_tables_agree() {
        for (operation, read_only) in DESKTOP_OPERATIONS {
            assert_eq!(is_read_only_operation(operation), *read_only);
            assert_eq!(is_classified_operation(operation), !*read_only);
        }
        for operation in RAW_INPUT_OPERATIONS {
            assert!(is_classified_operation(operation));
        }
        assert!(!is_read_only_operation("drag"));
    }

    #[test]
    fn key_chords_are_normalised_and_bounded() {
        assert_eq!(
            normalize_keys("Ctrl+Shift+S").unwrap().join("+"),
            "ctrl+shift+s"
        );
        assert_eq!(normalize_keys("Return").unwrap(), vec!["enter"]);
        assert_eq!(normalize_keys("cmd+q").unwrap().join("+"), "super+q");
        for refused in [
            "",
            "ctrl",
            "a+b",
            "s+ctrl",
            "ctrl+alt+shift+super+x",
            "xdotool",
            "a;b",
        ] {
            assert!(normalize_keys(refused).is_err(), "{refused}");
        }
    }

    fn element(node: u64, depth: u16, role: &str, bounds: Rect) -> Element {
        Element {
            node,
            depth,
            role: role.into(),
            name: format!("n{node}"),
            value_kind: ValueKind::None,
            focused: false,
            bounds: Some(bounds),
        }
    }

    #[test]
    fn a_point_resolves_to_the_deepest_named_element() {
        let rect = |x, y, w, h| Rect { x, y, w, h };
        let mut elements = HashMap::new();
        elements.insert(
            "u1".to_string(),
            element(1, 1, "panel", rect(0, 0, 400, 300)),
        );
        elements.insert(
            "u2".to_string(),
            element(2, 2, "tool bar", rect(0, 0, 400, 40)),
        );
        elements.insert(
            "u3".to_string(),
            element(3, 3, "push button", rect(10, 5, 60, 30)),
        );
        elements.insert(
            "u4".to_string(),
            element(4, 2, "drawing area", rect(0, 40, 400, 260)),
        );
        let snapshot = WindowSnapshot {
            window: AppWindow::default(),
            elements,
            order: vec!["u1".into(), "u2".into(), "u3".into(), "u4".into()],
            depth: MAX_TREE_DEPTH,
        };
        assert_eq!(hit_test(&snapshot, 20, 10), Some("u3"));
        assert_eq!(hit_test(&snapshot, 200, 10), Some("u2"));
        // Only containers are under this point: unresolved.
        assert_eq!(hit_test(&snapshot, 200, 200), None);
        assert_eq!(hit_test(&snapshot, 900, 900), None);
    }

    #[test]
    fn rectangles_contain_and_intersect() {
        let rect = Rect {
            x: 10,
            y: 10,
            w: 20,
            h: 20,
        };
        assert!(rect.contains(10, 10) && rect.contains(29, 29));
        assert!(!rect.contains(30, 10) && !rect.contains(9, 10));
        assert!(rect.intersects(&Rect {
            x: 29,
            y: 29,
            w: 5,
            h: 5
        }));
        assert!(!rect.intersects(&Rect {
            x: 30,
            y: 10,
            w: 5,
            h: 5
        }));
        assert!(!rect.intersects(&Rect::default()));
    }

    #[test]
    fn png_dimensions_are_read_from_the_header() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&640_u32.to_be_bytes());
        png.extend_from_slice(&480_u32.to_be_bytes());
        assert_eq!(png_dimensions(&png), Some((640, 480)));
        assert_eq!(png_dimensions(b"GIF89a"), None);
    }
}
