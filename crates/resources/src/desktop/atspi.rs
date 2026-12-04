//! Linux desktop driver: AT-SPI2 over D-Bus.
//!
//! AT-SPI2 is the accessibility bus of the Linux desktop. Applications
//! publish a tree of accessible objects on it (role, name, states, actions);
//! this driver reads that tree and invokes the actions the objects offer. It
//! is the "structured" layer: an action here names an element, not a pixel.
//!
//! What AT-SPI does not provide is taken from X11 (see `x11`): screenshots,
//! raising a window, and key codes for chords. Synthesised input goes
//! through the registry's device event controller, which uses XTest. None of
//! that works for native Wayland clients; those need the desktop portal
//! (remote-desktop and screencast), which this driver does not implement.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use atspi::connection::AccessibilityConnection;
use atspi::proxy::accessible::AccessibleProxy;
use atspi::proxy::action::ActionProxy;
use atspi::proxy::component::ComponentProxy;
use atspi::proxy::device_event_controller::{DeviceEventControllerProxy, KeySynthType};
use atspi::proxy::editable_text::EditableTextProxy;
use atspi::proxy::selection::SelectionProxy;
use atspi::proxy::text::TextProxy;
use atspi::proxy::value::ValueProxy;
use atspi::zbus;
use atspi::zbus::proxy::CacheProperties;
use atspi::{CoordType, Interface, InterfaceSet, ObjectRefOwned, ScrollType, State, StateSet};
use kernel::desktop::{
    AppWindow, DesktopDriver, RawInput, Rect, TreeLimits, UiAction, UiNode, UiOutline, UiStates,
};

use super::x11;

/// Longest one whole operation may take.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest one application may take to list its windows. A hung application
/// must not hide the others.
const APPLICATION_TIMEOUT: Duration = Duration::from_secs(3);
/// Characters of an element's text shown as its value in a tree.
const VALUE_CHARS: i32 = 200;
/// Node ids kept before the table is reset (old ids then read as stale).
const MAX_TRACKED_NODES: usize = 100_000;
/// Action names that mean "the default thing", in order of preference.
const PRESS_ACTIONS: &[&str] = &["click", "press", "activate", "toggle", "jump", "open"];

/// An accessible object: the application's bus name and the object path.
type Key = (String, String);

#[derive(Default)]
struct Table {
    windows: HashMap<String, Key>,
    window_ids: HashMap<Key, String>,
    nodes: HashMap<u64, (Key, String)>,
    node_ids: HashMap<Key, u64>,
    next_window: u64,
    next_node: u64,
}

/// The AT-SPI2 driver.
pub struct AtspiDriver {
    bus: tokio::sync::Mutex<Option<zbus::Connection>>,
    table: Mutex<Table>,
}

impl Default for AtspiDriver {
    fn default() -> Self {
        Self::new()
    }
}

fn failed(what: &str) -> impl Fn(zbus::Error) -> String + '_ {
    move |_| format!("the accessibility bus refused: {what}")
}

fn key_of(reference: &ObjectRefOwned) -> Option<Key> {
    if reference.is_null() {
        return None;
    }
    Some((
        reference.name_as_str()?.to_string(),
        reference.path_as_str().to_string(),
    ))
}

macro_rules! proxy {
    ($name:ident, $proxy:ident) => {
        async fn $name(bus: &zbus::Connection, key: &Key) -> Result<$proxy<'static>, String> {
            $proxy::builder(bus)
                .destination(key.0.clone())
                .map_err(failed("bus name"))?
                .path(key.1.clone())
                .map_err(failed("object path"))?
                .cache_properties(CacheProperties::No)
                .build()
                .await
                .map_err(failed("proxy"))
        }
    };
}

proxy!(accessible, AccessibleProxy);
proxy!(action, ActionProxy);
proxy!(component, ComponentProxy);
proxy!(editable_text, EditableTextProxy);
proxy!(selection, SelectionProxy);
proxy!(text, TextProxy);
proxy!(value, ValueProxy);

fn rect(extents: (i32, i32, i32, i32)) -> Option<Rect> {
    let (x, y, w, h) = extents;
    let (w, h) = (u32::try_from(w).ok()?, u32::try_from(h).ok()?);
    (w > 0 && h > 0).then_some(Rect { x, y, w, h })
}

async fn screen_bounds(bus: &zbus::Connection, key: &Key) -> Option<Rect> {
    let extents = component(bus, key)
        .await
        .ok()?
        .get_extents(CoordType::Screen)
        .await
        .ok()?;
    rect(extents)
}

fn is_protected(role: &str) -> bool {
    role == "password text"
}

async fn action_names(bus: &zbus::Connection, key: &Key) -> Vec<String> {
    let Ok(proxy) = action(bus, key).await else {
        return Vec::new();
    };
    if let Ok(actions) = proxy.get_actions().await {
        return actions.into_iter().map(|action| action.name).collect();
    }
    // Older toolkits only answer the per-index calls.
    let count = proxy.n_actions().await.unwrap_or(0).clamp(0, 16);
    let mut names = Vec::new();
    for index in 0..count {
        names.push(proxy.get_name(index).await.unwrap_or_default());
    }
    names
}

async fn describe(
    bus: &zbus::Connection,
    key: &Key,
    origin: (i32, i32),
    depth: u16,
    id: u64,
) -> Result<UiNode, String> {
    let proxy = accessible(bus, key).await?;
    let (role, name, states, interfaces) = tokio::join!(
        proxy.get_role_name(),
        proxy.name(),
        proxy.get_state(),
        proxy.get_interfaces()
    );
    let role = role.map_err(failed("role"))?;
    let states: StateSet = states.map_err(failed("state"))?;
    if states.contains(State::Defunct) {
        return Err("the element no longer exists".into());
    }
    let name = name.unwrap_or_default();
    let interfaces = interfaces.unwrap_or_else(|_| InterfaceSet::empty());
    let protected = is_protected(&role);
    let editable = states.contains(State::Editable);
    let bounds = if interfaces.contains(Interface::Component) {
        screen_bounds(bus, key).await.map(|bounds| Rect {
            x: bounds.x.saturating_sub(origin.0),
            y: bounds.y.saturating_sub(origin.1),
            ..bounds
        })
    } else {
        None
    };
    let mut value = None;
    if !protected {
        if interfaces.contains(Interface::Text) {
            if let Ok(proxy) = text(bus, key).await {
                let count = proxy.character_count().await.unwrap_or(0).max(0);
                let content = proxy
                    .get_text(0, count.min(VALUE_CHARS))
                    .await
                    .unwrap_or_default();
                // A label's text is its name; repeating it is noise.
                if editable || (!content.is_empty() && content != name) {
                    value = Some(content);
                }
            }
        } else if interfaces.contains(Interface::Value) {
            if let Ok(proxy) = value_proxy(bus, key).await {
                if let Ok(current) = proxy.current_value().await {
                    value = Some(format!("{current}"));
                }
            }
        }
    }
    let actions = if interfaces.contains(Interface::Action) {
        action_names(bus, key).await
    } else {
        Vec::new()
    };
    let checkable = states.contains(State::Checkable)
        || matches!(
            role.as_str(),
            "check box" | "radio button" | "toggle button" | "check menu item" | "radio menu item"
        );
    Ok(UiNode {
        id,
        depth,
        role,
        name,
        value,
        states: UiStates {
            enabled: states.contains(State::Enabled) || states.contains(State::Sensitive),
            focused: states.contains(State::Focused),
            checked: checkable.then(|| states.contains(State::Checked)),
            selected: states.contains(State::Selected),
            expanded: states
                .contains(State::Expandable)
                .then(|| states.contains(State::Expanded)),
            editable,
            protected,
        },
        bounds,
        actions,
    })
}

async fn value_proxy(bus: &zbus::Connection, key: &Key) -> Result<ValueProxy<'static>, String> {
    value(bus, key).await
}

async fn describe_window(bus: &zbus::Connection, key: &Key, id: String) -> Option<AppWindow> {
    let proxy = accessible(bus, key).await.ok()?;
    let (role, title, states, application) = tokio::join!(
        proxy.get_role_name(),
        proxy.name(),
        proxy.get_state(),
        proxy.get_application()
    );
    let states = states.ok()?;
    if states.contains(State::Defunct) {
        return None;
    }
    let app = match application.ok().as_ref().and_then(key_of) {
        Some(application) => match accessible(bus, &application).await {
            Ok(proxy) => proxy.name().await.unwrap_or_default(),
            Err(_) => String::new(),
        },
        None => String::new(),
    };
    let pid = match zbus::fdo::DBusProxy::new(bus).await {
        Ok(dbus) => match zbus::names::BusName::try_from(key.0.as_str()) {
            Ok(name) => dbus.get_connection_unix_process_id(name).await.unwrap_or(0),
            Err(_) => 0,
        },
        Err(_) => 0,
    };
    Some(AppWindow {
        id,
        app,
        title: title.unwrap_or_default(),
        role: role.unwrap_or_default(),
        pid,
        focused: states.contains(State::Active),
        bounds: screen_bounds(bus, key).await.unwrap_or_default(),
    })
}

fn keysym(key: &str) -> Option<u32> {
    let named = match key {
        "enter" => 0xff0d,
        "tab" => 0xff09,
        "escape" => 0xff1b,
        "backspace" => 0xff08,
        "delete" => 0xffff,
        "space" => 0x20,
        "up" => 0xff52,
        "down" => 0xff54,
        "left" => 0xff51,
        "right" => 0xff53,
        "home" => 0xff50,
        "end" => 0xff57,
        "pageup" => 0xff55,
        "pagedown" => 0xff56,
        "insert" => 0xff63,
        "ctrl" => 0xffe3,
        "alt" => 0xffe9,
        "shift" => 0xffe1,
        "super" => 0xffeb,
        _ => 0,
    };
    if named != 0 {
        return Some(named);
    }
    if let Some(number) = key.strip_prefix('f').and_then(|n| n.parse::<u32>().ok()) {
        return (1..=12).contains(&number).then(|| 0xffbe + number - 1);
    }
    let mut characters = key.chars();
    match (characters.next(), characters.next()) {
        (Some(character), None) if character.is_ascii_alphanumeric() => {
            Some(u32::from(character.to_ascii_lowercase()))
        }
        _ => None,
    }
}

impl AtspiDriver {
    /// A driver that connects to the accessibility bus on first use.
    pub fn new() -> Self {
        Self {
            bus: tokio::sync::Mutex::new(None),
            table: Mutex::new(Table::default()),
        }
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn bus(&self) -> Result<zbus::Connection, String> {
        let mut bus = self.bus.lock().await;
        if let Some(bus) = bus.as_ref() {
            return Ok(bus.clone());
        }
        let connection = AccessibilityConnection::new().await.map_err(|_| {
            "the accessibility bus (AT-SPI) is not reachable; is at-spi2-core installed and a session bus running?"
                .to_string()
        })?;
        let connection = connection.connection().clone();
        *bus = Some(connection.clone());
        Ok(connection)
    }

    fn window_id(&self, key: &Key) -> String {
        let mut table = self.table();
        if let Some(id) = table.window_ids.get(key) {
            return id.clone();
        }
        table.next_window += 1;
        let id = format!("w{}", table.next_window);
        table.window_ids.insert(key.clone(), id.clone());
        table.windows.insert(id.clone(), key.clone());
        id
    }

    fn node_id(&self, key: &Key, window: &str) -> u64 {
        let mut table = self.table();
        if let Some(id) = table.node_ids.get(key) {
            return *id;
        }
        if table.nodes.len() >= MAX_TRACKED_NODES {
            table.nodes.clear();
            table.node_ids.clear();
        }
        table.next_node += 1;
        let id = table.next_node;
        table.node_ids.insert(key.clone(), id);
        table.nodes.insert(id, (key.clone(), window.to_string()));
        id
    }

    fn window_key(&self, window: &str) -> Result<Key, String> {
        self.table()
            .windows
            .get(window)
            .cloned()
            .ok_or_else(|| "unknown window".to_string())
    }

    fn node_key(&self, window: &str, node: u64) -> Result<Key, String> {
        match self.table().nodes.get(&node) {
            Some((key, owner)) if owner == window => Ok(key.clone()),
            _ => Err("unknown element".to_string()),
        }
    }

    async fn live_window(&self, bus: &zbus::Connection, window: &str) -> Result<AppWindow, String> {
        let key = self.window_key(window)?;
        describe_window(bus, &key, window.to_string())
            .await
            .ok_or_else(|| "the window no longer exists".to_string())
    }

    async fn list(&self) -> Result<Vec<AppWindow>, String> {
        let bus = self.bus().await?;
        let registry = AccessibleProxy::builder(&bus)
            .destination("org.a11y.atspi.Registry")
            .map_err(failed("registry"))?
            .path("/org/a11y/atspi/accessible/root")
            .map_err(failed("registry"))?
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(failed("registry"))?;
        let applications = registry
            .get_children()
            .await
            .map_err(failed("application list"))?;
        let mut windows = Vec::new();
        for application in applications.iter().filter_map(key_of) {
            let listed = tokio::time::timeout(APPLICATION_TIMEOUT, async {
                let mut found = Vec::new();
                let Ok(proxy) = accessible(&bus, &application).await else {
                    return found;
                };
                for child in proxy.get_children().await.unwrap_or_default() {
                    let Some(key) = key_of(&child) else { continue };
                    let id = self.window_id(&key);
                    if let Some(window) = describe_window(&bus, &key, id).await {
                        found.push(window);
                    }
                }
                found
            })
            .await;
            windows.extend(listed.unwrap_or_default());
        }
        Ok(windows)
    }

    async fn walk(&self, window: &str, limits: TreeLimits) -> Result<UiOutline, String> {
        let bus = self.bus().await?;
        let root = self.window_key(window)?;
        let described = self.live_window(&bus, window).await?;
        let origin = (described.bounds.x, described.bounds.y);
        let max_nodes = usize::try_from(limits.max_nodes).unwrap_or(usize::MAX);
        let mut nodes = Vec::new();
        let mut truncated = false;
        // Pre-order: children are pushed in reverse so the first is next.
        let mut stack: Vec<(Key, u16)> = Vec::new();
        let children = |key: Key, depth: u16| {
            let bus = bus.clone();
            async move {
                match accessible(&bus, &key).await {
                    Ok(proxy) => proxy
                        .get_children()
                        .await
                        .unwrap_or_default()
                        .iter()
                        .filter_map(key_of)
                        .map(|child| (child, depth))
                        .collect::<Vec<_>>(),
                    Err(_) => Vec::new(),
                }
            }
        };
        let mut first = children(root, 1).await;
        first.reverse();
        stack.extend(first);
        while let Some((key, depth)) = stack.pop() {
            if nodes.len() >= max_nodes {
                truncated = true;
                break;
            }
            let id = self.node_id(&key, window);
            let Ok(node) = describe(&bus, &key, origin, depth, id).await else {
                continue;
            };
            nodes.push(node);
            if depth >= limits.max_depth {
                if let Ok(proxy) = accessible(&bus, &key).await {
                    truncated |= proxy.child_count().await.unwrap_or(0) > 0;
                }
                continue;
            }
            let mut below = children(key, depth.saturating_add(1)).await;
            below.reverse();
            stack.extend(below);
        }
        Ok(UiOutline {
            window: described,
            nodes,
            truncated,
        })
    }

    async fn one(&self, window: &str, node: u64) -> Result<UiNode, String> {
        let bus = self.bus().await?;
        let key = self.node_key(window, node)?;
        let described = self.live_window(&bus, window).await?;
        // The depth is not re-derived: callers compare role, name and state.
        describe(
            &bus,
            &key,
            (described.bounds.x, described.bounds.y),
            0,
            node,
        )
        .await
    }

    async fn perform(&self, window: &str, node: u64, request: &UiAction) -> Result<(), String> {
        let bus = self.bus().await?;
        let key = self.node_key(window, node)?;
        let done = |accepted: bool, what: &str| {
            if accepted {
                Ok(())
            } else {
                Err(format!("the element refused to {what}"))
            }
        };
        match request {
            UiAction::Press | UiAction::Expand => {
                let names = action_names(&bus, &key).await;
                let lower: Vec<String> = names.iter().map(|name| name.to_lowercase()).collect();
                let index = if matches!(request, UiAction::Press) {
                    PRESS_ACTIONS
                        .iter()
                        .find_map(|wanted| lower.iter().position(|name| name == wanted))
                        .or((!names.is_empty()).then_some(0))
                        .ok_or_else(|| "the element offers no action to press".to_string())?
                } else {
                    lower
                        .iter()
                        .position(|name| name.contains("expand") || name.contains("collapse"))
                        .ok_or_else(|| "the element cannot be expanded".to_string())?
                };
                let index = i32::try_from(index).map_err(|_| "action index out of range")?;
                let accepted = action(&bus, &key)
                    .await?
                    .do_action(index)
                    .await
                    .map_err(failed("action"))?;
                done(accepted, "perform the action")
            }
            UiAction::SetValue(new) => {
                let interfaces = accessible(&bus, &key)
                    .await?
                    .get_interfaces()
                    .await
                    .map_err(failed("interfaces"))?;
                if interfaces.contains(Interface::EditableText) {
                    let accepted = editable_text(&bus, &key)
                        .await?
                        .set_text_contents(new)
                        .await
                        .map_err(failed("text"))?;
                    done(accepted, "take the text")
                } else if interfaces.contains(Interface::Value) {
                    let number: f64 = new
                        .trim()
                        .parse()
                        .map_err(|_| "this element takes a number".to_string())?;
                    value(&bus, &key)
                        .await?
                        .set_current_value(number)
                        .await
                        .map_err(failed("value"))
                } else {
                    Err("the element has no editable text or value".into())
                }
            }
            UiAction::Select => {
                let proxy = accessible(&bus, &key).await?;
                let parent = proxy.parent().await.map_err(failed("parent"))?;
                let parent = key_of(&parent).ok_or("the element has no parent")?;
                let index = proxy.get_index_in_parent().await.map_err(failed("index"))?;
                let accepted = selection(&bus, &parent)
                    .await?
                    .select_child(index)
                    .await
                    .map_err(|_| "the element's container does not support selection")?;
                done(accepted, "be selected")
            }
            UiAction::Focus => {
                let accepted = component(&bus, &key)
                    .await?
                    .grab_focus()
                    .await
                    .map_err(failed("focus"))?;
                done(accepted, "take focus")
            }
            UiAction::Scroll => {
                let accepted = component(&bus, &key)
                    .await?
                    .scroll_to(ScrollType::Anywhere)
                    .await
                    .map_err(failed("scroll"))?;
                done(accepted, "scroll into view")
            }
        }
    }

    async fn text_of(&self, window: &str, node: u64, max_chars: usize) -> Result<String, String> {
        let bus = self.bus().await?;
        let key = self.node_key(window, node)?;
        let proxy = accessible(&bus, &key).await?;
        let role = proxy.get_role_name().await.map_err(failed("role"))?;
        if is_protected(&role) {
            return Err("the element is a protected field; its text is not read".into());
        }
        let interfaces = proxy
            .get_interfaces()
            .await
            .unwrap_or_else(|_| InterfaceSet::empty());
        let content = if interfaces.contains(Interface::Text) {
            let proxy = text(&bus, &key).await?;
            let count = proxy.character_count().await.unwrap_or(0).max(0);
            let limit = i32::try_from(max_chars).unwrap_or(i32::MAX);
            proxy
                .get_text(0, count.min(limit))
                .await
                .map_err(failed("text"))?
        } else {
            proxy.name().await.unwrap_or_default()
        };
        Ok(content.chars().take(max_chars).collect())
    }

    async fn capture(&self, window: &str, region: Option<Rect>) -> Result<Vec<u8>, String> {
        let bus = self.bus().await?;
        let bounds = self.live_window(&bus, window).await?.bounds;
        let area = match region {
            Some(region) => {
                let whole = Rect {
                    x: 0,
                    y: 0,
                    ..bounds
                };
                if region.w == 0 || region.h == 0 || !whole.intersects(&region) {
                    return Err("the region is outside the window".into());
                }
                Rect {
                    x: bounds.x.saturating_add(region.x),
                    y: bounds.y.saturating_add(region.y),
                    w: region.w,
                    h: region.h,
                }
            }
            None => bounds,
        };
        tokio::task::spawn_blocking(move || x11::capture(area))
            .await
            .map_err(|_| "the screenshot task failed".to_string())?
    }

    async fn activate(&self, window: &str) -> Result<(), String> {
        let bus = self.bus().await?;
        let described = self.live_window(&bus, window).await?;
        if described.focused {
            return Ok(());
        }
        let key = self.window_key(window)?;
        // Ask the toolkit first, then the X server (the toolkit call alone
        // does not raise a window on most desktops).
        if let Ok(proxy) = component(&bus, &key).await {
            let _ = proxy.grab_focus().await;
        }
        let (pid, title) = (described.pid, described.title.clone());
        let raised = tokio::task::spawn_blocking(move || x11::activate(pid, &title))
            .await
            .map_err(|_| "the focus task failed".to_string())?;
        for _ in 0..20 {
            if self.live_window(&bus, window).await?.focused {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        match raised {
            Err(reason) => Err(format!("the window did not take focus: {reason}")),
            Ok(()) => Err("the window did not take focus".into()),
        }
    }

    async fn synthesise(&self, window: &str, input: &RawInput) -> Result<(), String> {
        let bus = self.bus().await?;
        // The check and the synthesis are as close together as the bus
        // allows; a window that lost focus in between is not typed into.
        let described = self.live_window(&bus, window).await?;
        if !described.focused {
            return Err("focus changed: the window is not focused; nothing was sent".into());
        }
        let controller = DeviceEventControllerProxy::new(&bus)
            .await
            .map_err(failed("input controller"))?;
        match input {
            RawInput::Click { x, y } => {
                let whole = Rect {
                    x: 0,
                    y: 0,
                    ..described.bounds
                };
                if !whole.contains(*x, *y) {
                    return Err("the point is outside the window".into());
                }
                controller
                    .generate_mouse_event(
                        described.bounds.x.saturating_add(*x),
                        described.bounds.y.saturating_add(*y),
                        "b1c",
                    )
                    .await
                    .map_err(failed("click"))
            }
            RawInput::Text(content) => controller
                .generate_keyboard_event(0, content, KeySynthType::String)
                .await
                .map_err(failed("typing")),
            RawInput::Keys(keys) => {
                let symbols = keys
                    .iter()
                    .map(|key| keysym(key).ok_or_else(|| "unsupported key".to_string()))
                    .collect::<Result<Vec<_>, _>>()?;
                let Some((key, modifiers)) = symbols.split_last() else {
                    return Err("empty key chord".into());
                };
                if modifiers.is_empty() {
                    let key = i32::try_from(*key).map_err(|_| "unsupported key")?;
                    return controller
                        .generate_keyboard_event(key, "", KeySynthType::Sym)
                        .await
                        .map_err(failed("key"));
                }
                let lookup = symbols.clone();
                let codes = tokio::task::spawn_blocking(move || x11::keycodes(&lookup))
                    .await
                    .map_err(|_| "the key lookup task failed".to_string())??;
                let Some((key, modifiers)) = codes.split_last() else {
                    return Err("empty key chord".into());
                };
                let mut held = Vec::new();
                let mut outcome = Ok(());
                for modifier in modifiers {
                    outcome = controller
                        .generate_keyboard_event(i32::from(*modifier), "", KeySynthType::Press)
                        .await;
                    if outcome.is_err() {
                        break;
                    }
                    held.push(*modifier);
                }
                if outcome.is_ok() {
                    outcome = controller
                        .generate_keyboard_event(i32::from(*key), "", KeySynthType::Pressrelease)
                        .await;
                }
                // Modifiers are always released, also after a failure.
                for modifier in held.iter().rev() {
                    let _ = controller
                        .generate_keyboard_event(i32::from(*modifier), "", KeySynthType::Release)
                        .await;
                }
                outcome.map_err(failed("key chord"))
            }
        }
    }
}

async fn bounded<T>(
    operation: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(OPERATION_TIMEOUT, operation)
        .await
        .unwrap_or_else(|_| Err("the accessibility bus did not answer in time".into()))
}

#[async_trait::async_trait]
impl DesktopDriver for AtspiDriver {
    async fn apps(&self) -> Result<Vec<AppWindow>, String> {
        bounded(self.list()).await
    }

    async fn tree(&self, window: &str, limits: TreeLimits) -> Result<UiOutline, String> {
        bounded(self.walk(window, limits)).await
    }

    async fn node(&self, window: &str, node: u64) -> Result<UiNode, String> {
        bounded(self.one(window, node)).await
    }

    async fn act(&self, window: &str, node: u64, action: &UiAction) -> Result<(), String> {
        bounded(self.perform(window, node, action)).await
    }

    async fn read(&self, window: &str, node: u64, max_chars: usize) -> Result<String, String> {
        bounded(self.text_of(window, node, max_chars)).await
    }

    async fn screenshot(&self, window: &str, region: Option<Rect>) -> Result<Vec<u8>, String> {
        bounded(self.capture(window, region)).await
    }

    async fn focus_window(&self, window: &str) -> Result<(), String> {
        bounded(self.activate(window)).await
    }

    async fn raw_input(&self, window: &str, input: &RawInput) -> Result<(), String> {
        bounded(self.synthesise(window, input)).await
    }

    async fn stop(&self) {
        // The kernel stops this driver by killing the helper process. Drop
        // the bus connection as well so nothing is left to call.
        *self.bus.lock().await = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names_map_to_key_symbols() {
        assert_eq!(keysym("enter"), Some(0xff0d));
        assert_eq!(keysym("f1"), Some(0xffbe));
        assert_eq!(keysym("f12"), Some(0xffc9));
        assert_eq!(keysym("S"), Some(u32::from('s')));
        assert_eq!(keysym("f13"), None);
        assert_eq!(keysym("nope"), None);
    }

    #[test]
    fn empty_extents_have_no_bounds() {
        assert_eq!(rect((1, 2, 0, 5)), None);
        assert_eq!(rect((1, 2, -3, 5)), None);
        assert_eq!(
            rect((1, 2, 3, 5)),
            Some(Rect {
                x: 1,
                y: 2,
                w: 3,
                h: 5
            })
        );
    }

    #[test]
    fn ids_are_stable_per_object_and_scoped_to_their_window() {
        let driver = AtspiDriver::new();
        let window = (":1.5".to_string(), "/w".to_string());
        let id = driver.window_id(&window);
        assert_eq!(driver.window_id(&window), id);
        let element = (":1.5".to_string(), "/w/button".to_string());
        let node = driver.node_id(&element, &id);
        assert_eq!(driver.node_id(&element, &id), node);
        assert_eq!(driver.node_key(&id, node), Ok(element));
        assert!(driver.node_key("w999", node).is_err());
        assert!(driver.window_key("w999").is_err());
    }
}
