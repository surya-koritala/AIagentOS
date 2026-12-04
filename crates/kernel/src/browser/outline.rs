//! Accessibility-tree outline: the compact text form in which a model reads
//! a page.
//!
//! The driver hands over the raw accessibility nodes of the main frame. This
//! module drops nodes that carry no meaning (ignored nodes, layout wrappers,
//! text runs that only repeat their parent's name), assigns refs, and renders
//! a bounded, indented outline such as:
//!
//! ```text
//! - heading "Search results"
//!   - link "First result" [ref=e7] (-> docs.example.com)
//!   - textbox "Query" [ref=e8] value="rust" focused
//! ```

use std::collections::HashMap;

/// One raw accessibility node, as reported by the driver in document order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AxNode {
    /// Driver-scoped node id.
    pub id: String,
    /// Id of the parent node, if any.
    pub parent: Option<String>,
    /// Whether the accessibility tree marks the node as ignored.
    pub ignored: bool,
    /// ARIA role (`button`, `link`, `textbox`, …).
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Current value (inputs, sliders).
    pub value: String,
    /// Backend DOM node id, when the node maps to a DOM element.
    pub dom_node: Option<i64>,
    /// Whether the node has focus.
    pub focused: bool,
    /// Whether the node is disabled.
    pub disabled: bool,
    /// Checked state (`true`, `false`, `mixed`), when the node has one.
    pub checked: Option<String>,
    /// Expanded state, when the node has one.
    pub expanded: Option<bool>,
    /// Whether the node is required.
    pub required: bool,
}

/// Most outline lines returned by one snapshot.
pub const MAX_OUTLINE_NODES: usize = 400;
/// Most outline bytes returned by one snapshot.
pub const MAX_OUTLINE_BYTES: usize = 24 * 1024;
/// Longest accessible name kept per node, in characters.
pub const MAX_NAME_CHARS: usize = 120;
/// Longest value kept per node, in characters.
pub const MAX_VALUE_CHARS: usize = 80;
/// Deepest indentation rendered; deeper nodes are flattened to this depth.
pub const MAX_DEPTH: usize = 12;

/// Roles an agent can act on. Only these get element facts and can be the
/// target of a non-consequential action.
pub const INTERACTIVE_ROLES: &[&str] = &[
    "button",
    "link",
    "textbox",
    "searchbox",
    "combobox",
    "listbox",
    "option",
    "checkbox",
    "radio",
    "switch",
    "slider",
    "spinbutton",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "tab",
    "treeitem",
];

/// Roles that carry no meaning of their own; their children are hoisted.
const TRANSPARENT_ROLES: &[&str] = &[
    "",
    "none",
    "generic",
    "presentation",
    "InlineTextBox",
    "LineBreak",
    "LayoutTable",
    "LayoutTableRow",
    "LayoutTableCell",
    "Section",
    "group",
    "RootWebArea",
    "WebArea",
];

/// Whether `role` is one an agent can act on.
pub fn is_interactive(role: &str) -> bool {
    INTERACTIVE_ROLES.contains(&role)
}

/// One rendered outline line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlineEntry {
    /// Indentation depth.
    pub depth: usize,
    /// Role.
    pub role: String,
    /// Bounded accessible name.
    pub name: String,
    /// Bounded value.
    pub value: String,
    /// Backend DOM node id (present when the entry can be referenced).
    pub dom_node: Option<i64>,
    /// State words (`focused`, `disabled`, `checked`, …).
    pub states: Vec<String>,
}

/// Cut `text` to `max` characters, collapsing whitespace and control
/// characters so one node always renders on one line.
pub fn bounded_label(text: &str, max: usize) -> String {
    let mut label = String::new();
    let mut count = 0;
    let mut pending_space = false;
    for character in text.chars() {
        if character.is_whitespace() || character.is_control() {
            pending_space = !label.is_empty();
            continue;
        }
        if count + usize::from(pending_space) >= max {
            label.push('…');
            return label;
        }
        if pending_space {
            label.push(' ');
            count += 1;
            pending_space = false;
        }
        label.push(if character == '"' { '\'' } else { character });
        count += 1;
    }
    label
}

/// Reduce raw accessibility nodes to meaningful outline entries. Returns the
/// entries and whether the node limit cut the list.
pub fn outline_entries(nodes: &[AxNode]) -> (Vec<OutlineEntry>, bool) {
    let by_id: HashMap<&str, &AxNode> = nodes.iter().map(|node| (node.id.as_str(), node)).collect();
    let mut children: HashMap<&str, Vec<&AxNode>> = HashMap::new();
    let mut roots = Vec::new();
    for node in nodes {
        match node
            .parent
            .as_deref()
            .filter(|parent| by_id.contains_key(parent))
        {
            Some(parent) => children.entry(parent).or_default().push(node),
            None => roots.push(node),
        }
    }
    let mut entries = Vec::new();
    let mut truncated = false;
    // Iterative pre-order walk: (node, depth, name of the nearest kept parent).
    let mut stack: Vec<(&AxNode, usize, String)> = roots
        .into_iter()
        .rev()
        .map(|node| (node, 0, String::new()))
        .collect();
    let mut visited = 0_usize;
    while let Some((node, depth, parent_name)) = stack.pop() {
        visited += 1;
        if visited > nodes.len() {
            // A cyclic parent chain cannot make the walk unbounded.
            truncated = true;
            break;
        }
        let name = bounded_label(&node.name, MAX_NAME_CHARS);
        let value = bounded_label(&node.value, MAX_VALUE_CHARS);
        let text_run = node.role == "StaticText" || node.role == "text";
        let keep = !node.ignored
            && if text_run {
                !name.is_empty() && name != parent_name
            } else if TRANSPARENT_ROLES.contains(&node.role.as_str()) {
                false
            } else {
                is_interactive(&node.role) || !name.is_empty() || !value.is_empty()
            };
        let (child_depth, child_parent) = if keep {
            if entries.len() >= MAX_OUTLINE_NODES {
                truncated = true;
                break;
            }
            let mut states = Vec::new();
            if node.focused {
                states.push("focused".to_string());
            }
            if node.disabled {
                states.push("disabled".to_string());
            }
            if node.required {
                states.push("required".to_string());
            }
            match node.checked.as_deref() {
                Some("true") => states.push("checked".to_string()),
                Some("mixed") => states.push("mixed".to_string()),
                Some(_) => states.push("unchecked".to_string()),
                None => {}
            }
            match node.expanded {
                Some(true) => states.push("expanded".to_string()),
                Some(false) => states.push("collapsed".to_string()),
                None => {}
            }
            entries.push(OutlineEntry {
                depth: depth.min(MAX_DEPTH),
                role: if text_run {
                    "text".into()
                } else {
                    node.role.clone()
                },
                name: name.clone(),
                value,
                dom_node: if text_run { None } else { node.dom_node },
                states,
            });
            (depth + 1, name)
        } else {
            (depth, parent_name)
        };
        if let Some(kids) = children.get(node.id.as_str()) {
            for kid in kids.iter().rev() {
                stack.push((kid, child_depth, child_parent.clone()));
            }
        }
    }
    (entries, truncated)
}

/// Render entries as the indented outline text. `annotate` supplies the
/// `[ref=…]` and link-host suffix for an entry. Returns the text and whether
/// the byte limit cut it.
pub fn render_outline(
    entries: &[OutlineEntry],
    annotate: impl Fn(&OutlineEntry) -> (Option<String>, Option<String>),
) -> (String, bool) {
    let mut text = String::new();
    for entry in entries {
        let (reference, link_host) = annotate(entry);
        let mut line = format!("{}- {}", "  ".repeat(entry.depth), entry.role);
        if !entry.name.is_empty() {
            line.push_str(&format!(" \"{}\"", entry.name));
        }
        if let Some(reference) = reference {
            line.push_str(&format!(" [ref={reference}]"));
        }
        if let Some(host) = link_host.filter(|host| !host.is_empty()) {
            line.push_str(&format!(" (-> {host})"));
        }
        if !entry.value.is_empty() {
            line.push_str(&format!(" value=\"{}\"", entry.value));
        }
        for state in &entry.states {
            line.push(' ');
            line.push_str(state);
        }
        line.push('\n');
        if text.len() + line.len() > MAX_OUTLINE_BYTES {
            return (text, true);
        }
        text.push_str(&line);
    }
    (text, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, parent: Option<&str>, role: &str, name: &str) -> AxNode {
        AxNode {
            id: id.into(),
            parent: parent.map(str::to_string),
            role: role.into(),
            name: name.into(),
            dom_node: Some(id.len() as i64),
            ..AxNode::default()
        }
    }

    #[test]
    fn wrappers_are_hoisted_and_repeated_text_is_dropped() {
        let nodes = vec![
            node("1", None, "RootWebArea", "Page"),
            node("2", Some("1"), "generic", ""),
            node("3", Some("2"), "heading", "Results"),
            node("4", Some("3"), "StaticText", "Results"),
            node("5", Some("2"), "link", "First"),
            node("6", Some("5"), "StaticText", "First"),
            node("7", Some("2"), "paragraph", ""),
            node("8", Some("7"), "StaticText", "Some body text"),
        ];
        let (entries, truncated) = outline_entries(&nodes);
        assert!(!truncated);
        let summary: Vec<(usize, &str, &str)> = entries
            .iter()
            .map(|entry| (entry.depth, entry.role.as_str(), entry.name.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![
                (0, "heading", "Results"),
                (0, "link", "First"),
                (0, "text", "Some body text"),
            ]
        );
    }

    #[test]
    fn ignored_nodes_vanish_but_their_children_stay() {
        let mut hidden = node("2", Some("1"), "button", "Hidden");
        hidden.ignored = true;
        let nodes = vec![
            node("1", None, "main", "Main"),
            hidden,
            node("3", Some("2"), "button", "Visible"),
        ];
        let (entries, _) = outline_entries(&nodes);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].name, "Visible");
        assert_eq!(entries[1].depth, 1);
    }

    #[test]
    fn the_outline_is_bounded_in_nodes_and_bytes() {
        let mut nodes = vec![node("root", None, "main", "Main")];
        for index in 0..(MAX_OUTLINE_NODES * 2) {
            nodes.push(node(
                &format!("n{index}"),
                Some("root"),
                "button",
                &"long name ".repeat(40),
            ));
        }
        let (entries, truncated) = outline_entries(&nodes);
        assert!(truncated);
        assert_eq!(entries.len(), MAX_OUTLINE_NODES);
        assert!(entries
            .iter()
            .all(|entry| entry.name.chars().count() <= MAX_NAME_CHARS + 1));
        let (text, cut) = render_outline(&entries, |_| (Some("e1".into()), None));
        assert!(cut);
        assert!(text.len() <= MAX_OUTLINE_BYTES);
    }

    #[test]
    fn labels_stay_on_one_line_and_cannot_forge_a_ref() {
        let label = bounded_label("Buy\n  now\t\"x\" [ref=e1]", 100);
        assert_eq!(label, "Buy now 'x' [ref=e1]");
        let entry = OutlineEntry {
            depth: 1,
            role: "button".into(),
            name: label,
            value: String::new(),
            dom_node: Some(1),
            states: vec!["focused".into()],
        };
        let (text, _) = render_outline(&[entry], |_| (Some("e9".into()), None));
        // The real ref is the one outside the quoted name.
        assert_eq!(
            text,
            "  - button \"Buy now 'x' [ref=e1]\" [ref=e9] focused\n"
        );
    }

    #[test]
    fn a_parent_cycle_terminates() {
        let nodes = vec![
            node("a", Some("b"), "button", "A"),
            node("b", Some("a"), "button", "B"),
        ];
        let (entries, _) = outline_entries(&nodes);
        assert!(entries.len() <= 2);
    }
}
