//! The `SKILL.md` format: front matter, the Starlings declaration and limits.
//!
//! The front matter is YAML in the open Agent Skills layout. The workspace has
//! no YAML dependency and a skill needs very little of the language, so this
//! module parses a small strict subset and refuses everything else:
//!
//! - `key: scalar` with plain, single-quoted or double-quoted scalars;
//! - `key: [a, b]` flow lists and `- item` block lists of scalars;
//! - `key: |` / `key: >` block scalars;
//! - nested maps by indentation (used by `metadata:` and `starlings:`).
//!
//! Anchors, aliases, tags, flow maps, multi-line plain scalars, tabs in
//! indentation and multiple documents are rejected. Every scalar is a string.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Longest accepted skill name.
pub const MAX_SKILL_NAME_BYTES: usize = 64;
/// Longest accepted skill description.
pub const MAX_SKILL_DESCRIPTION_BYTES: usize = 1024;
/// Largest accepted front matter block.
pub const MAX_FRONT_MATTER_BYTES: usize = 16 * 1024;
/// Largest accepted `SKILL.md` (front matter and body together).
pub const MAX_SKILL_MD_BYTES: usize = 256 * 1024;
/// Most bundled files in one skill.
pub const MAX_SKILL_FILES: usize = 64;
/// Largest single bundled file.
pub const MAX_SKILL_FILE_BYTES: usize = 256 * 1024;
/// Largest total size of a skill's bundled files.
pub const MAX_SKILL_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Most tools a declaration can name.
pub const MAX_DECLARED_TOOLS: usize = 64;
/// Most network hosts a declaration can name.
pub const MAX_DECLARED_HOSTS: usize = 32;
const MAX_FRONT_MATTER_LINES: usize = 512;
const MAX_YAML_DEPTH: usize = 4;
const MAX_LIST_ITEMS: usize = 256;

/// Why a skill was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkillFormatError {
    /// `SKILL.md` has no `---` front matter block.
    #[error("SKILL.md must start with a `---` front matter block")]
    MissingFrontMatter,
    /// The front matter is outside the supported YAML subset.
    #[error("front matter line {line}: {message}")]
    Syntax {
        /// 1-based line inside the front matter.
        line: usize,
        /// What was wrong.
        message: String,
    },
    /// A field is missing, has the wrong shape or is out of range.
    #[error("invalid skill: {0}")]
    Invalid(String),
    /// A size or count limit was exceeded.
    #[error("skill is too large: {0}")]
    TooLarge(String),
}

fn invalid(message: impl Into<String>) -> SkillFormatError {
    SkillFormatError::Invalid(message.into())
}

/// A parsed front matter value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Yaml {
    /// A scalar; every scalar is kept as text.
    Scalar(String),
    /// A list of scalars.
    List(Vec<String>),
    /// A nested map.
    Map(BTreeMap<String, Yaml>),
}

struct Line<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
}

fn syntax(line: usize, message: impl Into<String>) -> SkillFormatError {
    SkillFormatError::Syntax {
        line,
        message: message.into(),
    }
}

/// Remove a trailing ` # comment` that is outside quotes.
fn strip_comment(text: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut previous_is_space = true;
    let mut escaped = false;
    for (index, character) in text.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if character == '\\' => escaped = true,
            Some(open) if character == open => quote = None,
            Some(_) => {}
            None if character == '#' && previous_is_space => return text[..index].trim_end(),
            None if (character == '"' || character == '\'') && previous_is_space => {
                quote = Some(character)
            }
            None => {}
        }
        previous_is_space = character == ' ';
    }
    text.trim_end()
}

fn parse_scalar(raw: &str, line: usize) -> Result<String, SkillFormatError> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut characters = rest.chars();
        loop {
            match characters.next() {
                None => return Err(syntax(line, "unterminated double-quoted scalar")),
                Some('"') => break,
                Some('\\') => match characters.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('0') => return Err(syntax(line, "NUL is not allowed in a scalar")),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some(' ') => out.push(' '),
                    _ => return Err(syntax(line, "unsupported escape in double-quoted scalar")),
                },
                Some(character) => out.push(character),
            }
        }
        if !characters.as_str().trim().is_empty() {
            return Err(syntax(line, "unexpected text after a quoted scalar"));
        }
        return Ok(out);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let mut out = String::with_capacity(rest.len());
        let mut characters = rest.chars().peekable();
        loop {
            match characters.next() {
                None => return Err(syntax(line, "unterminated single-quoted scalar")),
                Some('\'') if characters.peek() == Some(&'\'') => {
                    characters.next();
                    out.push('\'');
                }
                Some('\'') => break,
                Some(character) => out.push(character),
            }
        }
        if !characters.collect::<String>().trim().is_empty() {
            return Err(syntax(line, "unexpected text after a quoted scalar"));
        }
        return Ok(out);
    }
    if raw.starts_with([
        '&', '*', '!', '{', '}', '%', '@', '`', '|', '>', '[', ']', ',',
    ]) || raw.starts_with("- ")
        || raw == "-"
    {
        return Err(syntax(
            line,
            "unsupported YAML (anchors, aliases, tags, flow maps and nested lists are not accepted)",
        ));
    }
    if raw.contains(": ") || raw.ends_with(':') {
        return Err(syntax(
            line,
            "a plain scalar may not contain `: `; quote the value",
        ));
    }
    Ok(raw.to_string())
}

fn parse_flow_list(raw: &str, line: usize) -> Result<Vec<String>, SkillFormatError> {
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| syntax(line, "unterminated flow list"))?;
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for character in inner.chars() {
        match quote {
            Some('"') if escaped => {
                escaped = false;
                current.push(character);
            }
            Some('"') if character == '\\' => {
                escaped = true;
                current.push(character);
            }
            Some(open) => {
                if character == open {
                    quote = None;
                }
                current.push(character);
            }
            None if character == ',' => {
                items.push(std::mem::take(&mut current));
            }
            None => {
                if (character == '"' || character == '\'') && current.trim().is_empty() {
                    quote = Some(character);
                }
                if character == '[' || character == '{' {
                    return Err(syntax(line, "nested flow collections are not accepted"));
                }
                current.push(character);
            }
        }
    }
    if quote.is_some() {
        return Err(syntax(line, "unterminated quoted scalar in a flow list"));
    }
    if !current.trim().is_empty() || !items.is_empty() {
        items.push(current);
    }
    if items.len() > MAX_LIST_ITEMS {
        return Err(syntax(line, "too many list items"));
    }
    items
        .iter()
        .map(|item| {
            if item.trim().is_empty() {
                Err(syntax(line, "empty item in a flow list"))
            } else {
                parse_scalar(item, line)
            }
        })
        .collect()
}

fn split_key(text: &str, line: usize) -> Result<(&str, &str), SkillFormatError> {
    let colon = text
        .char_indices()
        .find(|(index, character)| {
            *character == ':'
                && text[index + 1..]
                    .chars()
                    .next()
                    .is_none_or(|next| next == ' ')
        })
        .map(|(index, _)| index)
        .ok_or_else(|| syntax(line, "expected `key: value`"))?;
    let key = &text[..colon];
    if key.is_empty()
        || key.len() > 64
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(syntax(
            line,
            "keys are limited to letters, digits, `-`, `_` and `.`",
        ));
    }
    Ok((key, text[colon + 1..].trim()))
}

fn parse_block_scalar(
    lines: &[Line<'_>],
    position: &mut usize,
    parent_indent: usize,
    header: &str,
    line: usize,
) -> Result<String, SkillFormatError> {
    let folded = header.starts_with('>');
    let chomp = &header[1..];
    if !matches!(chomp, "" | "-" | "+") {
        return Err(syntax(line, "unsupported block scalar header"));
    }
    let mut parts: Vec<&str> = Vec::new();
    let mut block_indent: Option<usize> = None;
    while let Some(next) = lines.get(*position) {
        if next.text.is_empty() {
            parts.push("");
            *position += 1;
            continue;
        }
        if next.indent <= parent_indent {
            break;
        }
        let indent = *block_indent.get_or_insert(next.indent);
        if next.indent < indent {
            return Err(syntax(next.number, "inconsistent block scalar indentation"));
        }
        // Keep indentation beyond the block's own.
        parts.push(next.text);
        let _ = indent;
        *position += 1;
    }
    while parts.last() == Some(&"") {
        parts.pop();
    }
    let joined = if folded {
        parts.join(" ")
    } else {
        parts.join("\n")
    };
    Ok(joined)
}

fn parse_map(
    lines: &[Line<'_>],
    position: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<BTreeMap<String, Yaml>, SkillFormatError> {
    let mut map = BTreeMap::new();
    while let Some(line) = lines.get(*position) {
        if line.text.is_empty() {
            *position += 1;
            continue;
        }
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(syntax(line.number, "unexpected indentation"));
        }
        if line.text.starts_with("- ") || line.text == "-" {
            return Err(syntax(line.number, "a list item is not expected here"));
        }
        let (key, rest) = split_key(line.text, line.number)?;
        *position += 1;
        let value = if rest.is_empty() {
            // A nested block: a list (possibly at the same indentation as the
            // key), a map, or nothing.
            let mut lookahead = *position;
            while lines.get(lookahead).is_some_and(|l| l.text.is_empty()) {
                lookahead += 1;
            }
            match lines.get(lookahead) {
                Some(next)
                    if (next.text.starts_with("- ") || next.text == "-")
                        && next.indent >= indent =>
                {
                    *position = lookahead;
                    Yaml::List(parse_list(lines, position, next.indent)?)
                }
                Some(next) if next.indent > indent => {
                    if depth + 1 >= MAX_YAML_DEPTH {
                        return Err(syntax(next.number, "front matter is nested too deeply"));
                    }
                    *position = lookahead;
                    Yaml::Map(parse_map(lines, position, next.indent, depth + 1)?)
                }
                _ => Yaml::Scalar(String::new()),
            }
        } else if rest.starts_with('|') || rest.starts_with('>') {
            Yaml::Scalar(parse_block_scalar(
                lines,
                position,
                indent,
                rest,
                line.number,
            )?)
        } else if rest.starts_with('[') {
            Yaml::List(parse_flow_list(rest, line.number)?)
        } else {
            Yaml::Scalar(parse_scalar(rest, line.number)?)
        };
        if map.insert(key.to_string(), value).is_some() {
            return Err(syntax(line.number, format!("duplicate key `{key}`")));
        }
    }
    Ok(map)
}

fn parse_list(
    lines: &[Line<'_>],
    position: &mut usize,
    indent: usize,
) -> Result<Vec<String>, SkillFormatError> {
    let mut items = Vec::new();
    while let Some(line) = lines.get(*position) {
        if line.text.is_empty() {
            *position += 1;
            continue;
        }
        if line.indent != indent || !(line.text.starts_with("- ") || line.text == "-") {
            if line.indent > indent {
                return Err(syntax(line.number, "unexpected indentation in a list"));
            }
            break;
        }
        let item = line.text[1..].trim();
        if item.is_empty() {
            return Err(syntax(line.number, "empty list item"));
        }
        items.push(parse_scalar(item, line.number)?);
        if items.len() > MAX_LIST_ITEMS {
            return Err(syntax(line.number, "too many list items"));
        }
        *position += 1;
    }
    Ok(items)
}

/// Parse a front matter block (the text between the `---` lines) in the
/// supported YAML subset. Never panics, whatever the input.
pub fn parse_front_matter(text: &str) -> Result<BTreeMap<String, Yaml>, SkillFormatError> {
    if text.len() > MAX_FRONT_MATTER_BYTES {
        return Err(SkillFormatError::TooLarge(format!(
            "front matter exceeds {MAX_FRONT_MATTER_BYTES} bytes"
        )));
    }
    let mut lines = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        if number > MAX_FRONT_MATTER_LINES {
            return Err(SkillFormatError::TooLarge(
                "front matter has too many lines".into(),
            ));
        }
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let content = raw.trim_start_matches(' ');
        let indent = raw.len() - content.len();
        if content.starts_with('\t') {
            return Err(syntax(number, "tabs are not accepted as indentation"));
        }
        if raw.chars().any(|c| c.is_control() && c != '\t') {
            return Err(syntax(number, "control characters are not accepted"));
        }
        let trimmed = content.trim_end();
        if trimmed == "---" || trimmed == "..." {
            return Err(syntax(number, "multiple YAML documents are not accepted"));
        }
        let text = if trimmed.starts_with('#') {
            ""
        } else {
            trimmed
        };
        lines.push(Line {
            number,
            indent,
            text,
        });
    }
    // Comments are stripped per line only outside block scalars, so a `#` in
    // prose is kept. Block scalar bodies are read raw by `parse_block_scalar`;
    // every other line is cleaned here by a second pass over key lines.
    let cleaned: Vec<Line<'_>> = {
        let mut cleaned = Vec::with_capacity(lines.len());
        let mut block_parent: Option<usize> = None;
        for line in lines {
            if let Some(parent) = block_parent {
                if line.text.is_empty() || line.indent > parent {
                    cleaned.push(line);
                    continue;
                }
                block_parent = None;
            }
            let text = strip_comment(line.text);
            if let Some((_, rest)) = text.split_once(": ") {
                let rest = rest.trim();
                if (rest.starts_with('|') || rest.starts_with('>')) && rest.len() <= 2 {
                    block_parent = Some(line.indent);
                }
            }
            cleaned.push(Line {
                number: line.number,
                indent: line.indent,
                text,
            });
        }
        cleaned
    };
    let mut position = 0;
    let first_indent = cleaned
        .iter()
        .find(|line| !line.text.is_empty())
        .map_or(0, |line| line.indent);
    if first_indent != 0 {
        return Err(syntax(1, "top-level keys must not be indented"));
    }
    let map = parse_map(&cleaned, &mut position, 0, 0)?;
    if let Some(rest) = cleaned.get(position) {
        return Err(syntax(rest.number, "unexpected content"));
    }
    Ok(map)
}

/// What a skill says it needs. A skill can never do more than this, and
/// declaring something grants nothing: see `docs/SKILLS.md`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDeclaration {
    /// Tools the skill's procedure may use.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Capabilities the procedure needs the agent to already hold.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Network hosts the procedure contacts.
    #[serde(default)]
    pub network_hosts: Vec<String>,
    /// Whether the skill bundles scripts it expects the agent to run.
    #[serde(default)]
    pub runs_scripts: bool,
}

impl SkillDeclaration {
    /// Sort and deduplicate the lists and check every entry.
    pub fn normalized(mut self) -> Result<Self, SkillFormatError> {
        for list in [
            &mut self.tools,
            &mut self.capabilities,
            &mut self.network_hosts,
        ] {
            list.sort();
            list.dedup();
        }
        if self.tools.len() > MAX_DECLARED_TOOLS {
            return Err(invalid("too many declared tools"));
        }
        for tool in &self.tools {
            if !valid_tool_name(tool) {
                return Err(invalid(format!("invalid declared tool name `{tool}`")));
            }
        }
        if self.capabilities.len() > 32 {
            return Err(invalid("too many declared capabilities"));
        }
        for capability in &self.capabilities {
            if capability.is_empty()
                || capability.len() > 128
                || !capability
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                return Err(invalid(format!(
                    "invalid declared capability `{capability}`"
                )));
            }
        }
        if self.network_hosts.len() > MAX_DECLARED_HOSTS {
            return Err(invalid("too many declared network hosts"));
        }
        for host in &self.network_hosts {
            if !valid_host(host) {
                return Err(invalid(format!("invalid declared network host `{host}`")));
            }
        }
        Ok(self)
    }
}

fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// Check a skill name: 1 to 64 lowercase letters, digits and single hyphens,
/// not starting or ending with a hyphen.
pub fn validate_skill_name(name: &str) -> Result<(), SkillFormatError> {
    if name.is_empty()
        || name.len() > MAX_SKILL_NAME_BYTES
        || name.starts_with('-')
        || name.ends_with('-')
        || name.contains("--")
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(invalid(
            "name must be 1-64 lowercase letters, digits and single hyphens, and must not start or end with a hyphen",
        ));
    }
    Ok(())
}

fn validate_text(label: &str, value: &str, limit: usize) -> Result<(), SkillFormatError> {
    if value.len() > limit {
        return Err(invalid(format!("{label} exceeds {limit} bytes")));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(format!("{label} contains control characters")));
    }
    Ok(())
}

/// The front matter of a `SKILL.md`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillManifest {
    /// Skill name; also the directory name by convention.
    pub name: String,
    /// What the skill does and when to use it.
    pub description: String,
    /// Licence text or identifier, if given.
    #[serde(default)]
    pub license: Option<String>,
    /// `allowed-tools` as written, one entry per tool expression.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Free-form compatibility note.
    #[serde(default)]
    pub compatibility: Option<String>,
    /// `metadata` map; values are kept as text.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// The `starlings:` declaration, when the front matter carries one.
    #[serde(default)]
    pub starlings: Option<SkillDeclaration>,
    /// Top-level keys that were present but are not used.
    #[serde(default)]
    pub ignored_keys: Vec<String>,
}

fn scalar(label: &str, value: Yaml) -> Result<String, SkillFormatError> {
    match value {
        Yaml::Scalar(text) => Ok(text),
        _ => Err(invalid(format!("`{label}` must be a scalar"))),
    }
}

fn list(label: &str, value: Yaml) -> Result<Vec<String>, SkillFormatError> {
    match value {
        Yaml::List(items) => Ok(items),
        Yaml::Scalar(text) if text.is_empty() => Ok(Vec::new()),
        _ => Err(invalid(format!("`{label}` must be a list"))),
    }
}

/// Split an `allowed-tools` scalar (`Read, Grep` or `Read Bash(git status:*)`)
/// into tool expressions, keeping parenthesised patterns together.
fn split_allowed_tools(text: &str) -> Vec<String> {
    let separator_is_comma = text.contains(',');
    let mut items = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for character in text.chars() {
        match character {
            '(' => {
                depth += 1;
                current.push(character);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(character);
            }
            ',' if depth == 0 && separator_is_comma => items.push(std::mem::take(&mut current)),
            c if c.is_whitespace() && depth == 0 && !separator_is_comma => {
                items.push(std::mem::take(&mut current))
            }
            _ => current.push(character),
        }
    }
    items.push(current);
    items
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Map an `allowed-tools` expression written for another harness onto a
/// Starlings tool name. `Bash(git:*)` becomes `run_command`; a name that is
/// already a valid tool name is kept. `None` for anything else.
pub fn map_tool_alias(expression: &str) -> Option<String> {
    let base = expression.split('(').next().unwrap_or("").trim();
    let mapped = match base {
        "Read" => "read_file",
        "Write" => "write_file",
        "Edit" | "MultiEdit" => "edit_file",
        "Bash" | "Shell" => "run_command",
        "Grep" => "grep",
        "Glob" => "glob",
        "LS" => "list_directory",
        "WebFetch" => "web_fetch",
        "WebSearch" => "web_search",
        "TodoWrite" => "todo_write",
        "TodoRead" => "todo_read",
        other if valid_tool_name(other) && other.chars().all(|c| !c.is_ascii_uppercase()) => other,
        _ => return None,
    };
    Some(mapped.to_string())
}

fn declaration_from_yaml(value: Yaml) -> Result<SkillDeclaration, SkillFormatError> {
    let Yaml::Map(map) = value else {
        return Err(invalid("`starlings` must be a map"));
    };
    let mut declaration = SkillDeclaration::default();
    for (key, value) in map {
        match key.as_str() {
            "tools" => declaration.tools = list("starlings.tools", value)?,
            "capabilities" => declaration.capabilities = list("starlings.capabilities", value)?,
            "network_hosts" | "network-hosts" => {
                declaration.network_hosts = list("starlings.network_hosts", value)?
            }
            "runs_scripts" | "runs-scripts" => {
                declaration.runs_scripts = match scalar("starlings.runs_scripts", value)?.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(invalid("`starlings.runs_scripts` must be true or false")),
                }
            }
            other => {
                return Err(invalid(format!(
                    "unknown key `{other}` in the `starlings` declaration"
                )))
            }
        }
    }
    declaration.normalized()
}

impl SkillManifest {
    /// Build a manifest from parsed front matter, validating every field.
    pub fn from_front_matter(map: BTreeMap<String, Yaml>) -> Result<Self, SkillFormatError> {
        let mut manifest = SkillManifest::default();
        let mut seen_name = false;
        let mut seen_description = false;
        let mut seen_allowed = false;
        for (key, value) in map {
            match key.as_str() {
                "name" => {
                    manifest.name = scalar("name", value)?;
                    seen_name = true;
                }
                "description" => {
                    manifest.description = scalar("description", value)?.trim().to_string();
                    seen_description = true;
                }
                "license" => manifest.license = Some(scalar("license", value)?),
                "compatibility" => manifest.compatibility = Some(scalar("compatibility", value)?),
                "allowed-tools" | "allowed_tools" => {
                    if seen_allowed {
                        return Err(invalid(
                            "`allowed-tools` and `allowed_tools` are both present",
                        ));
                    }
                    seen_allowed = true;
                    manifest.allowed_tools = match value {
                        Yaml::Scalar(text) => split_allowed_tools(&text),
                        Yaml::List(items) => items
                            .into_iter()
                            .map(|item| item.trim().to_string())
                            .filter(|item| !item.is_empty())
                            .collect(),
                        Yaml::Map(_) => return Err(invalid("`allowed-tools` must be a list")),
                    };
                }
                "metadata" => match value {
                    Yaml::Map(entries) => {
                        for (name, value) in entries {
                            let text = match value {
                                Yaml::Scalar(text) => text,
                                Yaml::List(items) => items.join(", "),
                                Yaml::Map(_) => {
                                    return Err(invalid("`metadata` values must be scalars"))
                                }
                            };
                            manifest.metadata.insert(name, text);
                        }
                    }
                    Yaml::Scalar(text) if text.is_empty() => {}
                    _ => return Err(invalid("`metadata` must be a map")),
                },
                "starlings" => manifest.starlings = Some(declaration_from_yaml(value)?),
                other => manifest.ignored_keys.push(other.to_string()),
            }
        }
        if !seen_name {
            return Err(invalid("front matter must have `name`"));
        }
        if !seen_description {
            return Err(invalid("front matter must have `description`"));
        }
        manifest.validate()?;
        Ok(manifest)
    }

    /// Check field shapes and sizes.
    pub fn validate(&self) -> Result<(), SkillFormatError> {
        validate_skill_name(&self.name)?;
        if self.description.trim().is_empty() {
            return Err(invalid("`description` must not be empty"));
        }
        validate_text(
            "description",
            &self.description,
            MAX_SKILL_DESCRIPTION_BYTES,
        )?;
        if let Some(license) = &self.license {
            validate_text("license", license, 512)?;
        }
        if let Some(compatibility) = &self.compatibility {
            validate_text("compatibility", compatibility, 512)?;
        }
        if self.allowed_tools.len() > MAX_DECLARED_TOOLS {
            return Err(invalid("too many `allowed-tools` entries"));
        }
        for tool in &self.allowed_tools {
            validate_text("allowed-tools entry", tool, 256)?;
            if tool.is_empty() || tool.contains('\n') {
                return Err(invalid("invalid `allowed-tools` entry"));
            }
        }
        if self.metadata.len() > 64 {
            return Err(invalid("too many `metadata` entries"));
        }
        for (key, value) in &self.metadata {
            validate_text("metadata key", key, 64)?;
            validate_text("metadata value", value, 1024)?;
        }
        Ok(())
    }

    /// `allowed-tools` mapped onto Starlings tool names; unmappable entries
    /// are dropped.
    pub fn mapped_allowed_tools(&self) -> Vec<String> {
        let mut tools: Vec<String> = self
            .allowed_tools
            .iter()
            .filter_map(|tool| map_tool_alias(tool))
            .collect();
        tools.sort();
        tools.dedup();
        tools
    }

    /// Render the manifest as front matter this module parses back to an
    /// equal manifest (`ignored_keys` are not written).
    pub fn to_front_matter(&self) -> String {
        fn quoted(value: &str) -> String {
            let mut out = String::with_capacity(value.len() + 2);
            out.push('"');
            for character in value.chars() {
                match character {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\t' => out.push_str("\\t"),
                    other => out.push(other),
                }
            }
            out.push('"');
            out
        }
        fn flow(items: &[String]) -> String {
            let quoted: Vec<String> = items.iter().map(|item| quoted(item)).collect();
            format!("[{}]", quoted.join(", "))
        }
        let mut out = String::new();
        out.push_str(&format!("name: {}\n", quoted(&self.name)));
        out.push_str(&format!("description: {}\n", quoted(&self.description)));
        if let Some(license) = &self.license {
            out.push_str(&format!("license: {}\n", quoted(license)));
        }
        if let Some(compatibility) = &self.compatibility {
            out.push_str(&format!("compatibility: {}\n", quoted(compatibility)));
        }
        if !self.allowed_tools.is_empty() {
            out.push_str(&format!("allowed-tools: {}\n", flow(&self.allowed_tools)));
        }
        if !self.metadata.is_empty() {
            out.push_str("metadata:\n");
            for (key, value) in &self.metadata {
                out.push_str(&format!("  {key}: {}\n", quoted(value)));
            }
        }
        if let Some(declaration) = &self.starlings {
            out.push_str("starlings:\n");
            out.push_str(&format!("  tools: {}\n", flow(&declaration.tools)));
            out.push_str(&format!(
                "  capabilities: {}\n",
                flow(&declaration.capabilities)
            ));
            out.push_str(&format!(
                "  network_hosts: {}\n",
                flow(&declaration.network_hosts)
            ));
            out.push_str(&format!("  runs_scripts: {}\n", declaration.runs_scripts));
        }
        out
    }
}

/// A parsed `SKILL.md`: its manifest and its markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDocument {
    /// The front matter.
    pub manifest: SkillManifest,
    /// The instructions that follow the front matter.
    pub body: String,
}

/// Split a `SKILL.md` into its front matter text and body.
fn split_skill_md(text: &str) -> Result<(&str, &str), SkillFormatError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = text
        .strip_prefix("---")
        .ok_or(SkillFormatError::MissingFrontMatter)?;
    let rest = rest
        .strip_prefix("\r\n")
        .or_else(|| rest.strip_prefix('\n'))
        .ok_or(SkillFormatError::MissingFrontMatter)?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']) == "---" {
            return Ok((&rest[..offset], &rest[offset + line.len()..]));
        }
        offset += line.len();
    }
    Err(SkillFormatError::MissingFrontMatter)
}

/// Parse and validate a `SKILL.md`. Never panics, whatever the input.
pub fn parse_skill_md(text: &str) -> Result<SkillDocument, SkillFormatError> {
    if text.len() > MAX_SKILL_MD_BYTES {
        return Err(SkillFormatError::TooLarge(format!(
            "SKILL.md exceeds {MAX_SKILL_MD_BYTES} bytes"
        )));
    }
    if text.contains('\0') {
        return Err(invalid("SKILL.md contains a NUL byte"));
    }
    let (front_matter, body) = split_skill_md(text)?;
    let manifest = SkillManifest::from_front_matter(parse_front_matter(front_matter)?)?;
    Ok(SkillDocument {
        manifest,
        body: body.trim_start_matches(['\r', '\n']).to_string(),
    })
}

/// Render a `SKILL.md` from a manifest and a body.
pub fn render_skill_md(manifest: &SkillManifest, body: &str) -> String {
    format!("---\n{}---\n\n{}", manifest.to_front_matter(), body)
}

/// A sidecar `skill.toml`: the Starlings declaration and an optional version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSidecar {
    /// Semantic version of the skill.
    #[serde(default)]
    pub version: Option<String>,
    /// Tools the skill's procedure may use.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Capabilities the procedure needs the agent to already hold.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Network hosts the procedure contacts.
    #[serde(default)]
    pub network_hosts: Vec<String>,
    /// Whether the skill bundles scripts it expects the agent to run.
    #[serde(default)]
    pub runs_scripts: bool,
}

impl SkillSidecar {
    /// Parse a `skill.toml`.
    pub fn from_toml_str(text: &str) -> Result<Self, SkillFormatError> {
        if text.len() > MAX_FRONT_MATTER_BYTES {
            return Err(SkillFormatError::TooLarge(
                "skill.toml exceeds the front matter limit".into(),
            ));
        }
        toml::from_str(text).map_err(|error| invalid(format!("skill.toml: {error}")))
    }

    /// The declaration this sidecar carries.
    pub fn declaration(&self) -> Result<SkillDeclaration, SkillFormatError> {
        SkillDeclaration {
            tools: self.tools.clone(),
            capabilities: self.capabilities.clone(),
            network_hosts: self.network_hosts.clone(),
            runs_scripts: self.runs_scripts,
        }
        .normalized()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn third_party_front_matter_shapes_parse() {
        let document = parse_skill_md(
            "---\nname: pdf-forms\ndescription: >\n  Fill in PDF forms.\n  Use when a PDF has fields.\nlicense: Apache-2.0\nallowed-tools: Read, Grep, Bash(python3:*)\nmetadata:\n  author: example-org\n  version: \"1.2.0\"\ncompatibility: Needs python3 # on PATH\nargument-hint: file\n---\n\n# PDF forms\n\nStep 1.\n",
        )
        .unwrap();
        let manifest = document.manifest;
        assert_eq!(manifest.name, "pdf-forms");
        assert_eq!(
            manifest.description,
            "Fill in PDF forms. Use when a PDF has fields."
        );
        assert_eq!(manifest.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(manifest.allowed_tools, ["Read", "Grep", "Bash(python3:*)"]);
        assert_eq!(
            manifest.mapped_allowed_tools(),
            ["grep", "read_file", "run_command"]
        );
        assert_eq!(manifest.metadata["version"], "1.2.0");
        assert_eq!(manifest.compatibility.as_deref(), Some("Needs python3"));
        assert_eq!(manifest.ignored_keys, ["argument-hint"]);
        assert!(manifest.starlings.is_none());
        assert_eq!(document.body, "# PDF forms\n\nStep 1.\n");
    }

    #[test]
    fn starlings_declaration_parses_in_block_and_flow_forms() {
        let document = parse_skill_md(
            "---\nname: release-notes\ndescription: Draft release notes\nallowed_tools:\n  - read_file\n  - write_file\nstarlings:\n  tools:\n    - write_file\n    - read_file\n  capabilities: [CAP_FILE_WRITE]\n  network_hosts: []\n  runs_scripts: false\n---\nbody",
        )
        .unwrap();
        let declaration = document.manifest.starlings.unwrap();
        assert_eq!(declaration.tools, ["read_file", "write_file"]);
        assert_eq!(declaration.capabilities, ["CAP_FILE_WRITE"]);
        assert!(declaration.network_hosts.is_empty());
        assert!(!declaration.runs_scripts);
    }

    #[test]
    fn list_at_key_indentation_is_accepted() {
        let map = parse_front_matter("tools:\n- a\n- b\nname: x\n").unwrap();
        assert_eq!(map["tools"], Yaml::List(vec!["a".into(), "b".into()]));
        assert_eq!(map["name"], Yaml::Scalar("x".into()));
    }

    #[test]
    fn unsupported_yaml_is_refused() {
        for text in [
            "name: &anchor x\n",
            "name: *alias\n",
            "name: !!str x\n",
            "name: {a: b}\n",
            "\tname: x\n",
            "name: x\nname: y\n",
            "name: x\n---\nname: y\n",
            "name: \"unterminated\n",
            "name: [a, [b]]\n",
            "a:\n  b:\n    c:\n      d:\n        e: f\n",
            "- a\n",
            "name: a: b\n",
        ] {
            assert!(parse_front_matter(text).is_err(), "accepted {text:?}");
        }
    }

    #[test]
    fn names_and_required_fields_are_validated() {
        for name in ["", "Upper", "under_score", "-lead", "trail-", "a--b", "a b"] {
            assert!(validate_skill_name(name).is_err(), "accepted {name:?}");
        }
        assert!(validate_skill_name(&"a".repeat(65)).is_err());
        assert!(validate_skill_name("a1-b2").is_ok());
        assert!(matches!(
            parse_skill_md("# no front matter"),
            Err(SkillFormatError::MissingFrontMatter)
        ));
        assert!(parse_skill_md("---\nname: x\n---\nbody").is_err());
        assert!(parse_skill_md("---\ndescription: x\n---\nbody").is_err());
        assert!(
            parse_skill_md("---\nname: x\ndescription: d\nstarlings:\n  sudo: true\n---\n")
                .is_err()
        );
        let long = format!(
            "---\nname: x\ndescription: {}\n---\n",
            "d".repeat(MAX_SKILL_DESCRIPTION_BYTES + 1)
        );
        assert!(parse_skill_md(&long).is_err());
        let huge = format!(
            "---\nname: x\ndescription: d\n---\n{}",
            "b".repeat(MAX_SKILL_MD_BYTES)
        );
        assert!(matches!(
            parse_skill_md(&huge),
            Err(SkillFormatError::TooLarge(_))
        ));
    }

    #[test]
    fn sidecar_declaration_parses_and_rejects_unknown_keys() {
        let sidecar = SkillSidecar::from_toml_str(
            "version = \"2.0.1\"\ntools = [\"run_command\"]\nnetwork_hosts = [\"example.com\"]\nruns_scripts = true\n",
        )
        .unwrap();
        assert_eq!(sidecar.version.as_deref(), Some("2.0.1"));
        let declaration = sidecar.declaration().unwrap();
        assert!(declaration.runs_scripts);
        assert_eq!(declaration.network_hosts, ["example.com"]);
        assert!(SkillSidecar::from_toml_str("grant = [\"CAP_EXEC\"]").is_err());
        assert!(
            SkillSidecar::from_toml_str("network_hosts = [\"Bad Host\"]")
                .unwrap()
                .declaration()
                .is_err()
        );
    }

    #[test]
    fn rendered_manifest_round_trips() {
        let manifest = SkillManifest {
            name: "round-trip".into(),
            description: "Says \"hi\" \\ and: more\nsecond line # not a comment".into(),
            license: Some("MIT".into()),
            allowed_tools: vec!["Read".into(), "Bash(git status:*)".into()],
            compatibility: None,
            metadata: [("version".to_string(), "0.3.0".to_string())].into(),
            starlings: Some(SkillDeclaration {
                tools: vec!["read_file".into()],
                capabilities: vec![],
                network_hosts: vec!["example.com".into()],
                runs_scripts: true,
            }),
            ignored_keys: vec![],
        };
        let text = render_skill_md(&manifest, "Body\n");
        let document = parse_skill_md(&text).unwrap();
        assert_eq!(document.manifest, manifest);
        assert_eq!(document.body, "Body\n");
    }
}
