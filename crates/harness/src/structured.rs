//! Reading structured output from a model's reply.
//!
//! Replies are asked for as one JSON object in a fenced block. Models wrap,
//! prefix and occasionally truncate; this reads the object out of whatever
//! arrived, and the caller asks once for a repair when that fails.

use serde::de::DeserializeOwned;

/// Why a reply could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StructuredError {
    /// The reply contains no JSON object.
    #[error("the reply contains no JSON object")]
    NoJson,
    /// The reply's JSON does not have the expected shape.
    #[error("the reply's JSON is not in the expected form: {0}")]
    Shape(String),
    /// The reply was read, but what it says cannot be used.
    #[error("{0}")]
    Invalid(String),
    /// The reply was cut off at the output-token limit.
    #[error("the reply was cut off at the output-token limit (finish reason: length), so it is incomplete; answer more briefly, or raise [budgets] max_output_tokens_per_request")]
    Truncated,
}

/// A phase reply that can also be asked for as JSON-schema constrained
/// output, where the model supports it.
pub trait PhaseReply: DeserializeOwned {
    /// Schema name sent to the provider.
    const NAME: &'static str;
    /// The JSON schema of the reply, as JSON text. Properties are written in
    /// the order the reply should give them: constrained decoders follow the
    /// schema's order. Every object requires all of its properties and
    /// allows no others, so a constrained reply cannot leave a field out.
    const SCHEMA: &'static str;
    /// What the schema cannot say: whether the reply can be used. The error
    /// is shown to the model when it is asked again.
    fn check(&self) -> Result<(), String> {
        Ok(())
    }
    /// Whether a reply that fails [`check`](Self::check) can still be used
    /// once the retries are spent, because the orchestrator has a safe,
    /// reported way to handle what is wrong with it. The default is no.
    fn usable_degraded(&self) -> bool {
        false
    }
}

/// The first complete top-level JSON object in `text`, ignoring whatever
/// follows it.
fn first_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let mut stream =
        serde_json::Deserializer::from_str(&text[start..]).into_iter::<serde::de::IgnoredAny>();
    stream.next()?.ok()?;
    Some(&text[start..start + stream.byte_offset()])
}

/// The candidate JSON texts in a reply, most likely first: fenced blocks
/// (last one first), then the first complete object in the text (trailing
/// text ignored), then the outermost braces of the whole text.
fn candidates(reply: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = reply;
    let mut blocks = Vec::new();
    while let Some(open) = rest.find("```") {
        let after = &rest[open + 3..];
        let body_start = after.find('\n').map_or(after.len(), |index| index + 1);
        let body = &after[body_start..];
        let Some(close) = body.find("```") else {
            break;
        };
        blocks.push(body[..close].trim());
        rest = &body[close + 3..];
    }
    found.extend(blocks.into_iter().rev());
    found.extend(first_object(reply));
    if let (Some(open), Some(close)) = (reply.find('{'), reply.rfind('}')) {
        if open < close {
            found.push(&reply[open..=close]);
        }
    }
    found
}

/// Parse a reply into `T`.
pub fn parse_reply<T: DeserializeOwned>(reply: &str) -> Result<T, StructuredError> {
    let mut last_error = StructuredError::NoJson;
    for candidate in candidates(reply) {
        if !candidate.starts_with('{') {
            continue;
        }
        match serde_json::from_str::<T>(candidate) {
            Ok(value) => return Ok(value),
            Err(error) => last_error = StructuredError::Shape(error.to_string()),
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct Reply {
        mode: String,
    }

    #[test]
    fn reads_fenced_bare_and_wrapped_json() {
        let expected = Reply {
            mode: "full".into(),
        };
        for reply in [
            "```json\n{\"mode\": \"full\"}\n```",
            "{\"mode\":\"full\"}",
            "Here you go:\n```\n{\"mode\": \"full\"}\n```\nDone.",
            "I think {\"mode\": \"full\"} is right.",
            "```json\n{\"mode\": \"light\"}\n```\nOn reflection:\n```json\n{\"mode\": \"full\"}\n```",
            // Trailing text after the first complete object is ignored, even
            // when it holds braces of its own.
            "{\"mode\": \"full\"}Human: thanks, now {\"mode\": \"light\"} please }",
            "{\"mode\": \"full\"}\n\nNote: braces } in a note { do not matter.",
        ] {
            assert_eq!(parse_reply::<Reply>(reply).unwrap(), expected, "{reply}");
        }
    }

    #[test]
    fn reports_missing_and_misshapen_json() {
        assert_eq!(
            parse_reply::<Reply>("no json here"),
            Err(StructuredError::NoJson)
        );
        assert!(matches!(
            parse_reply::<Reply>("```json\n{\"other\": 1}\n```"),
            Err(StructuredError::Shape(_))
        ));
        assert!(matches!(
            parse_reply::<Reply>("```json\n{\"mode\": \"full\"\n```"),
            Err(StructuredError::Shape(_))
        ));
    }
}
