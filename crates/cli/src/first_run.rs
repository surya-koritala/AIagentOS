//! What `starlings` says when it is started before a model provider is set up.
//!
//! Without this the first run booted the kernel, created the data directory
//! and an agent row, and then stopped at a connection error that named a
//! provider the user never chose.

use std::path::Path;

use kernel::config::Config;

use crate::providers::provider_from_config;

/// Guidance for a start with no usable model provider, or `None` when the
/// configured provider can be built.
///
/// `config_path` is where the configuration was looked for; the text says
/// whether a file exists there so the reader knows what to create or edit.
pub fn missing_provider_guidance(config: &Config, config_path: &Path) -> Option<String> {
    // Building the on-device adapter loads the model; the normal start-up
    // path does that once and reports its own errors.
    if config.llm_provider == "on-device" || provider_from_config(config).is_some() {
        return None;
    }
    let file_state = if config_path.exists() {
        "found, but it does not configure a usable provider"
    } else {
        "not found, so built-in defaults are in use"
    };
    Some(format!(
        "no model provider is configured, so there is nothing to send the prompt to.

  provider:      {provider} (endpoint or API key missing, or the name is unknown)
  configuration: {path} ({file_state})

Starlings works with any OpenAI-compatible endpoint. For a local llama.cpp
server (`llama-server -m <model.gguf>`), write this to the configuration file:

  llm_provider = \"llamacpp\"
  default_model = \"default\"
  data_dir = '{data_dir}'
  [api_keys]

then run `starlings models`: it lists the endpoint's models, or reports
`Discovery failed` when nothing answers there. Then start again.
Ollama, OpenRouter, vLLM, Glyd, any other OpenAI-compatible URL and the hosted
providers are covered in docs/QUICKSTART.md and docs/PROVIDERS.md.",
        provider = config.llm_provider,
        path = config_path.display(),
        data_dir = config.data_dir.display(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfigured_start_points_at_the_quickstart_and_a_configured_one_is_silent() {
        let missing = std::env::temp_dir().join(format!(
            "starlings-first-run-{}/config.toml",
            uuid::Uuid::new_v4()
        ));
        // A provider that needs an endpoint and has none, independent of any
        // key a developer shell may export for the default provider.
        let unconfigured = Config {
            llm_provider: "no-such-provider".into(),
            ..Config::default()
        };
        let text = missing_provider_guidance(&unconfigured, &missing).expect("guidance");
        assert!(text.contains("no model provider is configured"));
        assert!(text.contains("no-such-provider"));
        assert!(text.contains(&missing.display().to_string()));
        assert!(text.contains("not found"));
        assert!(text.contains("docs/QUICKSTART.md"));
        assert!(text.contains("starlings models"));

        // The preset has a default address and needs no key.
        let configured = Config {
            llm_provider: "llamacpp".into(),
            ..Config::default()
        };
        assert_eq!(missing_provider_guidance(&configured, &missing), None);
    }

    #[test]
    fn the_suggested_configuration_parses_and_selects_a_provider() {
        let config = Config {
            llm_provider: "no-such-provider".into(),
            data_dir: "/tmp/starlings-first-run-data".into(),
            ..Config::default()
        };
        let text = missing_provider_guidance(&config, Path::new("/nonexistent/config.toml"))
            .expect("guidance");
        let snippet: String = text
            .lines()
            .skip_while(|line| !line.trim_start().starts_with("llm_provider"))
            .take_while(|line| !line.trim().is_empty())
            .map(|line| format!("{}\n", line.trim()))
            .collect();
        let suggested = Config::from_toml(&snippet).expect("the printed snippet is valid");
        assert_eq!(suggested.llm_provider, "llamacpp");
        assert_eq!(missing_provider_guidance(&suggested, Path::new("/x")), None);
    }
}
