//! Property: capability values an operator configures always win over what
//! a provider's model listing reports, and never disturb values the operator
//! left unset.

use kernel::config::Config;
use kernel::connector::{
    CapabilityOverrides, ModelInfo, ModelSource, ProviderCapabilities, ReasoningEffortParameter,
};
use proptest::prelude::*;

fn window() -> impl Strategy<Value = Option<u32>> {
    prop::option::of(1u32..=2_000_000)
}

fn flag() -> impl Strategy<Value = Option<bool>> {
    prop::option::of(any::<bool>())
}

prop_compose! {
    fn discovered()(
        context_window in window(),
        max_output_tokens in window(),
        tool_calls in any::<bool>(),
        parallel_tool_calls in any::<bool>(),
        json_schema_output in any::<bool>(),
        forced_tool_choice in any::<bool>(),
        vision in any::<bool>(),
        reasoning_content in any::<bool>(),
        was_discovered in any::<bool>(),
    ) -> ModelInfo {
        ModelInfo::new(
            "model",
            ProviderCapabilities {
                context_window,
                max_output_tokens,
                tool_calls,
                parallel_tool_calls: parallel_tool_calls && tool_calls,
                json_schema_output,
                forced_tool_choice: forced_tool_choice && tool_calls,
                vision,
                reasoning_content,
                model_discovery: true,
                ..Default::default()
            },
            if was_discovered { ModelSource::Discovered } else { ModelSource::Default },
        )
    }
}

prop_compose! {
    fn overrides()(
        context_window in window(),
        max_output_tokens in window(),
        tool_calls in flag(),
        json_schema_output in flag(),
        forced_tool_choice in flag(),
        vision in flag(),
        reasoning_content in flag(),
        prompt_caching in flag(),
        reasoning_effort in proptest::option::of(prop_oneof![
            Just(ReasoningEffortParameter::None),
            Just(ReasoningEffortParameter::ReasoningEffort),
            Just(ReasoningEffortParameter::Reasoning),
            Just(ReasoningEffortParameter::Native),
        ]),
    ) -> CapabilityOverrides {
        CapabilityOverrides {
            context_window,
            max_output_tokens,
            tool_calls,
            json_schema_output,
            forced_tool_choice,
            vision,
            reasoning_content,
            prompt_caching,
            reasoning_effort,
        }
    }
}

proptest! {
    #[test]
    fn configured_capabilities_always_win_over_discovered(
        before in discovered(),
        overrides in overrides(),
    ) {
        let mut after = before.clone();
        overrides.apply(&mut after);

        // Every configured value is the effective value.
        prop_assert_eq!(
            after.context_window,
            overrides.context_window.or(before.context_window)
        );
        prop_assert_eq!(after.capabilities.context_window, after.context_window);
        prop_assert_eq!(
            after.capabilities.max_output_tokens,
            overrides.max_output_tokens.or(before.capabilities.max_output_tokens)
        );
        prop_assert_eq!(
            after.capabilities.tool_calls,
            overrides.tool_calls.unwrap_or(before.capabilities.tool_calls)
        );
        prop_assert_eq!(
            after.capabilities.json_schema_output,
            overrides.json_schema_output.unwrap_or(before.capabilities.json_schema_output)
        );
        prop_assert_eq!(
            after.capabilities.vision,
            overrides.vision.unwrap_or(before.capabilities.vision)
        );
        prop_assert_eq!(
            after.capabilities.reasoning_content,
            overrides.reasoning_content.unwrap_or(before.capabilities.reasoning_content)
        );
        prop_assert_eq!(
            after.capabilities.prompt_caching,
            overrides.prompt_caching.unwrap_or(before.capabilities.prompt_caching)
        );
        prop_assert_eq!(
            after.capabilities.reasoning_effort,
            overrides.reasoning_effort.unwrap_or(before.capabilities.reasoning_effort)
        );
        if let Some(forced) = overrides.forced_tool_choice {
            prop_assert_eq!(after.capabilities.forced_tool_choice, forced);
        }
        // Turning tool calls off cannot leave tool-only features on, unless
        // the operator set them explicitly.
        if overrides.tool_calls == Some(false) {
            prop_assert!(!after.capabilities.parallel_tool_calls);
            if overrides.forced_tool_choice.is_none() {
                prop_assert!(!after.capabilities.forced_tool_choice);
            }
        }
        // Identity and unrelated capabilities are never touched.
        prop_assert_eq!(&after.id, &before.id);
        prop_assert_eq!(
            after.capabilities.model_discovery,
            before.capabilities.model_discovery
        );
        // Provenance: any override marks the model configured; none leaves
        // the model exactly as discovered.
        if overrides.is_empty() {
            prop_assert_eq!(&after, &before);
        } else {
            prop_assert_eq!(after.source, ModelSource::Configured);
        }
        // Applying the same configuration again changes nothing.
        let mut twice = after.clone();
        overrides.apply(&mut twice);
        prop_assert_eq!(twice, after);
    }

    #[test]
    fn overrides_survive_a_configuration_file_round_trip(overrides in overrides()) {
        let config = Config {
            llm_provider: "openai-compatible".into(),
            provider: kernel::config::ProviderSettings {
                base_url: Some("http://127.0.0.1:9/v1".into()),
                capabilities: overrides.clone(),
                ..Default::default()
            },
            ..Config::default()
        };
        let text = toml::to_string(&config).unwrap();
        let restored = Config::from_toml(&text).unwrap();
        prop_assert_eq!(&restored.provider.capabilities, &overrides);
        prop_assert_eq!(restored.provider, config.provider);
    }
}

#[test]
fn provider_table_parses_documented_keys_and_rejects_bad_values() {
    let base = "llm_provider = \"openai-compatible\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n";
    let config = Config::from_toml(&format!(
        "{base}[provider]\nbase_url = \"http://127.0.0.1:8080/v1\"\napi_key_env = \"MY_KEY\"\n\
         tool_mode = \"json-schema\"\nmax_offered_tools = 12\ncontext_bytes_per_token = 1\ncore_tools = [\"read_file\"]\n\
         [provider.capabilities]\ncontext_window = 8192\ntool_calls = false\njson_schema_output = true\n"
    ))
    .unwrap();
    assert_eq!(
        config.provider.base_url.as_deref(),
        Some("http://127.0.0.1:8080/v1")
    );
    assert_eq!(config.provider.api_key_env.as_deref(), Some("MY_KEY"));
    assert_eq!(
        config.provider.tool_mode,
        kernel::connector::ToolMode::JsonSchema
    );
    assert_eq!(config.provider.max_offered_tools, 12);
    assert_eq!(config.provider.context_bytes_per_token, 1);
    assert_eq!(config.provider.core_tools, vec!["read_file".to_string()]);
    assert_eq!(config.provider.capabilities.context_window, Some(8192));
    assert_eq!(config.provider.capabilities.tool_calls, Some(false));
    assert_eq!(config.provider.capabilities.json_schema_output, Some(true));

    // Absent table: defaults, including the soft tool limit.
    let defaults = Config::from_toml(base).unwrap();
    assert_eq!(
        defaults.provider.tool_mode,
        kernel::connector::ToolMode::Auto
    );
    assert_eq!(defaults.provider.max_offered_tools, 25);
    assert_eq!(defaults.provider.context_bytes_per_token, 3);
    assert!(defaults
        .provider
        .core_tools
        .contains(&"read_file".to_string()));
    assert!(defaults.provider.capabilities.is_empty());

    for bad in [
        "[provider]\ntool_mode = \"grammar\"\n",
        "[provider]\nbase_url = \"ftp://example.test\"\n",
        "[provider]\napi_key_env = \"sk-not-a-name\"\n",
        "[provider]\nunknown_key = 1\n",
        "[provider]\ncontext_bytes_per_token = 0\n",
        "[provider]\ncontext_bytes_per_token = 9\n",
        "[provider.capabilities]\ncontext_window = 0\n",
        "[provider.capabilities]\nmax_output_tokens = 0\n",
        "[provider.capabilities]\ntools = true\n",
    ] {
        assert!(
            Config::from_toml(&format!("{base}{bad}")).is_err(),
            "accepted {bad:?}"
        );
    }
}
