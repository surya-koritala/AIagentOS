//! Starlings Integration & Property-Based Tests
//!
//! This crate contains integration tests and property-based tests
//! that validate cross-crate behavior and correctness properties.

#[cfg(test)]
mod agent_lifecycle_props;

#[cfg(test)]
mod lifecycle_coordinator;

#[cfg(test)]
mod managed_workspace_roots;

#[cfg(test)]
mod durable_checkpoints;

#[cfg(test)]
mod agent_package_e2e;

#[cfg(test)]
mod package_supply_chain_e2e;

#[cfg(test)]
mod scheduler_props;

#[cfg(test)]
mod context_props;

#[cfg(test)]
mod memory_props;

#[cfg(test)]
mod permission_props;

#[cfg(test)]
mod sandbox_props;

#[cfg(test)]
mod sandbox_surfaces;

#[cfg(test)]
mod connector_props;

#[cfg(all(test, feature = "wasm"))]
mod module_props;

#[cfg(test)]
mod ipc_props;

#[cfg(test)]
mod observability_props;

#[cfg(test)]
mod shutdown_props;

#[cfg(test)]
mod gate_adversarial_props;

#[cfg(test)]
mod vfs_handle_props;

#[cfg(test)]
mod prerequisite_props;

#[cfg(test)]
mod notification_props;

#[cfg(test)]
mod e2e_pipeline;

#[cfg(test)]
mod gemini_history;

#[cfg(test)]
mod provider_policy;

#[cfg(test)]
mod model_router;

#[cfg(test)]
mod provider_capability_props;

#[cfg(test)]
mod huggingface_router;

#[cfg(test)]
mod edge_cases;

#[cfg(test)]
mod os_enforcement;

#[cfg(test)]
mod browser_control;

#[cfg(test)]
mod hooks;

#[cfg(test)]
mod subagent_workspaces;

#[cfg(test)]
mod browser_action_props;

#[cfg(all(test, feature = "browser"))]
mod browser_chromium;

#[cfg(test)]
mod desktop_control;

#[cfg(test)]
mod desktop_action_props;

#[cfg(test)]
mod vision_attachments;

#[cfg(all(test, feature = "desktop", target_os = "linux"))]
mod desktop_atspi;

#[cfg(test)]
mod agent_loop;

#[cfg(test)]
mod core_tools;

#[cfg(test)]
mod core_tools_props;

#[cfg(test)]
mod governance_e2e;

#[cfg(test)]
mod persistence_props;

#[cfg(test)]
mod tenancy_props;

#[cfg(test)]
mod memory_central;

#[cfg(test)]
mod policy_props;

#[cfg(test)]
mod capability_registry;

#[cfg(test)]
mod service_supervisor;

#[cfg(test)]
mod client_conformance;

#[cfg(test)]
mod client_metrics_parity;

#[cfg(test)]
mod surface_parity;

#[cfg(test)]
mod skills;

#[cfg(test)]
mod approval_rules;

#[cfg(test)]
mod thread_authz;
