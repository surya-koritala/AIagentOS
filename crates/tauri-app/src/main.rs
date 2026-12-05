//! Starlings — Tauri Desktop Application

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use kernel::{config::Config, AgentKernelImpl};
use starlings_cli::providers::register_providers;
use std::sync::Arc;
use tauri_app::{
    commands, credentials::hydrate_provider_credentials, AppState, DesktopClient,
    DesktopUpdateState,
};

fn main() {
    // TLS: select the rustls crypto provider before anything builds a config
    // (the updater plugin's HTTP client uses rustls without its own provider).
    kernel::crypto::install_default_crypto_provider();
    let mut config = match Config::try_load() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Failed to load configuration: {error}");
            std::process::exit(1);
        }
    };
    let kernel =
        Arc::new(AgentKernelImpl::from_config(&config).expect("Failed to initialize kernel"));

    // Hydration happens only after kernel construction. The in-memory values
    // are used to register providers and are never saved back to Config.
    hydrate_provider_credentials(&mut config);
    register_providers(&kernel, &config);

    // Start the scheduler observer that publishes the CFS pick into procfs,
    // matching the CLI and starlings-server. Durable quota uses fixed SQLite epochs
    // and needs no reset task. Held for the app's lifetime.
    let _runtime = kernel.start_runtime();
    // Serve the conversation layer (threads, turns, server requests and the
    // orchestrator) from this kernel, as `starlings-server` does.
    match harness_server::HubConfig::from_config(&config) {
        Ok(hub_config) => {
            harness_server::ConversationHub::install(&kernel, hub_config);
        }
        Err(error) => {
            eprintln!("Invalid [orchestrator] configuration: {error}");
            std::process::exit(1);
        }
    }
    let client =
        tauri::async_runtime::block_on(DesktopClient::connect_embedded(Arc::clone(&kernel)))
            .expect("Failed to start authenticated desktop kernel client");

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState { client })
        .manage(DesktopUpdateState::default())
        .invoke_handler(tauri::generate_handler![
            commands::create_agent,
            commands::send_message,
            commands::stream_message,
            commands::cancel_message,
            commands::start_turn,
            commands::answer_server_request,
            commands::steer_turn,
            commands::interrupt_turn,
            commands::get_thread,
            commands::list_thread_files,
            commands::read_thread_file,
            commands::pause_agent,
            commands::resume_agent,
            commands::stop_agent,
            commands::list_checkpoints,
            commands::resume_checkpoint,
            commands::delete_checkpoint,
            commands::start_service,
            commands::stop_service,
            commands::restart_service,
            commands::service_history,
            commands::set_operator_tunable,
            commands::rollback_operator_tunable,
            commands::operator_tunable_audit,
            commands::list_installed_packages,
            commands::install_package,
            commands::run_installed_package,
            commands::rollback_installed_package,
            commands::remove_installed_package,
            commands::list_agents,
            commands::get_metrics,
            commands::get_operator_view,
            commands::get_system_audit,
            commands::check_for_update,
            commands::install_update,
            commands::load_config,
            commands::save_config,
            commands::delete_provider_credential,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
