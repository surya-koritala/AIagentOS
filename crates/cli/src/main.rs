//! Starlings — CLI (headless terminal agent)
//!
//! Usage:
//!   starlings                        # Interactive session
//!   starlings --version              # Print the exact build version and exit
//!   starlings --conversation ID      # Resume conversation
//!   starlings -c "do something"      # One-shot command
//!   starlings --dry-run -c "..."     # Plan only: no changing tool executes
//!   starlings -c "..." --output json # Newline-delimited JSON events (docs/HEADLESS.md)
//!   echo "text" | starlings "prompt" # Pipe mode
//!   starlings acp                    # Agent Client Protocol agent on stdio
//!
//! Every prompt is a turn on the in-process conversation hub
//! (`harness_server::ConversationHub`), the same runtime `starlings-server`
//! serves to wire clients: this binary builds no agent executor of its own.

use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use harness_server::{ConversationHub, HubConfig};
use kernel::config::Config;
use kernel::connector::AgentConnector;
use kernel::conversation::{StopReason, TurnMode};
use kernel::file_checkpoints::RewindOptions;
use kernel::{AgentConfig, AgentKernelImpl, Priority};
use starlings_cli::providers::register_providers;
use starlings_cli::rewind::{
    latest_turn_start, parse as parse_rewind, render_checkpoints, render_report, RewindCommand,
};
use starlings_cli::session::{
    failure_event, output_format, run_turn, OutputFormat, Terminal, TurnReport,
};
use tokio::sync::Notify;

mod logging;
mod models_cmd;
mod policy_cmd;
/// Canonical `starlings` usage text, mirroring the module documentation above.
const USAGE: &str = "\
Starlings — headless terminal agent.

USAGE:
  starlings                          Interactive session
  starlings \"prompt\"                 One-shot prompt (also reads piped stdin)
  starlings -c \"do something\"        One-shot command
  starlings --conversation ID        Resume a conversation (the ID printed by /id)
  starlings --orchestrate            Plan first: research runs, changes wait for approval
  starlings acp [--orchestrate]      Agent Client Protocol agent on stdin/stdout (docs/ACP.md)
  starlings --dry-run -c \"...\"       Plan only: read-only tools run, no changing tool executes
  starlings policy <ARGS...>         Validate or dry-run a policy document (offline)
  starlings models [--json]          List the provider's models and capabilities

OPTIONS:
  -c <COMMAND>                   Run one command and exit
  --conversation <ID>            Resume conversation <ID>; with --orchestrate a plan
                                 left waiting for approval is shown again
  --orchestrate                  Understand, plan and report before changing anything;
                                 with -c or piped input a plan that needs approval ends
                                 the run with exit status 3 (see docs/HARNESS.md)
  --dry-run                      Judge changing tool calls instead of executing them;
                                 the output ends with a table of what would have happened
  --output <text|json>           What a headless run (-c, a prompt argument, piped input)
                                 writes on standard output: the answer (text, default) or
                                 newline-delimited JSON events (docs/HEADLESS.md)
  --reasoning-effort <LEVEL>     Ask the model for low, medium or high reasoning effort
                                 where it supports a setting (default: [provider]
                                 reasoning_effort, else the provider's own)
  --no-project-instructions      Do not add AGENTS.md / CLAUDE.md files to the prompt
  -h, --help                     Print this help and exit
  -V, --version                  Print the exact build version and exit

Provider, data directory, and permission profile come from the environment and
configuration file; see .env.example and docs/PROVIDERS.md. `starlingsctl` is the
canonical operator client for an already-running kernel.";

/// Options `starlings` understands. Anything else beginning with `-` is a usage
/// error: without this the argument fell through and was treated as a prompt,
/// so a typo booted the kernel and persisted an agent row.
const KNOWN_FLAGS: [&str; 11] = [
    "-c",
    "--conversation",
    "--output",
    "--reasoning-effort",
    "--no-project-instructions",
    "--orchestrate",
    "--dry-run",
    "-h",
    "--help",
    "-V",
    "--version",
];

/// First unrecognized option in `argv`, if any. `-c` and `--conversation`
/// consume the following value, which may itself begin with `-`.
fn unrecognized_flag(argv: &[String]) -> Option<&str> {
    let mut index = 1;
    while index < argv.len() {
        let argument = argv[index].as_str();
        if argument == "--" {
            return None;
        }
        if argument.starts_with('-') && argument != "-" && !argument.starts_with("--output=") {
            if !KNOWN_FLAGS.contains(&argument) {
                return Some(argument);
            }
            if matches!(
                argument,
                "-c" | "--conversation" | "--output" | "--reasoning-effort"
            ) {
                index += 1;
            }
        }
        index += 1;
    }
    None
}

/// The `--reasoning-effort` value, if given; an invalid one is a usage
/// error.
fn reasoning_effort_flag(argv: &[String]) -> Option<kernel::connector::ReasoningEffort> {
    let index = argv
        .iter()
        .position(|argument| argument == "--reasoning-effort")?;
    let Some(value) = argv.get(index + 1) else {
        eprintln!("starlings: --reasoning-effort needs low, medium or high\n\n{USAGE}");
        std::process::exit(2);
    };
    match value.parse() {
        Ok(effort) => Some(effort),
        Err(error) => {
            eprintln!("starlings: {error}\n\n{USAGE}");
            std::process::exit(2);
        }
    }
}

/// Handle slash commands. Returns true if handled.
async fn handle_slash(
    cmd: &str,
    thread: kernel::AgentId,
    hub: &ConversationHub,
    kernel: &AgentKernelImpl,
) -> bool {
    match cmd.split_whitespace().next().unwrap_or("") {
        "/quit" | "/exit" => {
            kernel.flush_telemetry().await;
            std::process::exit(0)
        }
        "/id" => {
            println!("\x1b[90m{thread}\x1b[0m");
            true
        }
        "/history" => {
            let threads = hub.threads().await.unwrap_or_default();
            println!("\x1b[90mConversations ({}):\x1b[0m", threads.len());
            for info in threads.iter().rev().take(10) {
                println!("  {} {} ({})", info.thread_id, info.title, info.created_at);
            }
            true
        }
        "/usage" => {
            let (tokens, cost) = kernel.context_manager.get_total_usage();
            let stats = kernel.rate_limiter.stats();
            println!(
                "\x1b[90mTokens: {} | Cost: ${:.4} | RPM: {}/{}\x1b[0m",
                tokens, cost, stats.requests_this_minute, stats.rpm_limit
            );
            let cache = kernel.prompt_cache_totals();
            println!(
                "\x1b[90mPrompt cache: {} read, {} written of {} input tokens ({:.0}% read)\x1b[0m",
                cache.cache_read_tokens,
                cache.cache_write_tokens,
                cache.input_tokens,
                cache.hit_ratio() * 100.0
            );
            true
        }
        "/desktop" => {
            // The operator's kill switch and its release. Nothing an agent
            // can call reaches either.
            match cmd.split_whitespace().nth(1) {
                Some("stop") => {
                    kernel.desktop_stop("operator command /desktop stop").await;
                    println!(
                        "\x1b[90mDesktop control stopped. /desktop resume re-enables it.\x1b[0m"
                    );
                }
                Some("resume") => {
                    kernel.desktop_resume();
                    println!("\x1b[90mDesktop control resumed.\x1b[0m");
                }
                _ => {
                    let state = match kernel.desktop().availability() {
                        Ok(()) => "available".to_string(),
                        Err(reason) => reason,
                    };
                    println!("\x1b[90m{state}\nUse: /desktop stop | /desktop resume\x1b[0m");
                }
            }
            true
        }
        "/compact" => {
            if let Some(focus) = starlings_cli::session::parse_compact(cmd) {
                let text = starlings_cli::session::run_compact(hub, thread, focus).await;
                println!("\x1b[90m{text}\x1b[0m");
            }
            true
        }
        "/help" => {
            println!("\x1b[90mCommands:");
            println!("  /quit        Exit");
            println!("  /id          Show the conversation ID (resume with --conversation)");
            println!("  /history     List saved conversations");
            println!("  /usage       Show token usage and cost");
            println!("  /compact [FOCUS]");
            println!(
                "               Summarise older messages now (the exact text stays in the spill)"
            );
            println!("  /resume      Continue an interrupted orchestrated run (--orchestrate)");
            println!("  /checkpoints List file checkpoints of this conversation");
            println!("  /rewind [ID] [--files|--conversation|--both] [--force]");
            println!("               Restore files and/or fork the conversation to before step ID");
            println!("               (default: the start of the latest turn, both)");
            println!("  /undo        Undo the last changing step (files)");
            println!("  /desktop stop|resume");
            println!("               Kill switch for desktop control, and its release");
            println!("  /help        This message\x1b[0m");
            true
        }
        _ if cmd.starts_with('/') => {
            println!("\x1b[90mUnknown command. Type /help\x1b[0m");
            true
        }
        _ => false,
    }
}

/// Handle `/checkpoints`, `/rewind` and `/undo`. Returns true if handled.
///
/// These call the kernel's rewind API as the operator; they are not tools
/// and never pass through the model.
async fn handle_rewind(input: &str, agent: kernel::AgentId, kernel: &AgentKernelImpl) -> bool {
    let command = match parse_rewind(input) {
        Ok(Some(command)) => command,
        Ok(None) => return false,
        Err(usage) => {
            println!("\x1b[90m{usage}\x1b[0m");
            return true;
        }
    };
    let conversation = match kernel.agent_conversation_id(agent).await {
        Ok(conversation) => conversation,
        Err(error) => {
            eprintln!("\x1b[31m  Rewind failed: {error}\x1b[0m");
            return true;
        }
    };
    let checkpoints = kernel.list_checkpoints(agent, Some(&conversation));
    let result = match command {
        RewindCommand::List => {
            print!("\x1b[90m{}\x1b[0m", render_checkpoints(&checkpoints));
            return true;
        }
        RewindCommand::Undo { force } => {
            kernel
                .undo_last_step(
                    agent,
                    Some(&conversation),
                    RewindOptions {
                        force,
                        preview: false,
                    },
                )
                .await
        }
        RewindCommand::Rewind { to, scope, force } => {
            let Some(to) = to.or_else(|| latest_turn_start(&checkpoints)) else {
                println!("\x1b[90mNo checkpoints in this conversation.\x1b[0m");
                return true;
            };
            kernel
                .rewind(
                    agent,
                    &conversation,
                    to,
                    scope,
                    RewindOptions {
                        force,
                        preview: false,
                    },
                )
                .await
        }
    };
    match result {
        Ok(report) => {
            // The kernel owns the agent's executor and has already moved it
            // onto the forked conversation when one was made.
            print!("\x1b[90m{}\x1b[0m", render_report(&report));
        }
        Err(error) => eprintln!("\x1b[31m  Rewind failed: {error}\x1b[0m"),
    }
    true
}

#[tokio::main]
async fn main() {
    // TLS: select the rustls crypto provider before anything builds a config.
    kernel::crypto::install_default_crypto_provider();
    // Offline subcommands that don't need a kernel/DB are dispatched before any
    // initialization. `starlings policy …` validates/dry-runs a declarative policy
    // document (the SELinux checkpolicy/sesearch analogue) — see docs/POLICY.md.
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() == 2 && matches!(argv[1].as_str(), "--version" | "-V") {
        println!("starlings {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // `policy` claims its own arguments first, so `starlings policy --help` reaches
    // the policy usage rather than this one.
    if argv.get(1).map(String::as_str) == Some("policy") {
        std::process::exit(policy_cmd::run(&argv));
    }
    // `models` talks to the configured provider only; no kernel is booted.
    if argv.get(1).map(String::as_str) == Some("models") {
        std::process::exit(models_cmd::run(&argv).await);
    }
    // Help and argument errors are answered before any initialization. Falling
    // through to `AgentKernelImpl::from_config` created the data directory,
    // opened the database, and persisted a `cli-agent` row before failing on an
    // unreachable provider — durable side effects for a documentation request.
    if argv[1..]
        .iter()
        .any(|argument| matches!(argument.as_str(), "--help" | "-h"))
    {
        println!("{USAGE}");
        return;
    }
    if let Some(unknown) = unrecognized_flag(&argv) {
        eprintln!("starlings: unrecognized option '{unknown}'\n\n{USAGE}");
        std::process::exit(2);
    }
    let output = output_format(&argv).unwrap_or_else(|error| {
        eprintln!("starlings: {error}\n\n{USAGE}");
        std::process::exit(2);
    });

    // `starlings acp` speaks the Agent Client Protocol on stdin/stdout, so
    // nothing else may be written to standard output.
    let acp = argv.get(1).map(String::as_str) == Some("acp");
    if acp && argv.len() > 2 && argv[2..].iter().any(|a| a != "--orchestrate") {
        eprintln!("starlings: `acp` takes no arguments other than --orchestrate\n\n{USAGE}");
        std::process::exit(2);
    }

    if output == OutputFormat::Json {
        let _ = JSON_OUTPUT.set(true);
    }

    // Install structured logging first so kernel init (persistence/auth) logs emit.
    // Standard output carries the answer (`-c`, pipe mode) or a protocol
    // (`acp`), so log lines always go to standard error.
    logging::init_logging_to_stderr();
    if let Some(Err(path)) = kernel::config::explicit_config_path() {
        fail(format!(
            "{} must be an absolute path, not {}",
            kernel::config::CONFIG_PATH_ENV,
            path.display()
        ));
    }
    let config = Config::try_load()
        .unwrap_or_else(|error| fail(format!("failed to load configuration: {error}")));
    // A first run with nothing configured gets instructions, before the data
    // directory, database and agent row exist.
    if let Some(guidance) = starlings_cli::first_run::missing_provider_guidance(
        &config,
        &kernel::config::config_file_path(),
    ) {
        eprintln!("starlings: {guidance}");
        std::process::exit(1);
    }
    // Startup failures (unwritable data dir, corrupt DB, unreachable provider)
    // degrade to a clear message + non-zero exit rather than a panic backtrace.
    let kernel = match AgentKernelImpl::from_config(&config) {
        Ok(k) => Arc::new(k),
        Err(e) => fail(format!(
            "failed to initialize kernel: {e}\n  (is the data dir writable? {})",
            config.data_dir.display()
        )),
    };
    // Start the scheduler observer that publishes the CFS pick into procfs
    // `current_agent`. Fixed-epoch provider/cgroup quotas are durable and need
    // no background reset task. Held for the process lifetime.
    let _runtime = kernel.start_runtime();
    // MCP servers from `[mcp]`: stdio servers start only in the process
    // sandbox. One that cannot start is reported and its tools are absent.
    for status in kernel.connect_mcp_servers().await {
        if let Some(error) = &status.last_error {
            eprintln!(
                "starlings: MCP server '{}' unavailable: {error}",
                status.name
            );
        }
    }
    // Browser control is compiled in only with the `browser` feature; without
    // it the kernel answers "browser unavailable" and offers no browser tools.
    #[cfg(feature = "browser")]
    kernel.install_browser_driver(Arc::new(resources::cdp::ChromiumDriver::new()));
    register_providers(&kernel, &config);
    starlings_cli::providers::register_auxiliary_model(&kernel, &config);
    // Reasoning effort for this run: the flag, else `[provider]
    // reasoning_effort` (already the kernel default).
    if let Some(effort) = reasoning_effort_flag(&argv) {
        kernel.set_reasoning_effort(Some(effort)).await;
    }
    // Project guidance from AGENTS.md / CLAUDE.md, from the repository root
    // down to this directory. Standard error says which files were used.
    let instructions_enabled = config.project_instructions.enabled
        && !argv
            .iter()
            .any(|argument| argument == "--no-project-instructions");
    for line in starlings_cli::session::load_project_instructions(
        &kernel,
        instructions_enabled,
        std::env::current_dir().ok().as_deref(),
        config.project_instructions.max_bytes,
    )
    .await
    {
        eprintln!("\x1b[90m{line}\x1b[0m");
    }
    // Desktop control likewise: the kernel only ever talks to the helper
    // process this launcher starts, and kills it to stop.
    #[cfg(feature = "desktop")]
    starlings_cli::providers::install_desktop_control(&kernel, &config);

    if acp {
        let hub_config = HubConfig::from_config(&config)
            .unwrap_or_else(|error| fail(format!("invalid [orchestrator] configuration: {error}")));
        let hub = ConversationHub::install(&kernel, hub_config);
        let settings = starlings_cli::acp::AcpConfig {
            provider: config.llm_provider.clone(),
            profile: config.permission_profile.clone(),
            orchestrate: argv.iter().any(|a| a == "--orchestrate") || config.orchestrator.enabled,
        };
        let served = starlings_cli::acp::serve(
            hub,
            Arc::clone(&kernel),
            settings,
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await;
        if let Err(error) = served {
            fail(format!("acp: {error}"));
        }
        return;
    }

    // Parse args
    let args: Vec<String> = std::env::args().collect();
    let conversation_id = args
        .iter()
        .position(|a| a == "--conversation")
        .and_then(|i| args.get(i + 1))
        .cloned();
    let one_shot = args.iter().any(|a| a == "-c");
    let orchestrated = args.iter().any(|a| a == "--orchestrate") || config.orchestrator.enabled;

    // Piped input. With `-c` the command is complete on its own, so a
    // standard input that is not a terminal is read only if it is ready
    // (see `read_piped_input`): a script or agent that leaves an idle pipe
    // open no longer blocks the run.
    let piped_input = if atty_is_terminal() {
        None
    } else {
        read_piped_input(one_shot)
    };
    if output == OutputFormat::Json
        && starlings_cli::session::headless_prompt(&args, piped_input.as_deref()).is_none()
    {
        fail_with(
            None,
            2,
            "--output json needs a headless run: -c, a prompt argument or piped input",
        );
    }

    // The one runtime: the conversation hub `starlings-server` also serves.
    // This binary builds no executor of its own, so budgets, receipts,
    // memory, the syscall gate and telemetry are the kernel's `send_message`
    // path for every prompt typed here.
    let hub_config = HubConfig::from_config(&config)
        .unwrap_or_else(|error| fail(format!("invalid [orchestrator] configuration: {error}")));
    let hub = ConversationHub::install(&kernel, hub_config);

    // A conversation is a thread on a durable agent. `--conversation` names
    // one from an earlier run; otherwise a new agent is created.
    let thread = match conversation_id.as_deref() {
        Some(id) => {
            let agent: kernel::AgentId = id.parse().unwrap_or_else(|_| {
                fail(format!(
                    "'{id}' is not a conversation ID (use the ID printed by /id or at exit)"
                ))
            });
            let info = hub
                .start_thread(Some(agent), None)
                .await
                .unwrap_or_else(|e| fail(format!("failed to resume conversation {id}: {e}")));
            eprintln!("\x1b[90mResumed: {}\x1b[0m", info.thread_id);
            agent
        }
        None => {
            // The agent works in the directory `starlings` was started in:
            // the kernel's sandbox defaults, with that directory as the
            // workspace its file tools and commands are confined to.
            let handle = kernel
                .create_agent_full(AgentConfig {
                    name: "cli-agent".into(),
                    task: "interactive assistant".into(),
                    llm_provider: config.llm_provider.clone(),
                    permission_profile: config.permission_profile.clone(),
                    priority: Priority::default(),
                    sandbox_config: Some(starlings_cli::session::workspace_sandbox(
                        kernel.sandbox_manager.default_agent_config(),
                        std::env::current_dir().ok(),
                    )),
                })
                .await
                .unwrap_or_else(|e| fail(format!("failed to create agent: {e}")));
            hub.start_thread(Some(handle.id), Some("cli-agent".into()))
                .await
                .unwrap_or_else(|e| fail(format!("failed to start the conversation: {e}")));
            handle.id
        }
    };

    // Fail fast when the provider is unreachable, before the first prompt.
    AgentConnector::connect(&*kernel.connector, thread, &config.llm_provider)
        .await
        .unwrap_or_else(|e| {
            fail(format!(
                "failed to connect to LLM provider '{}': {e}\n  (check the API key and provider settings in your config/env)",
                config.llm_provider
            ))
        });

    // Ctrl-C interrupts the running turn; at the prompt it exits.
    let interrupt = Arc::new(Notify::new());
    let in_turn = Arc::new(AtomicBool::new(false));
    {
        let interrupt = Arc::clone(&interrupt);
        let in_turn = Arc::clone(&in_turn);
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                if in_turn.load(Ordering::SeqCst) {
                    interrupt.notify_one();
                } else {
                    std::process::exit(130);
                }
            }
        });
    }
    // `--dry-run`: the model plans and inspects, but no changing tool runs.
    // The kernel applies it to every turn of this agent, so it holds on the
    // hub path as it did with a private executor.
    let dry_run = args.iter().any(|argument| argument == "--dry-run");
    kernel.set_dry_run(thread, dry_run);
    if dry_run {
        eprintln!("\x1b[90mDry run: changing tool calls are judged, not executed.\x1b[0m");
    }
    let mode = if orchestrated {
        TurnMode::Auto
    } else {
        TurnMode::Direct
    };

    // One-shot (`-c`) and pipe mode: headless. Nobody is here to answer, so
    // the client declares no capabilities: `ask_user` tells the model that
    // no user is available, a call that needs approval is refused by the
    // gate, and an orchestrated plan that needs approval ends the run with
    // exit status 3.
    let headless_prompt = starlings_cli::session::headless_prompt(&args, piped_input.as_deref());
    if let Some(prompt) = headless_prompt {
        in_turn.store(true, Ordering::SeqCst);
        let json = output == OutputFormat::Json;
        let mut stdout = io::stdout();
        let mut events = io::stdout();
        let mut terminal = Terminal {
            read_line: None,
            out: &mut stdout,
            progress: &mut io::stderr(),
            interrupt: Arc::clone(&interrupt),
            events: json.then_some(&mut events as &mut dyn Write),
        };
        let report = match run_turn(&hub, thread, &prompt, mode, &mut terminal).await {
            Ok(report) => report,
            Err(e) => fail_in(Some(thread), format!("run failed: {e}")),
        };
        if json {
            // The result line carries the stop reason and the exit status;
            // a failed turn is reported there, not as a startup error.
            println!("{}", report.result_event(thread));
            io::stdout().flush().ok();
            if report.outcome.stop_reason == StopReason::Failed {
                eprintln!(
                    "\x1b[31magent: run failed: {}\x1b[0m",
                    report.error.as_deref().unwrap_or("the turn failed")
                );
            }
        } else {
            if report.outcome.stop_reason == StopReason::Failed {
                fail(format!(
                    "run failed: {}",
                    report.error.as_deref().unwrap_or("the turn failed")
                ));
            }
            print!("{}", report.headless_text());
            io::stdout().flush().ok();
        }
        if report.outcome.stop_reason == StopReason::AwaitingApproval {
            eprintln!("\x1b[90mConversation: {thread}\x1b[0m");
        }
        // The process ends here: spans still queued would never be sent.
        kernel.flush_telemetry().await;
        std::process::exit(report.exit_code());
    }
    // Interactive mode
    eprintln!(
        "\x1b[36m⚡ Starlings\x1b[0m \x1b[90m({}{})\x1b[0m",
        config.llm_provider,
        if orchestrated { ", orchestrated" } else { "" }
    );
    // An interactive user can approve desktop actions, so the current
    // session may be controlled; headless modes are limited to an isolated one.
    kernel.set_desktop_attended(true);
    eprintln!("\x1b[90mConversation: {thread} | /help for commands\x1b[0m");
    if orchestrated {
        eprintln!("\x1b[90mResearch runs; changes wait for your approval. /resume continues an interrupted run.\x1b[0m");
    }
    eprintln!();

    let mut read_line = |prompt: &str| {
        eprint!("\x1b[36m{prompt}\x1b[0m");
        io::stderr().flush().ok();
        let mut line = String::new();
        (io::stdin().lock().read_line(&mut line).unwrap_or(0) != 0).then_some(line)
    };
    // A resumed orchestrated conversation shows a plan left waiting again.
    let mut pending_input = (orchestrated && conversation_id.is_some()).then(String::new);

    loop {
        let input = match pending_input.take() {
            Some(input) => input,
            None => {
                let Some(line) = read_line("❯ ") else { break };
                let line = line.trim().to_string();
                if line.is_empty() {
                    continue;
                }
                if orchestrated && line == "/resume" {
                    String::new()
                } else if handle_rewind(&line, thread, &kernel).await
                    || handle_slash(&line, thread, &hub, &kernel).await
                {
                    continue;
                } else {
                    line
                }
            }
        };

        in_turn.store(true, Ordering::SeqCst);
        let result = {
            let mut terminal = Terminal {
                read_line: Some(&mut read_line),
                out: &mut io::stderr(),
                progress: &mut io::stderr(),
                interrupt: Arc::clone(&interrupt),
                events: None,
            };
            run_turn(&hub, thread, &input, mode, &mut terminal).await
        };
        in_turn.store(false, Ordering::SeqCst);
        match result {
            Ok(report) => print_turn(&report),
            Err(e) => eprintln!("\x1b[31m  Error: {e}\x1b[0m\n"),
        }
    }
    kernel.flush_telemetry().await;
    eprintln!("\n\x1b[90mSaved: {thread}\x1b[0m");
}

/// Print the end of an interactive turn.
fn print_turn(report: &TurnReport) {
    let out = &report.outcome;
    match out.stop_reason {
        StopReason::Failed => {
            eprintln!(
                "\x1b[31m  Error: {}\x1b[0m\n",
                report.error.as_deref().unwrap_or("the turn failed")
            );
            return;
        }
        StopReason::Interrupted if report.undecided => {
            eprintln!("\x1b[90m  The run is saved; /resume continues it.\x1b[0m\n");
            return;
        }
        StopReason::Interrupted => {
            eprintln!("\x1b[90m  Interrupted.\x1b[0m\n");
            return;
        }
        _ => {}
    }
    println!("\n\x1b[37m{}\x1b[0m", out.content.trim_end());
    if out.usage.tool_calls > 0 {
        // No price is shown: the turn's usage carries tokens, and a figure
        // derived from a fixed rate would be wrong for almost every model.
        // `/usage` reports cost from the configured pricing.
        eprintln!(
            "\x1b[90m  [{} tools, {} tokens]\x1b[0m\n",
            out.usage.tool_calls, out.usage.total_tokens
        );
    } else {
        eprintln!("\x1b[90m  [{} tokens]\x1b[0m\n", out.usage.total_tokens);
    }
}

/// Read a non-terminal standard input to its end. When `only_if_ready`,
/// first wait up to two seconds for it to have data or be closed, and leave
/// it unread if it has neither (a pipe a parent holds open and never
/// writes to). Where readiness cannot be checked, it is read.
fn read_piped_input(only_if_ready: bool) -> Option<String> {
    #[cfg(unix)]
    if only_if_ready {
        let mut poll = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for standard input, a bounded timeout.
        let ready = unsafe { libc::poll(&mut poll, 1, 2_000) };
        if ready <= 0 {
            eprintln!(
                "\x1b[90mStandard input is not a terminal and had nothing to read; running the command alone.\x1b[0m"
            );
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = only_if_ready;
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf).ok();
    Some(buf)
}

fn atty_is_terminal() -> bool {
    unsafe { libc::isatty(0) != 0 }
}

/// Print a clean, user-facing startup error and exit non-zero.
///
/// Startup failures (config, persistence, provider) are operator errors, not
/// bugs — surface them as a readable message instead of a panic backtrace.
/// Returns `!` so it can stand in for any value at a `?`-less call site.
fn fail(msg: impl std::fmt::Display) -> ! {
    fail_with(None, 1, msg)
}

/// [`fail`] for an error that belongs to the conversation `thread`.
fn fail_in(thread: Option<kernel::AgentId>, msg: impl std::fmt::Display) -> ! {
    fail_with(thread, 1, msg)
}

/// Whether `--output json` was given: standard output then carries JSON
/// lines only, so a failure ends with a `result` line too.
static JSON_OUTPUT: OnceLock<bool> = OnceLock::new();

fn fail_with(thread: Option<kernel::AgentId>, code: i32, msg: impl std::fmt::Display) -> ! {
    tracing::error!("{msg}");
    eprintln!("\x1b[31magent: {msg}\x1b[0m");
    if JSON_OUTPUT.get().copied().unwrap_or(false) {
        println!("{}", failure_event(thread, code, &msg.to_string()));
        io::stdout().flush().ok();
    }
    std::process::exit(code);
}
