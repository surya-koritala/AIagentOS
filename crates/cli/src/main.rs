//! Starlings — CLI (headless terminal agent)
//!
//! Usage:
//!   starlings                        # Interactive session
//!   starlings --version              # Print the exact build version and exit
//!   starlings --conversation ID      # Resume conversation
//!   starlings -c "do something"      # One-shot command
//!   starlings --dry-run -c "..."     # Plan only: no changing tool executes
//!   echo "text" | starlings "prompt" # Pipe mode

use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;

use harness::state::OrchestratorCommand;
use harness::{HarnessConfig, InProcessKernel, Orchestrator};
use kernel::config::Config;
use kernel::connector::AgentConnector;
use kernel::execution::{AgentExecutor, AgentOutput, StreamEvent, TurnResult, UserQuestion};
use kernel::file_checkpoints::RewindOptions;
use kernel::resources::ResourceBroker;
use kernel::KernelError;
use kernel::{AgentConfig, AgentKernelImpl, Priority};
use starlings_cli::orchestrate;
use starlings_cli::providers::register_providers;
use starlings_cli::questions::{render_question, resolve_answer};
use starlings_cli::rewind::{
    latest_turn_start, parse as parse_rewind, render_checkpoints, render_report, RewindCommand,
};
use tokio::sync::mpsc;

mod logging;
mod models_cmd;
mod policy_cmd;
/// Read project context (README, Cargo.toml) for the system prompt.
fn project_context() -> String {
    let mut ctx = String::new();
    if let Ok(readme) = std::fs::read_to_string("README.md") {
        let preview: String = readme.chars().take(500).collect();
        ctx.push_str(&format!(
            "Project README (first 500 chars):\n{}\n\n",
            preview
        ));
    }
    if let Ok(cargo) = std::fs::read_to_string("Cargo.toml") {
        let preview: String = cargo.chars().take(300).collect();
        ctx.push_str(&format!("Cargo.toml:\n{}\n", preview));
    }
    ctx
}

/// Canonical `starlings` usage text, mirroring the module documentation above.
const USAGE: &str = "\
Starlings — headless terminal agent.

USAGE:
  starlings                          Interactive session
  starlings \"prompt\"                 One-shot prompt (also reads piped stdin)
  starlings -c \"do something\"        One-shot command
  starlings --conversation ID        Resume a stored conversation
  starlings --orchestrate            Plan first: research runs, changes wait for approval
  starlings --dry-run -c \"...\"       Plan only: read-only tools run, no changing tool executes
  starlings policy <ARGS...>         Validate or dry-run a policy document (offline)
  starlings models [--json]          List the provider's models and capabilities

OPTIONS:
  -c <COMMAND>                   Run one command and exit
  --conversation <ID>            Resume conversation <ID>
  --orchestrate                  Understand, plan and report before changing anything;
                                 with -c or piped input a plan that needs approval ends
                                 the run with exit status 3 (see docs/HARNESS.md)
  --dry-run                      Judge changing tool calls instead of executing them;
                                 the output ends with a table of what would have happened
  -h, --help                     Print this help and exit
  -V, --version                  Print the exact build version and exit

Provider, data directory, and permission profile come from the environment and
configuration file; see .env.example and docs/PROVIDERS.md. `starlingsctl` is the
canonical operator client for an already-running kernel.";

/// Options `starlings` understands. Anything else beginning with `-` is a usage
/// error: without this the argument fell through and was treated as a prompt,
/// so a typo booted the kernel and persisted an agent row.
const KNOWN_FLAGS: [&str; 8] = [
    "-c",
    "--conversation",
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
        if argument.starts_with('-') && argument != "-" {
            if !KNOWN_FLAGS.contains(&argument) {
                return Some(argument);
            }
            if matches!(argument, "-c" | "--conversation") {
                index += 1;
            }
        }
        index += 1;
    }
    None
}

/// Handle slash commands. Returns true if handled.
fn handle_slash(cmd: &str, executor: &AgentExecutor, kernel: &AgentKernelImpl) -> bool {
    match cmd.split_whitespace().next().unwrap_or("") {
        "/quit" | "/exit" => std::process::exit(0),
        "/id" => {
            println!("\x1b[90m{}\x1b[0m", executor.conversation_id);
            true
        }
        "/history" => {
            let convs = kernel.context_manager.list_conversations();
            println!("\x1b[90mConversations ({}):\x1b[0m", convs.len());
            for (id, _, updated) in convs.iter().take(10) {
                println!("  {} ({})", &id[..8], updated);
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
            true
        }
        "/plan" => {
            println!("\x1b[90mUse: /plan <task description> to generate a plan\x1b[0m");
            true
        }
        "/learn" => {
            let parts: Vec<&str> = cmd.splitn(3, ' ').collect();
            if parts.len() == 3 {
                println!(
                    "\x1b[90mRule added: when '{}' → '{}'\x1b[0m",
                    parts[1], parts[2]
                );
            } else {
                println!("\x1b[90mUse: /learn <trigger> <correction>\x1b[0m");
            }
            true
        }
        "/desktop" => {
            // The operator's kill switch and its release. Nothing an agent
            // can call reaches either.
            match cmd.split_whitespace().nth(1) {
                Some("stop") => {
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current()
                            .block_on(kernel.desktop_stop("operator command /desktop stop"));
                    });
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
        "/help" => {
            println!("\x1b[90mCommands:");
            println!("  /quit        Exit");
            println!("  /id          Show conversation ID");
            println!("  /history     List saved conversations");
            println!("  /usage       Show token usage and cost");
            println!("  /checkpoints List file checkpoints of this conversation");
            println!("  /rewind [ID] [--files|--conversation|--both] [--force]");
            println!("               Restore files and/or fork the conversation to before step ID");
            println!("               (default: the start of the latest turn, both)");
            println!("  /undo        Undo the last changing step (files)");
            println!("  /desktop stop|resume");
            println!("               Kill switch for desktop control, and its release");
            println!("  /learn T C   Add correction rule (trigger → correction)");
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
async fn handle_rewind(
    input: &str,
    executor: &mut AgentExecutor,
    kernel: &AgentKernelImpl,
) -> bool {
    let command = match parse_rewind(input) {
        Ok(Some(command)) => command,
        Ok(None) => return false,
        Err(usage) => {
            println!("\x1b[90m{usage}\x1b[0m");
            return true;
        }
    };
    let agent = executor.agent_id;
    let conversation = executor.conversation_id.clone();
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
            if let Some(fork) = &report.conversation {
                // This session owns its executor: continue from the fork.
                match kernel.context_manager.load_conversation(&fork.forked) {
                    Ok(messages) => executor.restore_history(fork.forked.clone(), messages),
                    Err(error) => {
                        eprintln!(
                            "\x1b[31m  Could not load the forked conversation: {error}\x1b[0m"
                        )
                    }
                }
            }
            print!("\x1b[90m{}\x1b[0m", render_report(&report));
        }
        Err(error) => eprintln!("\x1b[31m  Rewind failed: {error}\x1b[0m"),
    }
    true
}

#[tokio::main]
async fn main() {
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

    // Install structured logging first so kernel init (persistence/auth) logs emit.
    logging::init_logging();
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
    // Browser control is compiled in only with the `browser` feature; without
    // it the kernel answers "browser unavailable" and offers no browser tools.
    #[cfg(feature = "browser")]
    kernel.install_browser_driver(Arc::new(resources::cdp::ChromiumDriver::new()));
    // Desktop control likewise: the kernel only ever talks to the helper
    // process this launcher starts, and kills it to stop.
    #[cfg(feature = "desktop")]
    kernel.install_desktop_driver(Arc::new(kernel::desktop::helper::HelperLauncher::new(
        config.desktop.resolved_helper(),
    )));
    register_providers(&kernel, &config);
    starlings_cli::providers::register_desktop_grounding(&kernel, &config);

    // Parse args
    let args: Vec<String> = std::env::args().collect();
    let conversation_id = args
        .iter()
        .position(|a| a == "--conversation")
        .and_then(|i| args.get(i + 1))
        .cloned();
    let one_shot = args
        .iter()
        .position(|a| a == "-c")
        .and_then(|i| args.get(i + 1))
        .cloned();

    // Check for piped input
    let piped_input = if !atty_is_terminal() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf).ok();
        Some(buf)
    } else {
        None
    };

    // Create agent
    let handle = kernel
        .create_agent_full(AgentConfig {
            name: "cli-agent".into(),
            task: "interactive assistant".into(),
            llm_provider: config.llm_provider.clone(),
            permission_profile: config.permission_profile.clone(),
            priority: Priority::default(),
            sandbox_config: None,
        })
        .await
        .unwrap_or_else(|e| fail(format!("failed to create agent: {e}")));

    // Orchestrated mode: the request goes through understand → plan → report
    // → approval instead of straight to the agent loop. Off unless asked for.
    if args.iter().any(|a| a == "--orchestrate") || config.orchestrator.enabled {
        let prompt = one_shot.clone().or_else(|| {
            piped_input.as_ref().map(|_| {
                args.iter()
                    .skip(1)
                    .find(|a| !a.starts_with('-'))
                    .cloned()
                    .unwrap_or_else(|| "Process this input".into())
            })
        });
        let request = prompt.map(|prompt| match &piped_input {
            Some(piped) => format!("{prompt}\n\nInput:\n{piped}"),
            None => prompt,
        });
        run_orchestrated(&kernel, &config, handle.id, request).await;
    }

    // Create executor with project context
    let project_ctx = project_context();
    let system_prompt = format!("You are a helpful AI assistant running in a terminal. Be concise and use tools when needed.\n\n{}", project_ctx);

    // Fail fast when the provider is unreachable, before the first prompt.
    AgentConnector::connect(&*kernel.connector, handle.id, &config.llm_provider)
        .await
        .unwrap_or_else(|e| {
            fail(format!(
                "failed to connect to LLM provider '{}': {e}\n  (check the API key and provider settings in your config/env)",
                config.llm_provider
            ))
        });
    // The session agents actually use: the same resilient connector path as
    // the server, so the tool-calling tier, the soft tool limit, reasoning
    // handling and failover apply here too.
    let session = kernel
        .connector
        .connect_resilient(handle.id, &config.llm_provider)
        .await
        .unwrap_or_else(|e| {
            fail(format!(
                "failed to open a session with LLM provider '{}': {e}",
                config.llm_provider
            ))
        });
    // An unbounded budget (0) is bounded by the model's window when known.
    let context_budget = kernel.connector.fit_context_budget(
        handle.id,
        &config.llm_provider,
        0,
        session.model_info().as_ref(),
        config.budgets.max_output_tokens_per_request,
    );
    // Route every tool call through the kernel's syscall gate (capability /
    // MAC / cgroup / namespace enforcement). The gate is a required argument, so
    // there is no ungoverned path: the agent was registered with the gate in
    // `create_agent_full` using `config.permission_profile`'s caps.
    let mut executor = AgentExecutor::new(
        handle.id,
        session,
        kernel.resource_broker.clone() as Arc<dyn ResourceBroker>,
        kernel.tool_registry.clone(),
        kernel.context_manager.clone(),
        kernel.syscall_gate.clone(),
        system_prompt,
    );

    executor.set_context_budget(context_budget);
    // Screenshots a tool returns are attached to its result by reference.
    executor.set_attachment_store(kernel.attachments().clone());
    // `--dry-run`: the model plans and inspects, but no changing tool runs.
    let dry_run = args.iter().any(|argument| argument == "--dry-run");
    executor.set_dry_run(dry_run);
    if dry_run {
        eprintln!("\x1b[90mDry run: changing tool calls are judged, not executed.\x1b[0m");
    }

    if let Some(ref conv_id) = conversation_id {
        executor = executor.with_conversation(conv_id);
        eprintln!("\x1b[90mResumed: {}\x1b[0m", conv_id);
    }

    // Set up event channel
    let (tx, mut rx) = mpsc::channel::<StreamEvent>(256);
    executor.set_event_channel(tx);

    // One-shot mode
    if let Some(cmd) = one_shot {
        let msg = if let Some(ref piped) = piped_input {
            format!("{}\n\nInput:\n{}", cmd, piped)
        } else {
            cmd
        };
        let output = executor
            .run(&msg)
            .await
            .unwrap_or_else(|e| fail(format!("run failed: {e}")));
        println!("{}", output.content);
        return;
    }

    // Pipe mode (no prompt, just process)
    if let Some(piped) = piped_input {
        let prompt = args
            .get(1)
            .map(|s| s.as_str())
            .unwrap_or("Process this input");
        let msg = format!("{}\n\nInput:\n{}", prompt, piped);
        let output = executor
            .run(&msg)
            .await
            .unwrap_or_else(|e| fail(format!("run failed: {e}")));
        println!("{}", output.content);
        return;
    }

    // Interactive mode
    eprintln!(
        "\x1b[36m⚡ Starlings\x1b[0m \x1b[90m({})\x1b[0m",
        config.llm_provider
    );
    eprintln!(
        "\x1b[90mConversation: {} | /help for commands\x1b[0m\n",
        &executor.conversation_id[..8]
    );

    // Only this interactive session has a user to answer `ask_user`; the
    // one-shot and pipe modes above stay headless.
    executor.set_user_interactive(true);
    // The same user can approve desktop actions, so the current session
    // may be controlled; headless modes are limited to an isolated one.
    kernel.set_desktop_attended(true);

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("\x1b[32m❯\x1b[0m ");
        stdout.flush().ok();

        let mut input = String::new();
        if stdin.lock().read_line(&mut input).unwrap_or(0) == 0 {
            break;
        }
        let input = input.trim();
        if input.is_empty() {
            continue;
        }

        if handle_rewind(input, &mut executor, &kernel).await {
            continue;
        }
        if handle_slash(input, &executor, &kernel) {
            continue;
        }

        let output = run_interactive_turn(&mut executor, &mut rx, input).await;

        match output {
            Ok(out) => {
                println!("\n\x1b[37m{}\x1b[0m", out.content);
                if out.tool_calls_made > 0 {
                    eprintln!(
                        "\x1b[90m  [{} tools, {} tokens, ${:.4}]\x1b[0m\n",
                        out.tool_calls_made,
                        out.tokens_used,
                        out.tokens_used as f64 * 0.00001
                    );
                } else {
                    eprintln!("\x1b[90m  [{} tokens]\x1b[0m\n", out.tokens_used);
                }
            }
            Err(e) => eprintln!("\x1b[31m  Error: {}\x1b[0m\n", e),
        }
    }
    eprintln!("\n\x1b[90mSaved: {}\x1b[0m", executor.conversation_id);
}

/// Run the session through the orchestrator and exit.
///
/// With a `request` (one-shot or piped) the run is headless: a plan that needs
/// approval is reported and the process exits with
/// [`orchestrate::EXIT_APPROVAL_NEEDED`]. Without one it is an interactive
/// loop that asks the batched questions and prompts for approve / changes /
/// reject.
async fn run_orchestrated(
    kernel: &Arc<AgentKernelImpl>,
    config: &Config,
    agent: kernel::AgentId,
    request: Option<String>,
) -> ! {
    let settings = HarnessConfig::from_settings(&config.orchestrator)
        .unwrap_or_else(|error| fail(format!("invalid [orchestrator] configuration: {error}")));
    let (events, mut progress) = mpsc::unbounded_channel();
    let port = Arc::new(InProcessKernel::new(Arc::clone(kernel)));
    let mut orchestrator = Orchestrator::attach(port, agent, settings, Some(events))
        .await
        .unwrap_or_else(|error| fail(format!("failed to start the orchestrator: {error}")));
    tokio::spawn(async move {
        while let Some(event) = progress.recv().await {
            if let Some(line) = orchestrate::render_event(&event) {
                eprintln!("\x1b[90m{line}\x1b[0m");
            }
        }
    });
    let mut stdout = io::stdout();

    if let Some(request) = request {
        let code = orchestrate::run_headless(&mut orchestrator, &request, &mut stdout)
            .await
            .unwrap_or_else(|error| fail(format!("run failed: {error}")));
        stdout.flush().ok();
        std::process::exit(code);
    }

    eprintln!(
        "\x1b[36m⚡ Starlings\x1b[0m \x1b[90m({}, orchestrated)\x1b[0m",
        config.llm_provider
    );
    eprintln!("\x1b[90mResearch runs; changes wait for your approval. /resume continues an interrupted run, /quit exits.\x1b[0m\n");
    let mut read_line = |prompt: &str| {
        eprint!("\x1b[36m{prompt}\x1b[0m");
        io::stderr().flush().ok();
        let mut line = String::new();
        (io::stdin().lock().read_line(&mut line).unwrap_or(0) != 0).then_some(line)
    };
    while let Some(input) = read_line("❯ ") {
        let command = match input.trim() {
            "" => continue,
            "/quit" | "/exit" => break,
            "/resume" => OrchestratorCommand::Resume,
            "/help" => {
                println!("\x1b[90mType a request. /resume continues an interrupted run, /quit exits.\x1b[0m");
                continue;
            }
            other if other.starts_with('/') => {
                println!("\x1b[90mUnknown command. Type /help\x1b[0m");
                continue;
            }
            text => OrchestratorCommand::Request {
                text: text.to_string(),
                mode: None,
            },
        };
        if let Err(error) =
            orchestrate::run_interactive(&mut orchestrator, command, &mut read_line, &mut stdout)
                .await
        {
            eprintln!("\x1b[31m  Error: {error}\x1b[0m");
            eprintln!("\x1b[90m  The run is saved; /resume continues it.\x1b[0m\n");
        }
        stdout.flush().ok();
    }
    std::process::exit(0);
}

/// Print the tool activity of the turn so far.
fn drain_events(rx: &mut mpsc::Receiver<StreamEvent>) {
    while let Ok(event) = rx.try_recv() {
        match event {
            StreamEvent::ToolCallStarted { name, .. } => {
                eprint!("\x1b[33m  🔧 {}\x1b[0m", name)
            }
            StreamEvent::ToolCallResult { .. } => eprintln!(" ✓"),
            _ => {}
        }
    }
}

/// Run one interactive turn, answering each `ask_user` question from stdin.
///
/// The executor pauses the turn at the question; the answer is supplied and
/// the same turn resumes, so the model sees it as the tool's result.
async fn run_interactive_turn(
    executor: &mut AgentExecutor,
    rx: &mut mpsc::Receiver<StreamEvent>,
    input: &str,
) -> Result<AgentOutput, KernelError> {
    let mut result = executor.run_resumable(input).await;
    loop {
        drain_events(rx);
        let checkpoint = match result? {
            TurnResult::Completed(output) => return Ok(output),
            TurnResult::Paused(checkpoint) => checkpoint,
        };
        let Some(question) = executor.take_pending_user_question() else {
            return Ok(AgentOutput {
                content: "Cancelled.".into(),
                tool_calls_made: checkpoint.tool_calls_made,
                tokens_used: checkpoint.tokens_used,
                provider_id: String::new(),
                model_id: String::new(),
                estimated_cost_usd: 0.0,
                usage: checkpoint.usage,
            });
        };
        let answer = read_answer(&question);
        executor.supply_user_answer(&question.id, &answer);
        result = executor.resume(checkpoint).await;
    }
}

/// Show a question and read the user's answer from stdin.
///
/// End of input answers that the user gave no answer, so the turn finishes
/// instead of waiting forever.
fn read_answer(question: &UserQuestion) -> String {
    eprint!("\n\x1b[36m{}\x1b[0m", render_question(question));
    loop {
        eprint!("\x1b[36m›\x1b[0m ");
        io::stderr().flush().ok();
        let mut line = String::new();
        if io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
            return "(the user gave no answer)".into();
        }
        if let Some(answer) = resolve_answer(question, &line) {
            return answer;
        }
    }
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
    tracing::error!("{msg}");
    eprintln!("\x1b[31magent: {msg}\x1b[0m");
    std::process::exit(1);
}
