//! Command-line parsing and dispatch for the `harness-rig` binary.

use std::path::PathBuf;
use std::time::Duration;

use super::report::{compare, read_summary};
use super::runner::{run_all, ApiStyle, RunOptions};
use super::task::{default_tasks_dir, load_task_set};

/// Usage text printed by `--help` and on argument errors.
pub const USAGE: &str = "\
harness-rig — run one fixed task set against any OpenAI-compatible endpoint
through the real Starlings kernel.

USAGE:
  harness-rig run --base-url <url> --model <id> [options]
  harness-rig list [--tasks <dir>]
  harness-rig compare <run-dir-a> <run-dir-b>

RUN OPTIONS:
  --base-url <url>         Endpoint base including the version prefix,
                           e.g. http://localhost:11434/v1
  --model <id>             Model id sent to the endpoint
  --api-style <style>      openai-chat (default, the only style today)
  --api-key-env <NAME>     Environment variable that holds the API key.
                           The key is never taken from the command line and
                           never written to results.
  --label <name>           Label for the run (default: the model id)
  --tasks <dir>            Task directory (default: benchmarks/harness/tasks)
  --only <id,...>          Run only these task ids
  --out <dir>              Run directory to write (default:
                           benchmarks/harness/results/<label>-<utc time>)
  --max-steps <N>          Tool calls allowed per turn (default 16)
  --timeout-secs <N>       Wall time allowed per task (default 300)
  --container-image <ref>  Digest-pinned image (name@sha256:...) for tasks
                           that require a container; without it they are
                           skipped
  --browser-executable <path>
                           Chromium or Chrome for tasks that require a
                           browser (needs a rig built with --features
                           browser); without it they are skipped

EXIT STATUS:
  0  every task passed or was skipped
  1  at least one task failed or errored
  2  bad arguments or the rig could not run
";

/// A parsed command.
#[derive(Debug)]
pub enum Command {
    /// `run`
    Run(Box<RunCommand>),
    /// `list`
    List { tasks: PathBuf },
    /// `compare`
    Compare { a: PathBuf, b: PathBuf },
    /// `--help`
    Help,
}

/// Arguments of `harness-rig run`.
#[derive(Debug)]
pub struct RunCommand {
    /// Options passed to the runner (API key already resolved).
    pub options: RunOptions,
    /// Task directory.
    pub tasks: PathBuf,
    /// Task ids to run, if restricted.
    pub only: Option<Vec<String>>,
    /// Run directory.
    pub out: PathBuf,
}

fn sanitize_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "run".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse the arguments after the program name. `env` resolves environment
/// variables (injected so tests do not touch the process environment).
pub fn parse(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("missing subcommand (run, list or compare)".to_string());
    };
    let rest = &args[1..];
    match subcommand.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "list" => {
            let mut tasks = default_tasks_dir();
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--tasks" => tasks = PathBuf::from(value(&mut iter, "--tasks")?),
                    "-h" | "--help" => return Ok(Command::Help),
                    other => return Err(format!("unknown argument '{other}' for list")),
                }
            }
            Ok(Command::List { tasks })
        }
        "compare" => match rest {
            [a, b] if !a.starts_with("--") && !b.starts_with("--") => Ok(Command::Compare {
                a: PathBuf::from(a),
                b: PathBuf::from(b),
            }),
            _ => Err("compare takes exactly two run directories".to_string()),
        },
        "run" => parse_run(rest, env),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn value<'a>(iter: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<&'a str, String> {
    iter.next()
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn parse_run(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Command, String> {
    let mut base_url = None;
    let mut model = None;
    let mut api_style = ApiStyle::OpenAiChat;
    let mut api_key_env = None;
    let mut label = None;
    let mut tasks = default_tasks_dir();
    let mut only = None;
    let mut out = None;
    let mut max_steps = 16u32;
    let mut timeout_secs = 300u64;
    let mut container_image = None;
    let mut browser_executable = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--base-url" => base_url = Some(value(&mut iter, "--base-url")?.to_string()),
            "--model" => model = Some(value(&mut iter, "--model")?.to_string()),
            "--api-style" => api_style = ApiStyle::parse(value(&mut iter, "--api-style")?)?,
            "--api-key-env" => api_key_env = Some(value(&mut iter, "--api-key-env")?.to_string()),
            "--label" => label = Some(value(&mut iter, "--label")?.to_string()),
            "--tasks" => tasks = PathBuf::from(value(&mut iter, "--tasks")?),
            "--only" => {
                let ids: Vec<String> = value(&mut iter, "--only")?
                    .split(',')
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .map(str::to_string)
                    .collect();
                if ids.is_empty() {
                    return Err("--only needs at least one task id".to_string());
                }
                only = Some(ids);
            }
            "--out" => out = Some(PathBuf::from(value(&mut iter, "--out")?)),
            "--max-steps" => {
                max_steps = value(&mut iter, "--max-steps")?
                    .parse()
                    .ok()
                    .filter(|steps| *steps > 0)
                    .ok_or("--max-steps needs a positive integer")?;
            }
            "--timeout-secs" => {
                timeout_secs = value(&mut iter, "--timeout-secs")?
                    .parse()
                    .ok()
                    .filter(|secs| *secs > 0)
                    .ok_or("--timeout-secs needs a positive integer")?;
            }
            "--container-image" => {
                container_image = Some(value(&mut iter, "--container-image")?.to_string());
            }
            "--browser-executable" => {
                browser_executable = Some(std::path::PathBuf::from(value(
                    &mut iter,
                    "--browser-executable",
                )?));
            }
            "-h" | "--help" => return Ok(Command::Help),
            "--api-key" => {
                return Err(
                    "the API key is never read from the command line; use --api-key-env <NAME>"
                        .to_string(),
                )
            }
            other => return Err(format!("unknown argument '{other}' for run")),
        }
    }

    let base_url = base_url.ok_or("--base-url is required")?;
    if !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
        return Err("--base-url must start with http:// or https://".to_string());
    }
    if base_url.contains('@') {
        return Err(
            "--base-url must not contain credentials; use --api-key-env <NAME>".to_string(),
        );
    }
    let model = model.ok_or("--model is required")?;
    let api_key = match api_key_env {
        Some(name) => env(&name)
            .filter(|key| !key.is_empty())
            .ok_or_else(|| format!("environment variable {name} is not set or is empty"))?,
        None => String::new(),
    };
    let label = sanitize_label(label.as_deref().unwrap_or(&model));
    let out = out.unwrap_or_else(|| {
        default_tasks_dir()
            .parent()
            .map(|harness| harness.join("results"))
            .unwrap_or_else(|| PathBuf::from("results"))
            .join(format!(
                "{label}-{}",
                chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
            ))
    });
    Ok(Command::Run(Box::new(RunCommand {
        options: RunOptions {
            base_url,
            model,
            api_style,
            api_key,
            label,
            max_steps,
            timeout: Duration::from_secs(timeout_secs),
            container_image,
            browser_executable,
        },
        tasks,
        only,
        out,
    })))
}

/// Execute a parsed command, writing normal output to `stdout`. Returns the
/// process exit status.
pub async fn execute(command: Command, stdout: &mut dyn std::io::Write) -> Result<i32, String> {
    match command {
        Command::Help => {
            let _ = write!(stdout, "{USAGE}");
            Ok(0)
        }
        Command::List { tasks } => {
            let set = load_task_set(&tasks)?;
            let _ = writeln!(stdout, "{} tasks in {}", set.tasks.len(), set.dir.display());
            let _ = writeln!(stdout, "task-set hash: {}\n", set.hash);
            let _ = writeln!(
                stdout,
                "{:<28} {:<20} {:<12} {:<10} title",
                "id", "category", "profile", "requires"
            );
            for task in &set.tasks {
                let _ = writeln!(
                    stdout,
                    "{:<28} {:<20} {:<12} {:<10} {}",
                    task.id,
                    task.category,
                    task.profile,
                    if task.requires.is_empty() {
                        "-".to_string()
                    } else {
                        task.requires.join(",")
                    },
                    task.title
                );
            }
            Ok(0)
        }
        Command::Compare { a, b } => {
            let summary_a = read_summary(&a)?;
            let summary_b = read_summary(&b)?;
            let _ = write!(stdout, "{}", compare(&summary_a, &summary_b));
            Ok(0)
        }
        Command::Run(run) => {
            let set = load_task_set(&run.tasks)?;
            let summary =
                run_all(&set, run.only.as_deref(), &run.options, &run.out, stdout).await?;
            let total = |name: &str| summary.totals.get(name).copied().unwrap_or(0);
            let _ = writeln!(
                stdout,
                "\n{} passed, {} failed, {} error, {} skipped",
                total("passed"),
                total("failed"),
                total("error"),
                total("skipped")
            );
            let _ = writeln!(stdout, "results: {}", run.out.display());
            Ok(if total("failed") + total("error") > 0 {
                1
            } else {
                0
            })
        }
    }
}
