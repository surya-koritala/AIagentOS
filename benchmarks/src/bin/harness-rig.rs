//! `harness-rig`: run one fixed task set against any OpenAI-compatible
//! endpoint through the real kernel. See `benchmarks/harness/README.md`.

use os_benchmark::harness_rig::cli;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::parse(&args, &|name| std::env::var(name).ok()) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("error: {error}\n\n{}", cli::USAGE);
            std::process::exit(2);
        }
    };
    let mut stdout = std::io::stdout();
    match cli::execute(command, &mut stdout).await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    }
}
