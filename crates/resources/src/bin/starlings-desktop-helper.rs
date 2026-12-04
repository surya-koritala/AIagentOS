//! `starlings-desktop-helper`: the only process that touches the desktop.
//!
//! The kernel starts one helper, passes it a per-launch token in
//! `STARLINGS_DESKTOP_HELPER_TOKEN`, and speaks `kernel::desktop::protocol`
//! over the helper's standard input and output. The helper exits when that
//! stream ends, and the kernel's kill switch is simply killing it: with the
//! helper gone, nothing holds a connection to the accessibility bus.
//!
//! The helper takes no arguments and is not meant to be run by hand.

use kernel::desktop::protocol::{serve, TOKEN_ENV};

fn main() -> std::process::ExitCode {
    let Ok(token) = std::env::var(TOKEN_ENV) else {
        eprintln!(
            "starlings-desktop-helper is started by the Starlings kernel; {TOKEN_ENV} is not set"
        );
        return std::process::ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("starlings-desktop-helper: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let (driver, info) = resources::desktop::platform_driver();
    let served = runtime.block_on(serve(
        driver,
        tokio::io::stdin(),
        tokio::io::stdout(),
        &token,
        info,
    ));
    // Do not wait for requests that were still running: the kernel is gone.
    runtime.shutdown_background();
    match served {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
