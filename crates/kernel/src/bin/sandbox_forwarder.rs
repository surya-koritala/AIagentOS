//! In-sandbox network forwarder for the Linux process sandbox.
//!
//! The process sandbox gives a command an empty network namespace. When the
//! sandbox has a network allowlist, the launcher runs this helper as the
//! sandboxed program instead: it listens on a loopback TCP port *inside* the
//! sandbox, relays every connection to the kernel's policy proxy over a Unix
//! socket bound into the sandbox, and runs the real command as its child.
//! It makes no policy decision; the proxy outside the sandbox does.
//!
//! Usage: `starlings-sandbox-forwarder --listen 127.0.0.1:PORT --unix PATH -- PROGRAM [ARG...]`
//!
//! Exit status: the command's exit code, `128 + signal` when it was killed
//! by a signal, or 125 when the forwarder itself could not start.

#[cfg(unix)]
fn main() {
    std::process::exit(unix::run());
}

#[cfg(not(unix))]
fn main() {
    eprintln!("starlings-sandbox-forwarder is only supported on Unix");
    std::process::exit(125);
}

#[cfg(unix)]
mod unix {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt;

    const START_FAILURE: i32 = 125;

    fn relay(mut from: impl Read, mut to: impl Write, close: impl FnOnce()) {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.flush();
        close();
    }

    fn serve(client: TcpStream, socket: &str) {
        let Ok(upstream) = UnixStream::connect(socket) else {
            return;
        };
        let (Ok(client_reader), Ok(upstream_reader)) = (client.try_clone(), upstream.try_clone())
        else {
            return;
        };
        std::thread::spawn(move || {
            let closer = upstream.try_clone();
            relay(client_reader, upstream, move || {
                if let Ok(stream) = closer {
                    let _ = stream.shutdown(Shutdown::Write);
                }
            });
        });
        let closer = client.try_clone();
        relay(upstream_reader, client, move || {
            if let Ok(stream) = closer {
                let _ = stream.shutdown(Shutdown::Write);
            }
        });
    }

    pub fn run() -> i32 {
        let mut arguments = std::env::args().skip(1);
        let (mut listen, mut socket) = (None, None);
        loop {
            match arguments.next().as_deref() {
                Some("--listen") => listen = arguments.next(),
                Some("--unix") => socket = arguments.next(),
                Some("--") => break,
                _ => {
                    eprintln!("usage: starlings-sandbox-forwarder --listen ADDR --unix PATH -- PROGRAM [ARG...]");
                    return START_FAILURE;
                }
            }
        }
        let (Some(listen), Some(socket), Some(program)) = (listen, socket, arguments.next()) else {
            eprintln!("starlings-sandbox-forwarder: missing --listen, --unix, or program");
            return START_FAILURE;
        };
        let listener = match TcpListener::bind(&listen) {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("starlings-sandbox-forwarder: cannot listen on {listen}: {error}");
                return START_FAILURE;
            }
        };
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let socket = socket.clone();
                std::thread::spawn(move || serve(client, &socket));
            }
        });
        match std::process::Command::new(&program)
            .args(arguments)
            .status()
        {
            Ok(status) => status
                .code()
                .or_else(|| status.signal().map(|signal| 128 + signal))
                .unwrap_or(START_FAILURE),
            Err(error) => {
                eprintln!("starlings-sandbox-forwarder: cannot run {program}: {error}");
                127
            }
        }
    }
}
