//! Process-wide TLS crypto provider selection.
//!
//! The Linux analogue is the kernel crypto API: callers ask for "TLS" and the
//! crypto layer decides, once, which implementation backs it. Starlings uses
//! rustls with the `ring` provider for every rustls connection it makes (the
//! syscall wire server and SDK, cluster transport, and the desktop updater).
//!
//! Why `ring`: it is the provider every rustls user in the dependency graph
//! already selects, and it builds with only a C compiler on Linux, macOS,
//! Windows and ARM. `aws-lc-rs` additionally needs CMake (and NASM on
//! Windows x86_64) to build `aws-lc-sys`; `deny.toml` bans it so it cannot
//! arrive silently through a dependency's default features.
//!
//! rustls only picks a provider implicitly when exactly one provider feature
//! is compiled in. Installing `ring` explicitly at each entry point keeps
//! `ClientConfig::builder()` / `ServerConfig::builder()` from panicking if a
//! future dependency enables a second provider feature.

/// Install `ring` as the process-default rustls crypto provider.
///
/// Idempotent and cheap: later calls, or a provider some other code installed
/// first, leave the existing default in place. Call it at the top of every
/// binary's `main` and before building any rustls configuration.
pub fn install_default_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // `Err` only means another thread installed one in between; either
        // way a default now exists.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_a_process_default_and_is_idempotent() {
        install_default_crypto_provider();
        install_default_crypto_provider();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("a process-default provider is installed");
        let ring = rustls::crypto::ring::default_provider();
        assert_eq!(
            provider.cipher_suites.len(),
            ring.cipher_suites.len(),
            "the installed provider is ring's"
        );
        // Building configurations through the default must not panic.
        let _ = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    }
}
