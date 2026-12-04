//! Built-in resource providers for the Starlings.
//!
//! Lean by default: filesystem, network, application, and peripheral
//! compatibility types advertise no operations because they lack kernel-owned
//! sandbox or operator-grant authority. The HTML-scraping `browser` helper, the
//! trusted-process `playwright` helper and the `cdp` Chromium driver for the
//! kernel's browser subsystem are gated behind cargo features so a vanilla
//! build doesn't pull ~50 MB of optional code.

pub mod application;
pub mod filesystem;
pub mod network;
pub mod peripheral;

#[cfg(feature = "web")]
pub mod browser;

#[cfg(feature = "browser")]
pub mod playwright;

/// Chromium driver for the kernel's browser subsystem (`browser_*` tools).
#[cfg(feature = "browser")]
pub mod cdp;

/// Desktop accessibility backend served by `starlings-desktop-helper`
/// (`ui_*` tools). Linux AT-SPI2 is implemented; other platforms report
/// that they are not.
#[cfg(feature = "desktop")]
pub mod desktop;
