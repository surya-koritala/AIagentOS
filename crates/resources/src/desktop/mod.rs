//! Desktop accessibility backends.
//!
//! The kernel never talks to an accessibility bus. It talks to the
//! `starlings-desktop-helper` process, and the helper serves one of the
//! drivers in this module over `kernel::desktop::protocol`.
//!
//! | Platform | Backend | Status |
//! |---|---|---|
//! | Linux | AT-SPI2 over D-Bus, X11 for screenshots, focus and key chords | implemented |
//! | macOS | `AXUIElement` | not implemented |
//! | Windows | UI Automation | not implemented |

use std::sync::Arc;

use kernel::desktop::protocol::HelperInfo;
use kernel::desktop::DesktopDriver;

#[cfg(target_os = "linux")]
pub mod atspi;
#[cfg(target_os = "linux")]
mod x11;

/// Tracking issue for the platforms without a backend.
pub const PLATFORM_TRACKING_ISSUE: &str = "#484";

/// The driver for the platform this binary was built for, and what it tells
/// the kernel about itself.
pub fn platform_driver() -> (Arc<dyn DesktopDriver>, HelperInfo) {
    #[cfg(target_os = "linux")]
    {
        (
            Arc::new(atspi::AtspiDriver::new()),
            HelperInfo {
                backend: "atspi".into(),
                platform: "linux".into(),
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        (
            Arc::new(UnsupportedDriver),
            HelperInfo {
                backend: "none".into(),
                platform: std::env::consts::OS.into(),
            },
        )
    }
}

/// The message every operation of an unsupported platform returns.
pub fn unsupported_message(platform: &str) -> String {
    format!(
        "desktop control is not implemented on this platform ({platform}); only Linux AT-SPI2 is. Tracked in {PLATFORM_TRACKING_ISSUE}"
    )
}

/// Driver for platforms without a backend: every operation is refused.
#[cfg(any(not(target_os = "linux"), test))]
pub struct UnsupportedDriver;

#[cfg(any(not(target_os = "linux"), test))]
#[async_trait::async_trait]
impl DesktopDriver for UnsupportedDriver {
    fn availability(&self, _session: kernel::desktop::DesktopSessionMode) -> Result<(), String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn start(&self, _session: kernel::desktop::DesktopSessionMode) -> Result<(), String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn apps(&self) -> Result<Vec<kernel::desktop::AppWindow>, String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn tree(
        &self,
        _window: &str,
        _limits: kernel::desktop::TreeLimits,
    ) -> Result<kernel::desktop::UiOutline, String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn node(&self, _window: &str, _node: u64) -> Result<kernel::desktop::UiNode, String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn act(
        &self,
        _window: &str,
        _node: u64,
        _action: &kernel::desktop::UiAction,
    ) -> Result<(), String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn read(&self, _window: &str, _node: u64, _max_chars: usize) -> Result<String, String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn screenshot(
        &self,
        _window: &str,
        _region: Option<kernel::desktop::Rect>,
    ) -> Result<Vec<u8>, String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn focus_window(&self, _window: &str) -> Result<(), String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn raw_input(
        &self,
        _window: &str,
        _input: &kernel::desktop::RawInput,
    ) -> Result<(), String> {
        Err(unsupported_message(std::env::consts::OS))
    }
    async fn stop(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unsupported_platform_refuses_and_names_the_tracking_issue() {
        let driver = UnsupportedDriver;
        let error = driver.apps().await.unwrap_err();
        assert!(error.contains("not implemented on this platform"));
        assert!(error.contains(PLATFORM_TRACKING_ISSUE));
        assert!(driver
            .availability(kernel::desktop::DesktopSessionMode::Current)
            .is_err());
    }
}
