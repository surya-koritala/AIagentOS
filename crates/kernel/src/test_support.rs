//! Helpers shared by the kernel's unit tests.

/// Removes a test's temporary directory. Windows can briefly hold newly
/// created files open (search indexing, antivirus scans), which makes removal
/// fail with a sharing violation (OS error 32) or a directory that is not yet
/// empty (OS error 145); on Windows those are retried for a bounded time.
/// Every other error fails the test at once.
pub(crate) fn remove_temp_dir(dir: tempfile::TempDir) {
    let path = dir.keep();
    let mut attempts = 0;
    loop {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return,
            Err(error)
                if cfg!(windows)
                    && attempts < 50
                    && matches!(error.raw_os_error(), Some(32 | 145)) =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(error) => panic!("removing {}: {error}", path.display()),
        }
    }
}
