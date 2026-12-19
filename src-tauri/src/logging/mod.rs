pub mod logger;
pub mod traffic;
pub mod watchdog;

use std::path::{Path, PathBuf};

/// The one folder every log the meter writes goes in.
pub fn logs_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("logs")
}

/// `logs_dir`, created if missing.
pub fn ensure_logs_dir(app_data_dir: &Path) -> PathBuf {
    let dir = logs_dir(app_data_dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}
