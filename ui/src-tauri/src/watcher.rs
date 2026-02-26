//! Downloads folder watcher — intercepts risky file types as they land on disk
//! and prompts the user to quarantine, delete, or allow them.
//!
//! Uses the `notify` crate (cross-platform file-system events) running on a
//! dedicated blocking thread so it doesn't compete with the Tokio runtime.

use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::PathBuf;
use tauri::{AppHandle, Emitter};

/// File extensions that can execute code and should trigger a prompt.
const RISKY_EXTS: &[&str] = &[
    ".exe",
    ".msi",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jse",
    ".hta",
    ".sh",
    ".pkg",
    ".dmg",
    ".deb",
    ".rpm",
    ".appimage",
];

/// Start watching the user's Downloads folder.
/// Spawns a blocking thread that lives for the duration of the app.
pub fn start_download_watcher(app: AppHandle) {
    let downloads_dir = get_downloads_dir();

    // Silently skip if the directory doesn't exist (e.g. non-standard setup)
    if !downloads_dir.exists() {
        tracing::warn!(
            "Downloads directory not found at {} — download watcher disabled",
            downloads_dir.display()
        );
        return;
    }

    tracing::info!("Download watcher: watching {}", downloads_dir.display());

    tauri::async_runtime::spawn_blocking(move || {
        let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();

        let mut watcher = match RecommendedWatcher::new(tx, Config::default()) {
            Ok(w) => w,
            Err(e) => {
                tracing::error!("Failed to create file watcher: {e}");
                return;
            }
        };

        if let Err(e) = watcher.watch(&downloads_dir, RecursiveMode::NonRecursive) {
            tracing::error!("Failed to watch {}: {e}", downloads_dir.display());
            return;
        }

        for result in rx {
            match result {
                Ok(Event {
                    kind: EventKind::Create(_),
                    paths,
                    ..
                }) => {
                    for path in paths {
                        if !is_risky(&path) {
                            continue;
                        }

                        // Brief pause so the browser/download manager finishes writing
                        std::thread::sleep(std::time::Duration::from_millis(600));

                        // Skip if file was already moved/deleted (e.g. browser renamed it)
                        if !path.exists() {
                            continue;
                        }

                        let size_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

                        let filename = path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .to_string();

                        let ext = path
                            .extension()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .to_lowercase();

                        tracing::warn!(
                            "Risky download detected: {} ({} bytes)",
                            filename,
                            size_bytes
                        );

                        let _ = app.emit(
                            "securaity://download-alert",
                            serde_json::json!({
                                "path": path.to_string_lossy(),
                                "filename": filename,
                                "ext": ext,
                                "size_bytes": size_bytes,
                            }),
                        );
                    }
                }
                Err(e) => tracing::debug!("Watcher event error: {e}"),
                _ => {}
            }
        }
    });
}

fn get_downloads_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default()).join("Downloads")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Downloads")
    }
}

fn is_risky(path: &std::path::Path) -> bool {
    // Ignore temp/partial download files (e.g. .crdownload, .part)
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.ends_with(".crdownload") || name.ends_with(".part") || name.starts_with('.') {
            return false;
        }
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();

    RISKY_EXTS.contains(&ext.as_str())
}
