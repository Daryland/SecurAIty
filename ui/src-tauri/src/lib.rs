mod agent;
mod commands;
mod tray;
mod watcher;

use tauri::{Manager, RunEvent};
use tracing::info;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_target(false)
        .compact()
        .init();

    info!("SecurAIty UI starting");

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![]),
        ))
        .setup(|app| {
            // ── System tray ────────────────────────────────────────────────
            tray::setup_tray(app)?;

            // ── Start agent in background ───────────────────────────────
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                agent::start_agent(app_handle).await;
            });

            // ── Watch Downloads folder for risky files ──────────────────
            watcher::start_download_watcher(app.handle().clone());

            // ── Auto-updater check ──────────────────────────────────────
            let app_handle2 = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
                if let Err(e) = commands::check_for_updates(app_handle2).await {
                    tracing::warn!("Update check failed: {e}");
                }
            });

            // Hide main window on start (show via tray click)
            if let Some(window) = app.get_webview_window("main") {
                #[cfg(not(debug_assertions))]
                let _ = window.hide();
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_stats,
            commands::get_recent_alerts,
            commands::get_version,
            commands::get_config,
            commands::update_config,
            commands::start_scan,
            commands::cancel_scan,
            commands::quarantine_list,
            commands::quarantine_file,
            commands::restore_file,
            commands::delete_quarantined,
            commands::kill_process,
            commands::get_threat_map,
            commands::check_url,
            commands::install_update,
            commands::quarantine_download,
            commands::delete_download,
        ])
        .build(tauri::generate_context!())
        .expect("Error building SecurAIty application")
        .run(|app_handle, event| match event {
            // Keep running in tray when window is closed
            RunEvent::WindowEvent {
                label,
                event: tauri::WindowEvent::CloseRequested { api, .. },
                ..
            } if label == "main" => {
                api.prevent_close();
                if let Some(w) = app_handle.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            RunEvent::ExitRequested { api, .. } => {
                // Allow exit only via tray "Quit" menu item
                api.prevent_exit();
            }
            _ => {}
        });
}
