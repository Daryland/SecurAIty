//! System tray setup — icon, menu, click behaviour.
//!
//! Left-click:  show/hide dashboard window
//! Right-click: context menu (Open, Scan Now, Pause, Quit)
//!
//! Tray icon changes colour based on threat level:
//!   Green  = protected, no threats
//!   Yellow = monitoring active, medium threat
//!   Red    = critical threat detected (pulses)

use tauri::{
    App, Emitter,
    tray::{TrayIconBuilder, TrayIconEvent, MouseButton, MouseButtonState},
    menu::{Menu, MenuItem, PredefinedMenuItem},
    Manager,
};

pub fn setup_tray(app: &mut App) -> tauri::Result<()> {
    let quit = MenuItem::with_id(app, "quit", "Quit SecurAIty", true, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "Open Dashboard", true, None::<&str>)?;
    let scan = MenuItem::with_id(app, "scan", "Scan Now", true, None::<&str>)?;
    let sep  = PredefinedMenuItem::separator(app)?;
    let status = MenuItem::with_id(app, "status", "Status: Protected", false, None::<&str>)?;

    let menu = Menu::with_items(app, &[&status, &sep, &open, &scan, &sep, &quit])?;

    let _tray = TrayIconBuilder::new()
        .icon(app.default_window_icon().unwrap().clone())
        .menu(&menu)
        .tooltip("SecurAIty — Protected")
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "quit" => {
                app.exit(0);
            }
            "open" => {
                toggle_window(app);
            }
            "scan" => {
                // Emit scan trigger to frontend
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                    let _ = window.emit("securaity://trigger-scan", ());
                }
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                toggle_window(app);
            }
        })
        .build(app)?;

    Ok(())
}

fn toggle_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_visible().unwrap_or(false) {
            let _ = window.hide();
        } else {
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
}
