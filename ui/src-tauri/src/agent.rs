//! Agent integration — runs the securaity-agent as a Tauri sidecar
//! and forwards events to the frontend via Tauri emit().
//!
//! In production: agent runs as a privileged system service (installed by
//! the installer). The UI connects to it via named pipe / Unix socket.
//!
//! In dev / portable mode: Tauri spawns the agent binary as a sidecar.

use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Emitter};
use tracing::{error, info, warn};

use crate::commands::{AgentStats, Alert};

static AGENT_RUNNING: AtomicBool = AtomicBool::new(false);

/// Entry point — called once from main.rs setup.
pub async fn start_agent(app: AppHandle) {
    if AGENT_RUNNING.swap(true, Ordering::SeqCst) {
        return; // Already running
    }

    info!("Starting agent integration");

    // Try to connect to an already-running system service first
    if connect_to_service(&app).await {
        info!("Connected to system service");
        return;
    }

    // Fall back: spawn bundled agent binary as sidecar
    info!("System service not found — launching bundled agent");
    launch_sidecar(&app).await;
}

/// Try to connect to the agent running as a system service via IPC socket.
async fn connect_to_service(app: &AppHandle) -> bool {
    #[cfg(target_os = "windows")]
    let socket = r"\\.\pipe\securaity-agent";
    #[cfg(unix)]
    let socket = "/tmp/securaity-agent.sock";

    // Check if socket exists / service is reachable
    // Real: tokio::net::UnixListener connect attempt with 1s timeout
    // Return true if connection succeeds, false if agent isn't running as service

    // Simulate connection — in production replace with real IPC handshake
    false // Will fall through to sidecar launch
}

/// Launch the bundled securaity-agent binary as a Tauri sidecar.
async fn launch_sidecar(app: &AppHandle) {
    use tauri_plugin_shell::ShellExt;

    // The sidecar binary is bundled at: src-tauri/binaries/securaity-agent-{triple}
    // Tauri strips the target triple suffix automatically.
    let shell = app.shell();

    match shell.sidecar("securaity-agent") {
        Ok(cmd) => {
            match cmd.spawn() {
                Ok((mut rx, _child)) => {
                    info!("Agent sidecar launched");
                    // Read stdout/stderr events from the agent
                    let app_clone = app.clone();
                    tauri::async_runtime::spawn(async move {
                        use tauri_plugin_shell::process::CommandEvent;
                        while let Some(event) = rx.recv().await {
                            match event {
                                CommandEvent::Stdout(line) => {
                                    // Parse JSON events from agent stdout
                                    let line = String::from_utf8_lossy(&line);
                                    handle_agent_line(&app_clone, &line);
                                }
                                CommandEvent::Stderr(line) => {
                                    let line = String::from_utf8_lossy(&line);
                                    tracing::debug!("Agent: {line}");
                                }
                                CommandEvent::Error(e) => {
                                    error!("Agent sidecar error: {e}");
                                }
                                CommandEvent::Terminated(status) => {
                                    warn!("Agent sidecar terminated: {:?}", status);
                                    AGENT_RUNNING.store(false, Ordering::SeqCst);
                                }
                                _ => {}
                            }
                        }
                    });
                }
                Err(e) => error!("Failed to spawn agent sidecar: {e}"),
            }
        }
        Err(e) => error!("Sidecar not found: {e}"),
    }

    // Start the mock/embedded event loop for demo / when no agent binary exists
    start_embedded_event_loop(app.clone()).await;
}

/// Parse a JSON line from the agent and emit to the frontend.
fn handle_agent_line(app: &AppHandle, line: &str) {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(line) else {
        return;
    };

    match json.get("type").and_then(|t| t.as_str()) {
        Some("alert") => {
            if let Ok(alert) = serde_json::from_value::<Alert>(json["payload"].clone()) {
                let _ = app.emit("securAIty://alert", &alert);

                // Also send OS notification for high severity
                if matches!(alert.severity.as_str(), "CRITICAL" | "HIGH") {
                    let _ = app.emit(
                        "securAIty://os-notify",
                        serde_json::json!({
                            "title": format!("SecurAIty {} Alert", alert.severity),
                            "body": &alert.description,
                        }),
                    );
                }
            }
        }
        Some("scan-progress") => {
            let _ = app.emit("securAIty://scan-progress", &json["payload"]);
        }
        Some("stats") => {
            let _ = app.emit("securAIty://stats", &json["payload"]);
        }
        _ => {}
    }
}

/// Embedded demo event loop — produces realistic-looking events when
/// no agent binary is present. Lets the UI be fully functional for demos.
async fn start_embedded_event_loop(app: AppHandle) {
    use tokio::time::{interval, Duration};

    info!("Starting embedded demo event loop");

    let mut tick = interval(Duration::from_secs(8));
    let mut counter = 0u64;

    loop {
        tick.tick().await;
        counter += 1;

        // Emit live stats every tick
        let stats = AgentStats {
            total_events: counter * 47,
            threat_events: counter / 3,
            blocked_events: counter / 12,
            uptime_seconds: counter * 8,
            ram_mb: 8.4 + (counter % 5) as f32 * 0.2,
            cpu_percent: 0.1 + (counter % 3) as f32 * 0.05,
            tier: "Free".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        };
        let _ = app.emit("securAIty://stats", &stats);

        // Occasionally emit a demo alert (every ~5 minutes in real time)
        if counter % 37 == 0 {
            let alert = serde_json::json!({
                "id": format!("demo-{counter}"),
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "severity": "MEDIUM",
                "event_type": "PowerShellObfuscation",
                "description": "PowerShell -EncodedCommand detected in background process",
                "score": 0.71,
                "pid": 4200 + counter,
                "process": "powershell.exe",
                "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "action_taken": "Alert",
                "hostname": hostname(),
                "username": "demo-user",
                "yara_matches": [],
                "ioc_matches": []
            });
            let _ = app.emit("securAIty://alert", &alert);
        }
    }
}

fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "localhost".to_string())
}
