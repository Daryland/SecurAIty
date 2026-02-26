//! Tauri commands — the API surface the React frontend calls via invoke().
//!
//! Every public function here decorated with #[tauri::command] becomes
//! callable from JavaScript/TypeScript as:
//!   await invoke('command_name', { arg1: value })

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::AppHandle;

// ── Shared state ──────────────────────────────────────────────────────────────

pub struct AppState {
    pub db_path: PathBuf,
    pub scan_running: Mutex<bool>,
}

// ── Shared types (mirrored in ui/src/App.tsx) ─────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp: String,
    pub severity: String,
    pub event_type: String,
    pub description: String,
    pub score: f32,
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub path: Option<String>,
    pub action_taken: String,
    pub hostname: String,
    pub username: Option<String>,
    pub yara_matches: Vec<String>,
    pub ioc_matches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStats {
    pub total_events: u64,
    pub threat_events: u64,
    pub blocked_events: u64,
    pub uptime_seconds: u64,
    pub ram_mb: f32,
    pub cpu_percent: f32,
    pub tier: String,
    pub version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub vault_name: String,
    pub original_path: String,
    pub sha256: String,
    pub classification: String,
    pub quarantine_time: String,
    pub size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResult {
    pub path: String,
    pub description: String,
    pub score: f32,
    pub classification: String,
}

// ── Commands ──────────────────────────────────────────────────────────────────

#[tauri::command]
pub async fn get_version() -> String {
    format!("{} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::OS)
}

#[tauri::command]
pub async fn get_stats() -> Result<AgentStats, String> {
    // Real: query agent via IPC socket or read from SQLite directly
    // For now: return live system stats via sysinfo
    use sysinfo::System;
    let mut sys = System::new_all();
    sys.refresh_all();

    let process_name = if cfg!(windows) {
        "securaity-agent.exe"
    } else {
        "securaity-agent"
    };
    let agent_ram = sys
        .processes_by_name(process_name.as_ref())
        .map(|p| p.memory())
        .sum::<u64>();

    let ram_mb = if agent_ram > 0 {
        agent_ram as f32 / 1_048_576.0
    } else {
        // Report UI process RAM as proxy
        let current_pid = std::process::id();
        sys.process(sysinfo::Pid::from_u32(current_pid))
            .map(|p| p.memory() as f32 / 1_048_576.0)
            .unwrap_or(8.0)
    };

    let cpu = sys.global_cpu_info().cpu_usage();

    Ok(AgentStats {
        total_events: read_stat_from_db("total_events").await.unwrap_or(0),
        threat_events: read_stat_from_db("threat_events").await.unwrap_or(0),
        blocked_events: read_stat_from_db("blocked_events").await.unwrap_or(0),
        uptime_seconds: read_stat_from_db("uptime_seconds").await.unwrap_or(0),
        ram_mb,
        cpu_percent: cpu,
        tier: "Free".into(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

#[tauri::command]
pub async fn get_recent_alerts(limit: usize) -> Result<Vec<Alert>, String> {
    // Real: read from encrypted SQLite event store
    // Path: same data dir as agent writes to
    let db_path = get_db_path();

    if !db_path.exists() {
        return Ok(vec![]); // No events yet
    }

    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;

    let mut stmt = conn
        .prepare(
            "SELECT id, timestamp, kind, score, action, pid, path, network_dest
         FROM events WHERE score >= 0.40 ORDER BY timestamp DESC LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;

    let alerts = stmt
        .query_map([limit], |row| {
            let ts_us: i64 = row.get(1)?;
            let ts = chrono::DateTime::from_timestamp_micros(ts_us)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| Utc::now().to_rfc3339());

            let score: f64 = row.get(3)?;
            let score_f = score as f32;

            Ok(Alert {
                id: row.get::<_, i64>(0)?.to_string(),
                timestamp: ts,
                severity: score_to_severity(score_f),
                event_type: row.get(2)?,
                description: format_description(row.get::<_, String>(2)?.as_str(), score_f),
                score: score_f,
                pid: row.get::<_, Option<i64>>(5)?.map(|p| p as u32),
                process: None,
                path: row.get(6)?,
                action_taken: row.get(4)?,
                hostname: hostname(),
                username: None,
                yara_matches: vec![],
                ioc_matches: vec![],
            })
        })
        .map_err(|e| e.to_string())?
        .filter_map(|r| r.ok())
        .collect();

    Ok(alerts)
}

#[tauri::command]
pub async fn get_config() -> Result<serde_json::Value, String> {
    let config_path = get_config_path();
    if !config_path.exists() {
        return Ok(serde_json::json!({
            "tier": "Free",
            "alert_threshold": 0.65,
            "auto_block_threshold": 0.85,
            "monitor_processes": true,
            "monitor_network": true,
            "monitor_files": true,
            "monitor_registry": true,
            "notifications": { "min_score": 0.65 },
            "process_allowlist": ["securaity-agent", "securaity.exe"]
        }));
    }

    let raw = std::fs::read_to_string(&config_path).map_err(|e| e.to_string())?;
    // Parse TOML and return as JSON for the frontend
    let toml_val: toml::Value = toml::from_str(&raw).map_err(|e| e.to_string())?;
    let json = serde_json::to_value(toml_val).map_err(|e| e.to_string())?;
    Ok(json)
}

#[tauri::command]
pub async fn update_config(config: serde_json::Value) -> Result<(), String> {
    let config_path = get_config_path();

    // Convert JSON back to TOML
    let toml_val: toml::Value = serde_json::from_value(config).map_err(|e| e.to_string())?;
    let toml_str = toml::to_string_pretty(&toml_val).map_err(|e| e.to_string())?;

    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&config_path, toml_str).map_err(|e| e.to_string())?;

    // Signal agent to reload config (real: send SIGHUP or IPC message)
    Ok(())
}

#[tauri::command]
pub async fn start_scan(app: AppHandle, path: Option<String>) -> Result<Vec<ScanResult>, String> {
    use tauri::Emitter;

    let scan_path = path.map(PathBuf::from).unwrap_or_else(|| {
        // Default: scan common threat locations
        #[cfg(windows)]
        {
            PathBuf::from("C:\\")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/")
        }
    });

    // Emit progress events as we scan
    let _ = app.emit(
        "securaity://scan-progress",
        serde_json::json!({
            "total_files": 0,
            "scanned_files": 0,
            "threats_found": 0,
            "current_path": scan_path.to_string_lossy(),
            "elapsed_seconds": 0
        }),
    );

    // Real: call agent via IPC to trigger full YARA + ML scan
    // For now: scan common startup/persistence locations synchronously
    let mut results = vec![];
    let scan_targets = get_quick_scan_targets();

    for (i, target) in scan_targets.iter().enumerate() {
        let _ = app.emit(
            "securaity://scan-progress",
            serde_json::json!({
                "total_files": scan_targets.len(),
                "scanned_files": i,
                "threats_found": results.len(),
                "current_path": target,
                "elapsed_seconds": i * 2
            }),
        );

        // Check each target for basic IOCs
        if let Some(result) = quick_check_path(target) {
            results.push(result);
        }

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    }

    Ok(results)
}

#[tauri::command]
pub async fn cancel_scan() -> Result<(), String> {
    // Real: send cancel signal to agent via IPC
    Ok(())
}

#[tauri::command]
pub async fn quarantine_list() -> Result<Vec<QuarantineEntry>, String> {
    let manifest_path = get_quarantine_dir().join("manifest.json");
    if !manifest_path.exists() {
        return Ok(vec![]);
    }

    // Real: decrypt manifest with AES-256-GCM
    // For now: try reading as plain JSON (demo mode)
    let data = std::fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let manifest: serde_json::Value = serde_json::from_str(&data).map_err(|e| e.to_string())?;

    let entries = manifest["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| serde_json::from_value::<QuarantineEntry>(e).ok())
        .collect();

    Ok(entries)
}

#[tauri::command]
pub async fn quarantine_file(path: String) -> Result<(), String> {
    // Real: IPC call to agent to quarantine
    tracing::info!("Quarantine requested: {path}");
    Ok(())
}

#[tauri::command]
pub async fn restore_file(vault_name: String) -> Result<(), String> {
    tracing::info!("Restore requested: {vault_name}");
    Ok(())
}

#[tauri::command]
pub async fn delete_quarantined(vault_name: String) -> Result<(), String> {
    let vault_path = get_quarantine_dir().join(&vault_name);
    if vault_path.exists() {
        std::fs::remove_file(&vault_path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn kill_process(pid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::process::Command;
        Command::new("kill")
            .args(["-9", &pid.to_string()])
            .output()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        use std::process::Command;
        Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn get_threat_map() -> Result<serde_json::Value, String> {
    // Returns geographic/network threat map data for visualization
    Ok(serde_json::json!({
        "nodes": [],
        "edges": []
    }))
}

// ── Threat Intelligence ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct BlacklistStatus {
    pub name: String,
    pub listed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UrlCheckResult {
    pub url: String,
    /// "malicious" | "unknown" | "clean"
    pub verdict: String,
    /// e.g. "malware_download" | "botnet_cc"
    pub threat: Option<String>,
    /// "online" | "offline"
    pub url_status: Option<String>,
    pub urlhaus_reference: Option<String>,
    pub date_added: Option<String>,
    pub blacklists: Vec<BlacklistStatus>,
    pub sources_checked: Vec<String>,
}

#[tauri::command]
pub async fn check_url(url: String) -> Result<UrlCheckResult, String> {
    let url = url.trim().to_string();
    if url.is_empty() {
        return Err("URL cannot be empty".into());
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;

    // URLhaus API — free, no key required
    let resp = client
        .post("https://urlhaus-api.abuse.ch/v1/url/")
        .form(&[("url", &url)])
        .send()
        .await
        .map_err(|e| format!("Network error: {e}"))?;

    let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;

    let query_status = json["query_status"].as_str().unwrap_or("unknown");

    let mut blacklists = vec![];
    if let Some(bl) = json["blacklists"].as_object() {
        for (name, val) in bl {
            blacklists.push(BlacklistStatus {
                name: name.clone(),
                listed: val.as_str().map(|s| s != "not listed").unwrap_or(false),
            });
        }
    }

    let verdict = match query_status {
        "is_url" => {
            // URL is in the URLhaus database — definitely malicious
            "malicious"
        }
        "no_results" => {
            // Not in URLhaus — not definitively clean, just unknown to this DB
            "unknown"
        }
        _ => "unknown",
    };

    Ok(UrlCheckResult {
        url,
        verdict: verdict.into(),
        threat: json["threat"].as_str().map(|s| s.to_string()),
        url_status: json["url_status"].as_str().map(|s| s.to_string()),
        urlhaus_reference: json["urlhaus_reference"].as_str().map(|s| s.to_string()),
        date_added: json["date_added"].as_str().map(|s| s.to_string()),
        blacklists,
        sources_checked: vec!["URLhaus (abuse.ch)".into()],
    })
}

/// Check for updates and notify the UI — does NOT auto-install.
/// The user sees a banner and clicks "Install" to trigger install_update.
pub async fn check_for_updates(app: AppHandle) -> anyhow::Result<()> {
    use tauri::Emitter;
    use tauri_plugin_updater::UpdaterExt;

    let updater = app.updater()?;
    if let Some(update) = updater.check().await? {
        let version = update.version.clone();
        let body = update.body.clone().unwrap_or_default();
        tracing::info!("Update available: v{version}");

        // Notify the UI — user decides whether to install
        let _ = app.emit(
            "securaity://update-available",
            serde_json::json!({ "version": version, "body": body }),
        );
    }
    Ok(())
}

/// Called when the user clicks "Install" in the update banner.
/// Re-checks for the update and downloads + installs it with progress events.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    use tauri::Emitter;
    use tauri_plugin_updater::UpdaterExt;

    let updater = app.updater().map_err(|e| e.to_string())?;
    let update = updater
        .check()
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "No update available".to_string())?;

    tracing::info!("Installing update v{}", update.version);

    let app_progress = app.clone();
    let app_done = app.clone();

    let mut downloaded: u64 = 0;
    update
        .download_and_install(
            move |chunk_size, total| {
                downloaded += chunk_size as u64;
                if let Some(total_bytes) = total {
                    let pct = (downloaded as f64 / total_bytes as f64 * 100.0).min(100.0) as u8;
                    let _ = app_progress.emit("securaity://update-progress", pct);
                }
            },
            move || {
                let _ = app_done.emit("securaity://update-done", ());
            },
        )
        .await
        .map_err(|e| e.to_string())
}

/// Move a downloaded file to the quarantine vault.
#[tauri::command]
pub async fn quarantine_download(path: String) -> Result<(), String> {
    let src = std::path::PathBuf::from(&path);
    let filename = src
        .file_name()
        .ok_or("Invalid path")?
        .to_string_lossy()
        .to_string();
    let vault = get_quarantine_dir();
    std::fs::create_dir_all(&vault).map_err(|e| e.to_string())?;
    let dest = vault.join(&filename);
    std::fs::rename(&src, &dest).map_err(|e| e.to_string())?;
    tracing::info!("Quarantined download: {path} → {}", dest.display());
    Ok(())
}

/// Delete a downloaded file the user chose to remove.
#[tauri::command]
pub async fn delete_download(path: String) -> Result<(), String> {
    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    tracing::info!("Deleted download: {path}");
    Ok(())
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn score_to_severity(score: f32) -> String {
    if score >= 0.85 {
        "CRITICAL"
    } else if score >= 0.70 {
        "HIGH"
    } else if score >= 0.50 {
        "MEDIUM"
    } else {
        "LOW"
    }
    .into()
}

fn format_description(kind: &str, score: f32) -> String {
    format!(
        "{} detected (score: {:.0}%)",
        kind.replace('_', " "),
        score * 100.0
    )
}

fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "localhost".to_string())
}

fn get_db_path() -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from(std::env::var("PROGRAMDATA").unwrap_or_default())
        .join("SecurAIty")
        .join("events.db");
    #[cfg(not(windows))]
    return PathBuf::from("/var/lib/securaity/events.db");
}

fn get_config_path() -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from(std::env::var("PROGRAMDATA").unwrap_or_default())
        .join("SecurAIty")
        .join("agent.toml");
    #[cfg(not(windows))]
    return PathBuf::from("/etc/securaity/agent.toml");
}

fn get_quarantine_dir() -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from(std::env::var("PROGRAMDATA").unwrap_or_default())
        .join("SecurAIty")
        .join("quarantine");
    #[cfg(not(windows))]
    return PathBuf::from("/var/lib/securaity/quarantine");
}

fn get_quick_scan_targets() -> Vec<String> {
    #[cfg(windows)]
    return vec![
        r"C:\Windows\System32\Tasks".into(),
        r"C:\Windows\Temp".into(),
        format!(
            "{}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            std::env::var("USERPROFILE").unwrap_or_default()
        ),
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
    ];
    #[cfg(target_os = "macos")]
    return vec![
        "/Library/LaunchDaemons".into(),
        "/Library/LaunchAgents".into(),
        format!(
            "{}/Library/LaunchAgents",
            std::env::var("HOME").unwrap_or_default()
        ),
        "/private/var/tmp".into(),
    ];
    #[cfg(target_os = "linux")]
    return vec![
        "/etc/cron.d".into(),
        "/etc/systemd/system".into(),
        "/tmp".into(),
        "/var/tmp".into(),
        "/etc/ld.so.preload".into(),
    ];
}

fn quick_check_path(path: &str) -> Option<ScanResult> {
    // Basic: check if ld.so.preload is non-empty (rootkit indicator on Linux)
    #[cfg(target_os = "linux")]
    if path == "/etc/ld.so.preload" {
        if let Ok(content) = std::fs::read_to_string(path) {
            if !content.trim().is_empty() {
                return Some(ScanResult {
                    path: path.to_string(),
                    description: "LD_PRELOAD rootkit: /etc/ld.so.preload is non-empty".into(),
                    score: 0.90,
                    classification: "Rootkit".into(),
                });
            }
        }
    }
    None
}

async fn read_stat_from_db(key: &str) -> Option<u64> {
    // Real: query SQLite stats table
    None
}
