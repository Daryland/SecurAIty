//! IPC bridge — serves Tauri frontend requests via Unix socket / named pipe.
//!
//! Commands exposed to the UI:
//!   - get_stats        → DbStats (event counts)
//!   - get_recent_alerts → Vec<StoredEvent>
//!   - start_scan       → full disk + process scan
//!   - quarantine_list  → list quarantined files
//!   - restore_file     → restore from quarantine
//!   - get_config       → current config (masked secrets)
//!   - update_config    → save new config
//!   - get_version      → agent version + tier info

use anyhow::Result;
use crossbeam_channel::Sender;
use tracing::info;

use crate::monitor::ThreatEvent;

pub async fn serve(tx: Sender<ThreatEvent>) -> Result<()> {
    // In full Tauri integration, this module exposes Tauri commands
    // that the agent binary registers when running in "embedded" mode.
    //
    // For standalone daemon mode: listen on a Unix socket / named pipe
    // and accept JSON-RPC requests from the Tauri UI subprocess.

    info!("IPC server ready");

    // Named pipe (Windows) / Unix socket (Linux/macOS)
    #[cfg(target_os = "windows")]
    let socket_path = r"\\.\pipe\securaity-agent";

    #[cfg(unix)]
    let socket_path = "/tmp/securaity-agent.sock";

    // Real implementation: tokio::net::UnixListener / Windows named pipe server
    // Accept connections, read JSON-RPC request, dispatch to handler, write response.

    futures::future::pending::<()>().await;
    Ok(())
}

// ── IPC Message Types ─────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "cmd", content = "args")]
pub enum IpcRequest {
    GetStats,
    GetRecentAlerts {
        limit: usize,
    },
    StartScan {
        path: Option<String>,
    },
    GetQuarantineList,
    RestoreFile {
        vault_name: String,
    },
    GetConfig,
    UpdateConfig {
        key: String,
        value: serde_json::Value,
    },
    GetVersion,
    GetThreatMap,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(untagged)]
pub enum IpcResponse {
    Ok(serde_json::Value),
    Err { error: String },
}
