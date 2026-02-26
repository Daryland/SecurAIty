//! SecurAIty Agent — Entry Point
//!
//! Starts the monitoring daemon, initializes all subsystems,
//! and runs until SIGTERM/SIGINT. Designed to be registered as
//! a system service (launchd / systemd / Windows Service).

mod config;
mod db;
mod detection;
mod ipc;
mod monitor;
mod notifier;
mod response;

use anyhow::Result;
use crossbeam_channel::{bounded, Receiver, Sender};
use tracing::{error, info, warn};
use tracing_subscriber::{fmt, EnvFilter};

use crate::config::AgentConfig;
use crate::db::EventStore;
use crate::detection::DetectionEngine;
use crate::monitor::ThreatEvent;
use crate::notifier::Notifier;
use crate::response::ResponseEngine;

/// Global event bus capacity — backpressure at 10k unprocessed events.
const EVENT_BUS_CAPACITY: usize = 10_000;

#[tokio::main]
async fn main() -> Result<()> {
    // ── Logging ──────────────────────────────────────────────────────────────
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("securaity=info".parse()?))
        .with_target(false)
        .compact()
        .init();

    info!("SecurAIty Agent v{} starting", env!("CARGO_PKG_VERSION"));

    // ── Configuration ────────────────────────────────────────────────────────
    let cfg = AgentConfig::load()?;
    info!("Config loaded — tier={:?}", cfg.tier);

    // ── Database ─────────────────────────────────────────────────────────────
    let store = EventStore::open(&cfg.db_path, &cfg.encryption_key)?;
    store.migrate()?;
    info!("Event store ready at {:?}", cfg.db_path);

    // ── Event Bus ────────────────────────────────────────────────────────────
    let (tx, rx): (Sender<ThreatEvent>, Receiver<ThreatEvent>) = bounded(EVENT_BUS_CAPACITY);

    // ── Detection Engine ─────────────────────────────────────────────────────
    let detection = DetectionEngine::new(&cfg).await?;
    info!(
        "Detection engine ready — ML={}, YARA rules={}",
        detection.ml_ready(),
        detection.rule_count()
    );

    // ── Response Engine ──────────────────────────────────────────────────────
    let responder = ResponseEngine::new(&cfg);

    // ── Notifier ─────────────────────────────────────────────────────────────
    let notifier = Notifier::new(&cfg).await?;

    // ── IPC Server (Tauri bridge) ────────────────────────────────────────────
    let ipc_tx = tx.clone();
    tokio::spawn(async move {
        if let Err(e) = ipc::serve(ipc_tx).await {
            error!("IPC server error: {e}");
        }
    });

    // ── Platform Monitor ─────────────────────────────────────────────────────
    let monitor_tx = tx.clone();
    let monitor_cfg = cfg.clone();
    tokio::spawn(async move {
        if let Err(e) = monitor::start(monitor_tx, monitor_cfg).await {
            error!("Monitor crashed: {e}");
        }
    });

    // ── Main Processing Loop ─────────────────────────────────────────────────
    info!("Agent running — waiting for events");
    let store_clone = store.clone();

    loop {
        // Block on event bus (zero CPU when idle)
        let event = match rx.recv() {
            Ok(e) => e,
            Err(_) => {
                warn!("Event bus closed — shutting down");
                break;
            }
        };

        // Score the event
        let threat = match detection.score(&event).await {
            Ok(t) => t,
            Err(e) => {
                error!("Detection error for {:?}: {e}", event.kind);
                continue;
            }
        };

        // Persist every event (encrypted)
        if let Err(e) = store_clone.insert(&event, &threat) {
            error!("DB insert failed: {e}");
        }

        // Only act on threats above threshold
        if threat.score < cfg.alert_threshold {
            continue;
        }

        info!(
            "THREAT DETECTED: kind={:?} score={:.2} pid={:?} path={:?}",
            event.kind, threat.score, event.pid, event.path
        );

        // Respond (kill/block/quarantine)
        if let Err(e) = responder.respond(&event, &threat).await {
            error!("Response action failed: {e}");
        }

        // Notify (async, non-blocking)
        let notifier_clone = notifier.clone();
        let event_clone = event.clone();
        let threat_clone = threat.clone();
        tokio::spawn(async move {
            if let Err(e) = notifier_clone.send(&event_clone, &threat_clone).await {
                error!("Notification failed: {e}");
            }
        });
    }

    info!("SecurAIty Agent stopped");
    Ok(())
}
