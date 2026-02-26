//! Response Engine — automated threat response actions
//!
//! Actions (in order of escalation):
//!   1. WATCH  → Log only
//!   2. ALERT  → Log + notify
//!   3. BLOCK  → Kill process + add firewall rule + log + notify
//!   4. QUARANTINE → Block + move file to encrypted vault
//!   5. ROLLBACK → Quarantine + restore files from VSS/snapshot (ransomware)
//!
//! All actions are:
//!   - Logged with audit trail (who, what, when, why)
//!   - Reversible (process can be restarted, files can be restored from vault)
//!   - Non-destructive (quarantine, not delete)

mod block;
mod quarantine;
mod rollback;

use anyhow::Result;
use tracing::{error, info, warn};

use crate::config::AgentConfig;
use crate::detection::{ThreatAction, ThreatAssessment};
use crate::monitor::ThreatEvent;

pub struct ResponseEngine {
    cfg: AgentConfig,
}

impl ResponseEngine {
    pub fn new(cfg: &AgentConfig) -> Self {
        Self { cfg: cfg.clone() }
    }

    pub async fn respond(&self, event: &ThreatEvent, threat: &ThreatAssessment) -> Result<()> {
        match threat.action {
            ThreatAction::Ignore | ThreatAction::Watch => {
                // No active response; just logged upstream
            }

            ThreatAction::Alert => {
                // Notification handled by Notifier — nothing to do here
                info!(
                    "ALERT: {:?} pid={:?} score={:.2}",
                    event.kind, event.pid, threat.score
                );
            }

            ThreatAction::Block => {
                info!("BLOCKING: {:?} pid={:?}", event.kind, event.pid);
                self.do_block(event, threat).await?;
            }

            ThreatAction::Quarantine => {
                info!("QUARANTINE: {:?} path={:?}", event.kind, event.path);
                self.do_block(event, threat).await?;
                if let Some(ref path) = event.path {
                    quarantine::quarantine_file(
                        path,
                        &self.cfg.quarantine_path,
                        &threat.classification,
                    )
                    .await?;
                }
            }

            ThreatAction::Rollback => {
                warn!("ROLLBACK (ransomware): {:?}", event.kind);
                self.do_block(event, threat).await?;
                rollback::rollback_ransomware(event, &self.cfg).await?;
            }
        }

        Ok(())
    }

    async fn do_block(&self, event: &ThreatEvent, threat: &ThreatAssessment) -> Result<()> {
        // 1. Kill the offending process
        if let Some(pid) = event.pid {
            if let Err(e) = block::kill_process(pid).await {
                error!("Failed to kill PID {pid}: {e}");
            } else {
                info!("Killed PID {pid}");
            }
        }

        // 2. Block network destination
        if let Some(ref dest) = event.network_dest {
            if let Err(e) = block::add_firewall_block(dest).await {
                error!("Failed to block {dest}: {e}");
            } else {
                info!("Firewall rule added: block {dest}");
            }
        }

        Ok(())
    }
}
