//! Detection Engine — coordinates ML, YARA, heuristics, and IOC matching.
//!
//! Scoring model (additive, capped at 1.0):
//!
//!   Component          Max contribution
//!   ─────────────────────────────────────
//!   ML classifier      0.50  (primary signal)
//!   YARA rule match    0.30  (signature)
//!   Heuristic score    0.25  (behavioral)
//!   IOC match          0.40  (known-bad)
//!   Allowlist hit     -1.00  (suppress entirely)
//!   ─────────────────────────────────────
//!   Total max          1.00  (clamped)
//!
//! Decision thresholds:
//!   score >= 0.85 → AUTO_BLOCK (kill + quarantine)
//!   score >= 0.65 → ALERT (notify, log)
//!   score >= 0.40 → WATCH (log, no notify)
//!   score <  0.40 → IGNORE

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::config::AgentConfig;
use crate::monitor::{EventKind, ThreatEvent};

mod heuristics;
mod ioc;
mod ml;
mod rules;

pub use ml::MlEngine;
pub use rules::RulesEngine;

// ── Threat Assessment ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAssessment {
    /// Final composite score [0.0, 1.0]
    pub score: f32,

    /// Human-readable classification
    pub classification: ThreatClass,

    /// Recommended response action
    pub action: ThreatAction,

    /// Score breakdown for transparency
    pub ml_score: Option<f32>,
    pub yara_matches: Vec<String>,
    pub sigma_matches: Vec<String>,
    pub ioc_matches: Vec<String>,
    pub heuristic_score: f32,
    pub heuristic_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ThreatClass {
    Clean,
    Suspicious,
    Malware,
    Ransomware,
    Rootkit,
    Spyware, // Pegasus et al.
    Backdoor,
    Trojan,
    CryptoMiner,
    ProcessInjection,
    Exploit,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ThreatAction {
    Ignore,
    Watch,
    Alert,
    Block,      // Kill process + firewall rule
    Quarantine, // Move file to vault
    Rollback,   // Restore from snapshot (ransomware)
}

// ── Detection Engine ──────────────────────────────────────────────────────────

pub struct DetectionEngine {
    ml: Option<MlEngine>,
    rules: RulesEngine,
    ioc_db: ioc::IocDatabase,
    cfg: AgentConfig,
}

impl DetectionEngine {
    pub async fn new(cfg: &AgentConfig) -> Result<Self> {
        // Load ML model (optional — graceful degradation without it)
        let ml = match MlEngine::load(&cfg.model_path) {
            Ok(engine) => {
                info!("ML engine loaded from {:?}", cfg.model_path);
                Some(engine)
            }
            Err(e) => {
                info!("ML engine unavailable ({e}) — using rules + heuristics only");
                None
            }
        };

        // Load YARA rules
        let rules = RulesEngine::load(&cfg.rules_path)?;

        // Load IOC database
        let ioc_db = ioc::IocDatabase::load()?;
        info!(
            "IOC database: {} IPs, {} domains, {} hashes",
            ioc_db.ip_count(),
            ioc_db.domain_count(),
            ioc_db.hash_count()
        );

        Ok(Self {
            ml,
            rules,
            ioc_db,
            cfg: cfg.clone(),
        })
    }

    pub fn ml_ready(&self) -> bool {
        self.ml.is_some()
    }
    pub fn rule_count(&self) -> usize {
        self.rules.rule_count()
    }

    /// Score a raw event and return a threat assessment.
    /// This is called on EVERY event — must complete in <5ms.
    pub async fn score(&self, event: &ThreatEvent) -> Result<ThreatAssessment> {
        // ── Allowlist check (short-circuit) ───────────────────────────────────
        if self.is_allowlisted(event) {
            return Ok(ThreatAssessment {
                score: 0.0,
                classification: ThreatClass::Clean,
                action: ThreatAction::Ignore,
                ml_score: None,
                yara_matches: vec![],
                sigma_matches: vec![],
                ioc_matches: vec![],
                heuristic_score: 0.0,
                heuristic_reasons: vec![],
            });
        }

        // ── Collect scores from each component ────────────────────────────────
        let heuristic = heuristics::score(event);
        let ioc_matches = self.ioc_db.check(event);
        let yara_matches = if let Some(bytes) = &event.sample_bytes {
            self.rules.scan_bytes(bytes)?
        } else if let Some(path) = &event.path {
            self.rules.scan_file(path)?
        } else {
            vec![]
        };

        let ml_score = if let Some(ref ml) = self.ml {
            match ml.infer(event) {
                Ok(s) => Some(s),
                Err(e) => {
                    debug!("ML inference failed: {e}");
                    None
                }
            }
        } else {
            None
        };

        // ── Composite score calculation ────────────────────────────────────────
        let mut score: f32 = 0.0;

        // ML contribution (up to 0.50)
        if let Some(ml) = ml_score {
            score += ml * 0.50;
        }

        // YARA matches (up to 0.30, 0.10 per match)
        let yara_contribution = (yara_matches.len() as f32 * 0.10).min(0.30);
        score += yara_contribution;

        // Heuristic contribution (up to 0.25)
        score += heuristic.score.min(0.25);

        // IOC match (up to 0.40, 0.20 per match)
        let ioc_contribution = (ioc_matches.len() as f32 * 0.20).min(0.40);
        score += ioc_contribution;

        // Event kind base score (some events are inherently high-risk)
        score += event_kind_base_score(&event.kind);

        // Clamp to [0.0, 1.0]
        score = score.clamp(0.0, 1.0);

        // ── Classify ──────────────────────────────────────────────────────────
        let classification = classify(event, &yara_matches, &ioc_matches, &heuristic);
        let action = decide_action(score, &classification, &self.cfg);

        Ok(ThreatAssessment {
            score,
            classification,
            action,
            ml_score,
            yara_matches,
            sigma_matches: vec![], // Sigma processed separately in log pipeline
            ioc_matches,
            heuristic_score: heuristic.score,
            heuristic_reasons: heuristic.reasons,
        })
    }

    fn is_allowlisted(&self, event: &ThreatEvent) -> bool {
        // Check process allowlist
        if let Some(path) = &event.process_path {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_lowercase();
            if self
                .cfg
                .process_allowlist
                .iter()
                .any(|a| a.to_lowercase() == name)
            {
                return true;
            }
        }

        // Check path allowlist
        if let Some(path) = &event.path {
            if self.cfg.path_allowlist.iter().any(|a| path.starts_with(a)) {
                return true;
            }
        }

        // Check network allowlist
        if let Some(dest) = &event.network_dest {
            if self
                .cfg
                .network_allowlist
                .iter()
                .any(|a| dest.contains(a.as_str()))
            {
                return true;
            }
        }

        false
    }
}

// ── Scoring Helpers ───────────────────────────────────────────────────────────

/// Base score contribution for inherently suspicious event types.
/// These represent actions that are almost never benign.
fn event_kind_base_score(kind: &EventKind) -> f32 {
    match kind {
        // Critical — should always alert
        EventKind::ProcessHollowing => 0.45,
        EventKind::ProcessInjection => 0.40,
        EventKind::KernelModuleLoad => 0.30,
        EventKind::HookInstall => 0.35,
        EventKind::ShadowCopyDeletion => 0.45,
        EventKind::LdPreloadSet => 0.40,
        EventKind::MassFileEncryption => 0.45,
        EventKind::ProcHidingAttempt => 0.45,
        EventKind::ReflectiveDllLoad => 0.40,
        EventKind::C2Beacon => 0.40,
        EventKind::PrivilegeEscalation => 0.30,
        EventKind::PowerShellObfuscation => 0.25,
        EventKind::WmiPersistence => 0.25,
        EventKind::SuspiciousScript => 0.15,
        EventKind::ExecutableDropped => 0.10,
        EventKind::RegistryPersistence => 0.15,
        EventKind::MemoryProtectionChange => 0.20,
        EventKind::ShellSpawn => 0.10,
        EventKind::YaraMatch { .. } => 0.20,
        EventKind::SigmaMatch { .. } => 0.15,
        _ => 0.0,
    }
}

fn classify(
    event: &ThreatEvent,
    yara_matches: &[String],
    ioc_matches: &[String],
    heuristic: &heuristics::HeuristicResult,
) -> ThreatClass {
    // YARA rule name contains the threat class
    for rule in yara_matches {
        let r = rule.to_lowercase();
        if r.contains("ransomware") || r.contains("ransom") {
            return ThreatClass::Ransomware;
        }
        if r.contains("rootkit") {
            return ThreatClass::Rootkit;
        }
        if r.contains("pegasus") || r.contains("spyware") {
            return ThreatClass::Spyware;
        }
        if r.contains("backdoor") {
            return ThreatClass::Backdoor;
        }
        if r.contains("miner") || r.contains("xmrig") {
            return ThreatClass::CryptoMiner;
        }
        if r.contains("trojan") {
            return ThreatClass::Trojan;
        }
    }

    // Event kind classification
    match &event.kind {
        EventKind::MassFileEncryption | EventKind::ShadowCopyDeletion => ThreatClass::Ransomware,
        EventKind::ProcessInjection | EventKind::ProcessHollowing => ThreatClass::ProcessInjection,
        EventKind::KernelModuleLoad
        | EventKind::HookInstall
        | EventKind::ProcHidingAttempt
        | EventKind::LdPreloadSet => ThreatClass::Rootkit,
        EventKind::C2Beacon => ThreatClass::Backdoor,
        _ => ThreatClass::Unknown,
    }
}

fn decide_action(score: f32, class: &ThreatClass, cfg: &AgentConfig) -> ThreatAction {
    if score >= cfg.auto_block_threshold {
        match class {
            ThreatClass::Ransomware => ThreatAction::Rollback,
            ThreatClass::Rootkit | ThreatClass::Backdoor => ThreatAction::Block,
            _ => ThreatAction::Quarantine,
        }
    } else if score >= cfg.alert_threshold {
        ThreatAction::Alert
    } else if score >= 0.40 {
        ThreatAction::Watch
    } else {
        ThreatAction::Ignore
    }
}
