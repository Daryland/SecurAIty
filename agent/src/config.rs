//! Agent configuration — loaded from TOML with env override support.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Tier {
    Free,
    Pro,
    Enterprise,
}

impl Default for Tier {
    fn default() -> Self {
        Tier::Free
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    // ── Core ─────────────────────────────────────────────────────────────────
    #[serde(default)]
    pub tier: Tier,

    /// Minimum threat score [0.0–1.0] to trigger alert + response.
    /// Free: 0.65 (balanced). Pro/Enterprise: tunable.
    #[serde(default = "default_threshold")]
    pub alert_threshold: f32,

    /// Auto-block when score >= this value (kill process + firewall)
    #[serde(default = "default_block_threshold")]
    pub auto_block_threshold: f32,

    // ── Paths ─────────────────────────────────────────────────────────────────
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,

    #[serde(default = "default_rules_path")]
    pub rules_path: PathBuf,

    #[serde(default = "default_model_path")]
    pub model_path: PathBuf,

    #[serde(default = "default_quarantine_path")]
    pub quarantine_path: PathBuf,

    // ── Encryption ───────────────────────────────────────────────────────────
    /// AES-256-GCM key (32 bytes, base64 encoded). Auto-generated on first run.
    #[serde(default)]
    pub encryption_key: String,

    // ── Notifications ────────────────────────────────────────────────────────
    #[serde(default)]
    pub notifications: NotificationConfig,

    // ── Monitor Toggles ──────────────────────────────────────────────────────
    #[serde(default = "default_true")]
    pub monitor_processes: bool,

    #[serde(default = "default_true")]
    pub monitor_network: bool,

    #[serde(default = "default_true")]
    pub monitor_files: bool,

    #[serde(default = "default_true")]
    pub monitor_registry: bool, // Windows only

    // ── Resource Limits ──────────────────────────────────────────────────────
    /// Max events/second to process (rate limiting to stay <5% CPU)
    #[serde(default = "default_event_rate_limit")]
    pub event_rate_limit: u32,

    // ── Pro/Enterprise Fields ────────────────────────────────────────────────
    #[serde(default)]
    pub cloud_ml_endpoint: Option<String>,

    #[serde(default)]
    pub siem_config: Option<SiemConfig>,

    #[serde(default)]
    pub api_key: Option<String>,

    // ── Allowlist ────────────────────────────────────────────────────────────
    #[serde(default)]
    pub process_allowlist: Vec<String>,

    #[serde(default)]
    pub path_allowlist: Vec<PathBuf>,

    #[serde(default)]
    pub network_allowlist: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationConfig {
    #[serde(default)]
    pub email: Option<EmailConfig>,

    #[serde(default)]
    pub slack_webhook: Option<String>,

    #[serde(default)]
    pub discord_webhook: Option<String>,

    /// Minimum score to notify (avoids notification spam)
    #[serde(default = "default_notify_threshold")]
    pub min_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    pub use_tls: bool,
}

/// Enterprise SIEM export config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemConfig {
    pub siem_type: SiemType,
    pub endpoint: String,
    pub token: Option<String>,
    pub batch_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiemType {
    Splunk,
    ElasticSiem,
    Sentinel,
    QRadar,
    SyslogTcp,
    SyslogUdp,
    JsonHttp,
}

impl AgentConfig {
    pub fn load() -> Result<Self> {
        let config_path = Self::config_file_path();

        let mut cfg: AgentConfig = if config_path.exists() {
            let raw = std::fs::read_to_string(&config_path)?;
            toml::from_str(&raw)?
        } else {
            AgentConfig::default()
        };

        // Auto-generate encryption key on first run
        if cfg.encryption_key.is_empty() {
            use rand::Rng;
            let key_bytes: [u8; 32] = rand::thread_rng().gen();
            cfg.encryption_key = base64_encode(&key_bytes);
            cfg.save()?;
        }

        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::config_file_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let toml = toml::to_string_pretty(self)?;
        std::fs::write(path, toml)?;
        Ok(())
    }

    fn config_file_path() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            let appdata = std::env::var("PROGRAMDATA").unwrap_or_else(|_| "C:\\ProgramData".into());
            PathBuf::from(appdata).join("SecurAIty").join("agent.toml")
        }
        #[cfg(target_os = "macos")]
        {
            PathBuf::from("/Library/Application Support/SecurAIty/agent.toml")
        }
        #[cfg(target_os = "linux")]
        {
            PathBuf::from("/etc/securaixty/agent.toml")
        }
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            tier: Tier::Free,
            alert_threshold: 0.65,
            auto_block_threshold: 0.85,
            db_path: default_db_path(),
            rules_path: default_rules_path(),
            model_path: default_model_path(),
            quarantine_path: default_quarantine_path(),
            encryption_key: String::new(),
            notifications: NotificationConfig::default(),
            monitor_processes: true,
            monitor_network: true,
            monitor_files: true,
            monitor_registry: true,
            event_rate_limit: 5_000,
            cloud_ml_endpoint: None,
            siem_config: None,
            api_key: None,
            process_allowlist: vec![
                "antivirus.exe".into(),
                "securaixty-agent".into(),
            ],
            path_allowlist: vec![],
            network_allowlist: vec![
                "securaixty.io".into(),
                "update.securaixty.io".into(),
            ],
        }
    }
}

// ── Default functions ─────────────────────────────────────────────────────────

fn default_threshold() -> f32 { 0.65 }
fn default_block_threshold() -> f32 { 0.85 }
fn default_notify_threshold() -> f32 { 0.65 }
fn default_event_rate_limit() -> u32 { 5_000 }
fn default_true() -> bool { true }

fn default_db_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    return PathBuf::from(std::env::var("PROGRAMDATA").unwrap_or_default())
        .join("SecurAIty").join("events.db");
    #[cfg(not(target_os = "windows"))]
    return PathBuf::from("/var/lib/securaixty/events.db");
}

fn default_rules_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    return PathBuf::from(std::env::var("PROGRAMFILES").unwrap_or_default())
        .join("SecurAIty").join("rules");
    #[cfg(not(target_os = "windows"))]
    return PathBuf::from("/usr/share/securaixty/rules");
}

fn default_model_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    return PathBuf::from(std::env::var("PROGRAMFILES").unwrap_or_default())
        .join("SecurAIty").join("models").join("classifier_v1.onnx");
    #[cfg(not(target_os = "windows"))]
    return PathBuf::from("/usr/share/securaixty/models/classifier_v1.onnx");
}

fn default_quarantine_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    return PathBuf::from(std::env::var("PROGRAMDATA").unwrap_or_default())
        .join("SecurAIty").join("quarantine");
    #[cfg(not(target_os = "windows"))]
    return PathBuf::from("/var/lib/securaixty/quarantine");
}

fn base64_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in bytes {
        write!(out, "{:02x}", b).unwrap();
    }
    out
}
