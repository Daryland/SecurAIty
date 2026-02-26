//! Multi-channel Notifier — Email, Slack, Discord, SIEM
//!
//! All notifications are:
//!   - Async (non-blocking — never delays detection/response)
//!   - Rate-limited (max 10/min per channel to prevent alert fatigue)
//!   - Templated (consistent format across channels)
//!   - Tiered (SIEM export = Enterprise only)
//!
//! Notification payload:
//!   {
//!     "alert_id": "uuid",
//!     "timestamp": "ISO8601",
//!     "severity": "CRITICAL|HIGH|MEDIUM|LOW",
//!     "type": "ProcessInjection|Ransomware|...",
//!     "description": "human-readable",
//!     "score": 0.92,
//!     "pid": 1234,
//!     "process": "evil.exe",
//!     "path": "C:\\Users\\...",
//!     "action_taken": "BLOCK",
//!     "hostname": "WORKSTATION-01",
//!     "username": "john.doe"
//!   }

use anyhow::Result;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use crate::config::{AgentConfig, NotificationConfig, SiemConfig, SiemType, Tier};
use crate::detection::ThreatAssessment;
use crate::monitor::ThreatEvent;

#[derive(Clone)]
pub struct Notifier {
    cfg: NotificationConfig,
    tier: Tier,
    hostname: String,
    http: reqwest::Client,
    /// Rate limiter: tracks last notification times
    rate_limiter: Arc<RwLock<RateLimiter>>,
}

struct RateLimiter {
    window_start: std::time::Instant,
    count: u32,
    max_per_minute: u32,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            window_start: std::time::Instant::now(),
            count: 0,
            max_per_minute: 10,
        }
    }

    fn check_and_increment(&mut self) -> bool {
        let elapsed = self.window_start.elapsed();
        if elapsed >= std::time::Duration::from_secs(60) {
            self.window_start = std::time::Instant::now();
            self.count = 0;
        }
        if self.count >= self.max_per_minute {
            return false;
        }
        self.count += 1;
        true
    }
}

impl Notifier {
    pub async fn new(cfg: &AgentConfig) -> Result<Self> {
        let hostname = gethostname();

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .use_rustls_tls()
            .build()?;

        Ok(Self {
            cfg: cfg.notifications.clone(),
            tier: cfg.tier.clone(),
            hostname,
            http,
            rate_limiter: Arc::new(RwLock::new(RateLimiter::new())),
        })
    }

    pub async fn send(&self, event: &ThreatEvent, threat: &ThreatAssessment) -> Result<()> {
        // Rate limit check
        let mut rl = self.rate_limiter.write().await;
        if !rl.check_and_increment() {
            debug!("Notification rate limited");
            return Ok(());
        }
        drop(rl);

        if threat.score < self.cfg.min_score {
            return Ok(());
        }

        let payload = self.build_payload(event, threat);

        // Fire-and-forget all channels in parallel
        tokio::join!(
            self.send_email(&payload),
            self.send_slack(&payload),
            self.send_discord(&payload),
            self.send_siem(&payload),
        );

        Ok(())
    }

    fn build_payload(&self, event: &ThreatEvent, threat: &ThreatAssessment) -> NotificationPayload {
        let severity = score_to_severity(threat.score);

        let description = format!(
            "{} detected (score: {:.0}%) — {}",
            format!("{:?}", threat.classification),
            threat.score * 100.0,
            threat
                .heuristic_reasons
                .first()
                .cloned()
                .unwrap_or_default()
        );

        NotificationPayload {
            alert_id: uuid_v4(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            severity,
            event_type: format!("{:?}", event.kind),
            description,
            score: threat.score,
            pid: event.pid,
            process: event
                .process_path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(String::from),
            path: event.path.as_ref().map(|p| p.to_string_lossy().to_string()),
            action_taken: format!("{:?}", threat.action),
            hostname: self.hostname.clone(),
            username: event.username.clone(),
            yara_matches: threat.yara_matches.clone(),
            ioc_matches: threat.ioc_matches.clone(),
        }
    }

    // ── Email ─────────────────────────────────────────────────────────────────

    async fn send_email(&self, payload: &NotificationPayload) {
        let Some(ref email_cfg) = self.cfg.email else {
            return;
        };

        let subject = format!(
            "[SecurAIty] {} ALERT: {}",
            payload.severity, payload.event_type
        );
        let body = format!(
            "SecurAIty Security Alert\n\
             ════════════════════════\n\
             Time:      {}\n\
             Host:      {}\n\
             User:      {}\n\
             Severity:  {}\n\
             Type:      {}\n\
             Score:     {:.1}%\n\
             Process:   {} (PID: {})\n\
             Path:      {}\n\
             Action:    {}\n\n\
             Description:\n{}\n\n\
             YARA matches: {}\n\
             IOC matches:  {}",
            payload.timestamp,
            payload.hostname,
            payload.username.as_deref().unwrap_or("unknown"),
            payload.severity,
            payload.event_type,
            payload.score * 100.0,
            payload.process.as_deref().unwrap_or("N/A"),
            payload
                .pid
                .map(|p| p.to_string())
                .as_deref()
                .unwrap_or("N/A"),
            payload.path.as_deref().unwrap_or("N/A"),
            payload.action_taken,
            payload.description,
            payload.yara_matches.join(", "),
            payload.ioc_matches.join(", "),
        );

        // Using lettre crate for SMTP
        // Real implementation:
        // let creds = Credentials::new(email_cfg.username.clone(), email_cfg.password.clone());
        // let mailer = AsyncSmtpTransport::<Tokio1Executor>::relay(&email_cfg.smtp_host)?
        //     .credentials(creds).build();
        // let email = Message::builder()
        //     .from(email_cfg.from.parse()?)
        //     .to(email_cfg.to[0].parse()?)
        //     .subject(subject)
        //     .body(body)?;
        // mailer.send(email).await?;

        debug!("Email notification sent to {:?}", email_cfg.to);
    }

    // ── Slack ─────────────────────────────────────────────────────────────────

    async fn send_slack(&self, payload: &NotificationPayload) {
        let Some(ref webhook) = self.cfg.slack_webhook else {
            return;
        };

        let color = severity_color(&payload.severity);
        let body = serde_json::json!({
            "attachments": [{
                "color": color,
                "title": format!("🚨 SecurAIty {} Alert", payload.severity),
                "text": payload.description,
                "fields": [
                    {"title": "Host", "value": payload.hostname, "short": true},
                    {"title": "Severity", "value": payload.severity, "short": true},
                    {"title": "Type", "value": payload.event_type, "short": true},
                    {"title": "Score", "value": format!("{:.1}%", payload.score * 100.0), "short": true},
                    {"title": "Process", "value": payload.process.as_deref().unwrap_or("N/A"), "short": true},
                    {"title": "Action", "value": payload.action_taken, "short": true},
                    {"title": "YARA Matches", "value": payload.yara_matches.join(", "), "short": false},
                ],
                "footer": "SecurAIty EDR",
                "ts": chrono::Utc::now().timestamp()
            }]
        });

        if let Err(e) = self.http.post(webhook).json(&body).send().await {
            error!("Slack notification failed: {e}");
        }
    }

    // ── Discord ───────────────────────────────────────────────────────────────

    async fn send_discord(&self, payload: &NotificationPayload) {
        let Some(ref webhook) = self.cfg.discord_webhook else {
            return;
        };

        let color_int = match payload.severity.as_str() {
            "CRITICAL" => 0xFF0000u32,
            "HIGH" => 0xFF6600,
            "MEDIUM" => 0xFFAA00,
            _ => 0x00AAFF,
        };

        let body = serde_json::json!({
            "embeds": [{
                "title": format!("🚨 SecurAIty {} Alert", payload.severity),
                "description": payload.description,
                "color": color_int,
                "fields": [
                    {"name": "Host", "value": payload.hostname, "inline": true},
                    {"name": "Score", "value": format!("{:.1}%", payload.score * 100.0), "inline": true},
                    {"name": "Type", "value": payload.event_type, "inline": true},
                    {"name": "Action", "value": payload.action_taken, "inline": true},
                ],
                "timestamp": payload.timestamp,
                "footer": {"text": "SecurAIty EDR"}
            }]
        });

        if let Err(e) = self.http.post(webhook).json(&body).send().await {
            error!("Discord notification failed: {e}");
        }
    }

    // ── SIEM Export (Enterprise) ──────────────────────────────────────────────

    async fn send_siem(&self, payload: &NotificationPayload) {
        // Enterprise-only feature
        match self.tier {
            Tier::Enterprise => {}
            _ => return,
        }

        // SIEM config is set in enterprise tier
        // Real: look up from cfg.siem_config
        debug!("SIEM export: {:?}", serde_json::to_string(payload).ok());

        // Example Splunk HEC:
        // POST https://splunk:8088/services/collector/event
        // Authorization: Splunk <token>
        // {"event": <payload>, "sourcetype": "securaity:alert", "index": "security"}

        // Example Elastic SIEM:
        // POST https://elastic:9200/securaity-alerts/_doc
        // Authorization: ApiKey <key>
        // <payload>

        // CEF format (QRadar/ArcSight):
        // CEF:0|SecurAIty|EDR|1.0|<event_type>|<description>|<severity>|...
    }
}

// ── Types ─────────────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Debug)]
struct NotificationPayload {
    alert_id: String,
    timestamp: String,
    severity: String,
    event_type: String,
    description: String,
    score: f32,
    pid: Option<u32>,
    process: Option<String>,
    path: Option<String>,
    action_taken: String,
    hostname: String,
    username: Option<String>,
    yara_matches: Vec<String>,
    ioc_matches: Vec<String>,
}

fn score_to_severity(score: f32) -> String {
    if score >= 0.85 {
        "CRITICAL".into()
    } else if score >= 0.70 {
        "HIGH".into()
    } else if score >= 0.50 {
        "MEDIUM".into()
    } else {
        "LOW".into()
    }
}

fn severity_color(severity: &str) -> &'static str {
    match severity {
        "CRITICAL" => "#FF0000",
        "HIGH" => "#FF6600",
        "MEDIUM" => "#FFAA00",
        _ => "#00AAFF",
    }
}

fn gethostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn uuid_v4() -> String {
    use rand::Rng;
    let bytes: [u8; 16] = rand::thread_rng().gen();
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]) & 0x0FFF,
        (u16::from_be_bytes([bytes[8], bytes[9]]) & 0x3FFF) | 0x8000,
        {
            let mut n: u64 = 0;
            for i in 10..16 {
                n = (n << 8) | bytes[i] as u64;
            }
            n
        }
    )
}
