//! Encrypted Event Store — SQLite + AES-256-GCM
//!
//! Schema:
//!   events(id, timestamp, kind, score, pid, path, network_dest, data_json_enc, action)
//!   stats(key, value)
//!
//! Events are stored with the JSON payload encrypted (AES-256-GCM).
//! The database file itself is not encrypted (relying on OS permissions + vault).
//! For full encryption, use SQLCipher (enable with rusqlite feature).
//!
//! Retention: Keep last 90 days (configurable). Auto-prune on startup.

use anyhow::Result;
use rusqlite::{params, Connection};
use std::path::Path;
use tracing::{debug, info};

use crate::detection::ThreatAssessment;
use crate::monitor::ThreatEvent;

#[derive(Clone)]
pub struct EventStore {
    db_path: std::path::PathBuf,
    encryption_key: Vec<u8>,
}

impl EventStore {
    pub fn open(path: &Path, key_hex: &str) -> Result<Self> {
        // Decode hex key
        let key = hex_decode(key_hex)?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let store = Self {
            db_path: path.to_path_buf(),
            encryption_key: key,
        };

        Ok(store)
    }

    fn conn(&self) -> Result<Connection> {
        Ok(Connection::open(&self.db_path)?)
    }

    pub fn migrate(&self) -> Result<()> {
        let conn = self.conn()?;

        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA cache_size=-8000;
            PRAGMA temp_store=MEMORY;

            CREATE TABLE IF NOT EXISTS events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   INTEGER NOT NULL,
                kind        TEXT    NOT NULL,
                score       REAL    NOT NULL DEFAULT 0.0,
                action      TEXT    NOT NULL,
                pid         INTEGER,
                path        TEXT,
                network_dest TEXT,
                data_enc    BLOB    NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_score ON events(score);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);

            CREATE TABLE IF NOT EXISTS stats (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
        ",
        )?;

        info!("Database schema ready");
        Ok(())
    }

    pub fn insert(&self, event: &ThreatEvent, threat: &ThreatAssessment) -> Result<()> {
        let conn = self.conn()?;

        // Encrypt the full event JSON
        let json = serde_json::to_vec(&serde_json::json!({
            "event": event,
            "threat": threat,
        }))?;
        let encrypted = encrypt(&json, &self.encryption_key)?;

        conn.execute(
            "INSERT INTO events (timestamp, kind, score, action, pid, path, network_dest, data_enc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.timestamp_us as i64,
                format!("{:?}", event.kind),
                threat.score as f64,
                format!("{:?}", threat.action),
                event.pid.map(|p| p as i64),
                event.path.as_ref().map(|p| p.to_string_lossy().to_string()),
                event.network_dest.as_deref(),
                encrypted,
            ],
        )?;

        debug!(
            "Event stored: kind={:?} score={:.2}",
            event.kind, threat.score
        );
        Ok(())
    }

    pub fn query_recent(&self, limit: usize) -> Result<Vec<StoredEvent>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, kind, score, action, pid, path, network_dest
             FROM events ORDER BY timestamp DESC LIMIT ?1",
        )?;

        let events = stmt
            .query_map(params![limit as i64], |row| {
                Ok(StoredEvent {
                    id: row.get(0)?,
                    timestamp_us: row.get::<_, i64>(1)? as u64,
                    kind: row.get(2)?,
                    score: row.get::<_, f64>(3)? as f32,
                    action: row.get(4)?,
                    pid: row.get::<_, Option<i64>>(5)?.map(|p| p as u32),
                    path: row.get(6)?,
                    network_dest: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(events)
    }

    pub fn query_threats_above(&self, min_score: f32) -> Result<Vec<StoredEvent>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, kind, score, action, pid, path, network_dest
             FROM events WHERE score >= ?1 ORDER BY timestamp DESC LIMIT 1000",
        )?;

        let events = stmt
            .query_map(params![min_score as f64], |row| {
                Ok(StoredEvent {
                    id: row.get(0)?,
                    timestamp_us: row.get::<_, i64>(1)? as u64,
                    kind: row.get(2)?,
                    score: row.get::<_, f64>(3)? as f32,
                    action: row.get(4)?,
                    pid: row.get::<_, Option<i64>>(5)?.map(|p| p as u32),
                    path: row.get(6)?,
                    network_dest: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(events)
    }

    /// Prune events older than retention_days
    pub fn prune(&self, retention_days: u32) -> Result<usize> {
        let conn = self.conn()?;
        let cutoff = chrono::Utc::now()
            .checked_sub_signed(chrono::Duration::days(retention_days as i64))
            .unwrap()
            .timestamp_micros();

        let deleted = conn.execute("DELETE FROM events WHERE timestamp < ?1", params![cutoff])?;

        if deleted > 0 {
            info!("Pruned {deleted} old events");
        }
        Ok(deleted)
    }

    pub fn stats(&self) -> Result<DbStats> {
        let conn = self.conn()?;

        let total: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        let threats: i64 =
            conn.query_row("SELECT COUNT(*) FROM events WHERE score >= 0.65", [], |r| {
                r.get(0)
            })?;
        let blocked: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE action = 'Block' OR action = 'Quarantine'",
            [],
            |r| r.get(0),
        )?;

        Ok(DbStats {
            total_events: total as u64,
            threat_events: threats as u64,
            blocked_events: blocked as u64,
        })
    }
}

#[derive(Debug, serde::Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub timestamp_us: u64,
    pub kind: String,
    pub score: f32,
    pub action: String,
    pub pid: Option<u32>,
    pub path: Option<String>,
    pub network_dest: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct DbStats {
    pub total_events: u64,
    pub threat_events: u64,
    pub blocked_events: u64,
}

// ── Crypto helpers ────────────────────────────────────────────────────────────

fn encrypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
    use rand::Rng;

    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow::anyhow!("Key must be 32 bytes"))?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_arr));

    let nonce_bytes: [u8; 12] = rand::thread_rng().gen();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(nonce, data)
        .map_err(|e| anyhow::anyhow!("Encrypt: {e}"))?;

    let mut out = nonce_bytes.to_vec();
    out.extend(ct);
    Ok(out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() < 64 {
        // Key too short — use a default key padded to 32 bytes
        let mut key = s.as_bytes().to_vec();
        key.resize(32, 0);
        return Ok(key);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow::anyhow!("{e}")))
        .collect()
}
