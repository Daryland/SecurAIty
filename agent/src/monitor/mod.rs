//! Platform Monitor — dispatches to OS-specific implementations.
//!
//! Design principles:
//! - Zero polling: use kernel-push mechanisms (ETW, eBPF, ESF)
//! - Rate limiting via token bucket to stay <5% CPU
//! - Each event is cheap: <1KB heap, no file I/O on hot path

use anyhow::Result;
use crossbeam_channel::Sender;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::time::{Duration, Instant};
use tracing::{debug, info};

use crate::config::AgentConfig;

// ── Platform-specific implementations ────────────────────────────────────────
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

// ── Event Types ───────────────────────────────────────────────────────────────

/// Every observable system action collapses into one of these kinds.
/// Kept flat (no nested enums) for fast match arms in the detection engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum EventKind {
    // Process
    ProcessCreate,
    ProcessTerminate,
    ProcessInjection,       // WriteProcessMemory into another PID
    ProcessHollowing,       // CreateProcess(SUSPENDED) + Unmap + Map
    PrivilegeEscalation,    // Token impersonation / SUID/SGID
    ShellSpawn,             // cmd.exe/bash spawned from unexpected parent

    // File
    FileCreate,
    FileModify,
    FileDelete,
    FileRename,
    ExecutableDropped,      // New .exe/.sh/.elf written to disk
    SuspiciousScript,       // .ps1/.vbs/.py in temp/startup

    // Network
    NetworkConnect,
    DnsQuery,
    C2Beacon,               // Matched against C2 IOC list
    UnusualEncryption,      // Sudden high-entropy traffic on non-443 port

    // Registry (Windows)
    RegistryCreate,
    RegistryModify,
    RegistryPersistence,    // HKLM\Run, scheduled tasks, services

    // Kernel
    KernelModuleLoad,       // .ko/.kext/.sys loaded
    DriverLoad,
    HookInstall,            // IAT/SSDT/DKOM detected

    // Memory
    MemoryProtectionChange, // VirtualProtect RWX
    ReflectiveDllLoad,      // PE header in memory without file backing

    // Ransomware
    MassFileEncryption,     // >50 files modified/renamed in <5s
    ShadowCopyDeletion,     // vssadmin delete shadows

    // Rootkit
    LdPreloadSet,           // LD_PRELOAD env or /etc/ld.so.preload
    ProcHidingAttempt,      // /proc entry manipulation

    // Fileless
    PowerShellObfuscation,  // Base64/encoded commands
    WmiPersistence,         // WMI subscription created

    // Custom (rule matches)
    YaraMatch { rule_name: String },
    SigmaMatch { rule_id: String },
}

/// A raw platform event before threat scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEvent {
    /// Unique event ID (monotonic u64)
    pub id: u64,

    /// Wall-clock timestamp (microseconds since Unix epoch)
    pub timestamp_us: u64,

    /// Event classification
    pub kind: EventKind,

    /// Process ID responsible for the event
    pub pid: Option<u32>,

    /// Parent PID
    pub ppid: Option<u32>,

    /// Process image path
    pub process_path: Option<PathBuf>,

    /// Process command line
    pub cmdline: Option<String>,

    /// Process hash (SHA-256) — computed lazily
    pub process_sha256: Option<String>,

    /// Target path (file, pipe, etc.)
    pub path: Option<PathBuf>,

    /// Network destination (IP:port or domain)
    pub network_dest: Option<String>,

    /// Raw bytes relevant to detection (e.g., first 512 bytes of file)
    pub sample_bytes: Option<Vec<u8>>,

    /// User/session context
    pub username: Option<String>,
    pub session_id: Option<u32>,

    /// Platform-specific metadata (JSON blob)
    pub metadata: serde_json::Value,
}

impl ThreatEvent {
    pub fn new(kind: EventKind) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let timestamp_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;

        ThreatEvent {
            id,
            timestamp_us,
            kind,
            pid: None,
            ppid: None,
            process_path: None,
            cmdline: None,
            process_sha256: None,
            path: None,
            network_dest: None,
            sample_bytes: None,
            username: None,
            session_id: None,
            metadata: serde_json::Value::Null,
        }
    }
}

// ── Rate Limiter (token bucket) ───────────────────────────────────────────────

/// Simple token bucket to cap event throughput.
/// At 5000 events/s we stay comfortably below 5% CPU.
struct RateLimiter {
    tokens: f64,
    max_tokens: f64,
    refill_rate: f64, // tokens per microsecond
    last_refill: Instant,
}

impl RateLimiter {
    fn new(events_per_second: u32) -> Self {
        let max = events_per_second as f64;
        Self {
            tokens: max,
            max_tokens: max,
            refill_rate: max / 1_000_000.0,
            last_refill: Instant::now(),
        }
    }

    /// Returns true if the event should be processed.
    fn check(&mut self) -> bool {
        let now = Instant::now();
        let elapsed_us = now.duration_since(self.last_refill).as_micros() as f64;
        self.tokens = (self.tokens + elapsed_us * self.refill_rate).min(self.max_tokens);
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ── Monitor Entry Point ───────────────────────────────────────────────────────

pub async fn start(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    info!("Starting platform monitor");

    #[cfg(target_os = "windows")]
    {
        windows::start(tx, cfg).await
    }
    #[cfg(target_os = "linux")]
    {
        linux::start(tx, cfg).await
    }
    #[cfg(target_os = "macos")]
    {
        macos::start(tx, cfg).await
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        anyhow::bail!("Unsupported platform")
    }
}
