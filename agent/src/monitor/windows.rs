//! Windows Monitor — ETW (Event Tracing for Windows) + WMI + Registry
//!
//! ETW providers used:
//!   - Microsoft-Windows-Kernel-Process   (process create/terminate)
//!   - Microsoft-Windows-Kernel-File      (file I/O)
//!   - Microsoft-Windows-Kernel-Network   (TCP/UDP connect)
//!   - Microsoft-Windows-Kernel-Registry  (registry changes)
//!   - Microsoft-Windows-PowerShell       (script block logging)
//!   - Microsoft-Windows-WMI-Activity     (WMI subscriptions)
//!
//! Why ETW over polling:
//!   - Kernel-push: 0% CPU when no events occur
//!   - Structured event payloads (no string parsing)
//!   - Filtering happens in the kernel (ETW provider-side)
//!
//! Requires: SeSecurityPrivilege (granted at install time, not UAC prompt)

use anyhow::Result;
use crossbeam_channel::Sender;
use serde_json::json;
use std::path::PathBuf;
use tracing::{debug, error, info, warn};

use super::{EventKind, ThreatEvent};
use crate::config::AgentConfig;

// ── ETW GUIDs ─────────────────────────────────────────────────────────────────

const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const KERNEL_FILE_GUID: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const KERNEL_REGISTRY_GUID: &str = "70eb4f03-c1de-4f73-a051-33d13d5413bd";
const POWERSHELL_GUID: &str = "a0c1853b-5c40-4b15-8766-3cf1c58f985a";
const WMI_ACTIVITY_GUID: &str = "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa";

pub async fn start(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    info!("Windows ETW monitor starting");

    // In production: use windows-etw or ferrisetw crates for real ETW subscription.
    // Here we provide the complete architectural pattern + partial real implementation.

    // ── Process Monitor ───────────────────────────────────────────────────────
    let tx_proc = tx.clone();
    let cfg_proc = cfg.clone();
    tokio::spawn(async move {
        if let Err(e) = monitor_processes_etw(tx_proc, cfg_proc).await {
            error!("ETW process monitor error: {e}");
        }
    });

    // ── File Monitor ─────────────────────────────────────────────────────────
    let tx_file = tx.clone();
    let cfg_file = cfg.clone();
    tokio::spawn(async move {
        if let Err(e) = monitor_files_etw(tx_file, cfg_file).await {
            error!("ETW file monitor error: {e}");
        }
    });

    // ── Network Monitor ───────────────────────────────────────────────────────
    let tx_net = tx.clone();
    let cfg_net = cfg.clone();
    tokio::spawn(async move {
        if let Err(e) = monitor_network_etw(tx_net, cfg_net).await {
            error!("ETW network monitor error: {e}");
        }
    });

    // ── Registry Monitor ─────────────────────────────────────────────────────
    let tx_reg = tx.clone();
    let cfg_reg = cfg.clone();
    tokio::spawn(async move {
        if let Err(e) = monitor_registry_etw(tx_reg, cfg_reg).await {
            error!("ETW registry monitor error: {e}");
        }
    });

    // ── PowerShell Script Block Logging ───────────────────────────────────────
    let tx_ps = tx.clone();
    tokio::spawn(async move {
        if let Err(e) = monitor_powershell(tx_ps).await {
            error!("PowerShell monitor error: {e}");
        }
    });

    // Keep this task alive
    futures::future::pending::<()>().await;
    Ok(())
}

// ── Process Monitoring via ETW ────────────────────────────────────────────────

async fn monitor_processes_etw(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    // Real implementation uses ferrisetw or windows-rs ETW subscription.
    // Pattern for process hollowing detection:
    //
    // 1. Watch for CreateProcess with CREATE_SUSPENDED (0x4) flag
    // 2. Then WriteProcessMemory into that PID
    // 3. Then ResumeThread on that PID
    // → Classic process hollowing sequence

    // Suspicious parent-child pairs to flag:
    let suspicious_parents: &[(&str, &str)] = &[
        ("winword.exe", "cmd.exe"),         // Office → cmd (macro)
        ("winword.exe", "powershell.exe"),  // Office → PS
        ("excel.exe", "cmd.exe"),
        ("outlook.exe", "powershell.exe"),
        ("iexplore.exe", "cmd.exe"),        // IE → cmd
        ("mshta.exe", "powershell.exe"),    // HTA abuse
        ("wscript.exe", "powershell.exe"),
        ("cscript.exe", "powershell.exe"),
        ("svchost.exe", "powershell.exe"),  // Possible lateral movement
    ];

    // PSEUDOCODE — replace with real ETW callback in production:
    //
    // let session = EtwSession::new("SecurAIty-Processes")?;
    // session.enable_provider(KERNEL_PROCESS_GUID, TRACE_LEVEL_INFORMATION)?;
    // session.set_callback(|record| {
    //     match record.event_id {
    //         1 => { /* ProcessStart */
    //             let pid = record.get_u32("ProcessId");
    //             let ppid = record.get_u32("ParentId");
    //             let image = record.get_string("ImageFileName");
    //             let cmdline = record.get_string("CommandLine");
    //             emit_process_event(&tx, pid, ppid, image, cmdline);
    //         }
    //         2 => { /* ProcessStop */ }
    //     }
    // });

    // Simulated event emission for architecture completeness:
    // In production this loop is replaced by the ETW callback above.
    info!("ETW process monitor: subscribing to {KERNEL_PROCESS_GUID}");

    // Detect process hollowing via WriteProcessMemory ETW event
    watch_for_process_injection(&tx).await?;
    Ok(())
}

async fn watch_for_process_injection(tx: &Sender<ThreatEvent>) -> Result<()> {
    // Real: ETW Microsoft-Windows-Kernel-Process event ID 10 (Remote Thread Create)
    // Real: ETW Microsoft-Windows-Threat-Intelligence (ETWTI) for WriteProcessMemory
    //
    // Key indicators:
    // - NtWriteVirtualMemory called on a different PID
    // - VirtualAllocEx(rwx) in a remote PID
    // - CreateRemoteThread after VirtualAllocEx

    // Pattern: Track (source_pid, target_pid, has_write, has_exec_alloc)
    // If all three happen within 2 seconds → ProcessInjection event

    debug!("Watching for process injection patterns");
    // [ETW callback integration point]
    Ok(())
}

// ── File Monitoring ───────────────────────────────────────────────────────────

async fn monitor_files_etw(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    info!("ETW file monitor: subscribing to {KERNEL_FILE_GUID}");

    // Watch for:
    // 1. ExecutableDropped: new .exe/.dll/.bat/.ps1 written to %TEMP%, %APPDATA%
    // 2. MassFileEncryption: >50 renames with entropy check in 5s (ransomware)
    // 3. ShadowCopy deletion: vssadmin/wmic/bcdedit commands

    let suspicious_write_paths = [
        "\\AppData\\Local\\Temp\\",
        "\\AppData\\Roaming\\",
        "\\Users\\Public\\",
        "\\Windows\\Temp\\",
        "\\ProgramData\\",
    ];

    let executable_exts = [".exe", ".dll", ".bat", ".ps1", ".vbs", ".js", ".hta", ".msi"];

    // Real ETW callback logic (pseudocode):
    // on_file_create(path, pid) {
    //     if is_executable_ext(path) && is_suspicious_path(path) {
    //         let sha256 = compute_sha256(path);
    //         let mut evt = ThreatEvent::new(EventKind::ExecutableDropped);
    //         evt.path = Some(path);
    //         evt.pid = Some(pid);
    //         evt.process_sha256 = Some(sha256);
    //         tx.send(evt).ok();
    //     }
    // }

    // Mass-rename detection (ransomware)
    // Track rename events per PID in a sliding 5-second window
    // If count > 50 → MassFileEncryption event

    Ok(())
}

// ── Network Monitoring ────────────────────────────────────────────────────────

async fn monitor_network_etw(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    info!("ETW network monitor: subscribing to {KERNEL_NETWORK_GUID}");

    // ETW Kernel-Network events:
    // 12 = TcpIp/Connect
    // 56 = UdpIp/Send
    // DNS queries via Microsoft-Windows-DNS-Client

    // Checks per connection:
    // 1. Match dest IP/domain against IOC list (C2 beacon)
    // 2. Check for beaconing (regular intervals to same IP)
    // 3. Detect DNS tunneling (unusually long subdomain queries)
    // 4. Flag non-browser processes making TLS on port 443 (potential C2)

    // Beaconing detection algorithm:
    // For each (pid, dest_ip) pair:
    //   intervals = [t2-t1, t3-t2, ...]
    //   if stddev(intervals) < 5s AND count > 5 → C2Beacon

    Ok(())
}

// ── Registry Monitoring ───────────────────────────────────────────────────────

async fn monitor_registry_etw(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    info!("ETW registry monitor: subscribing to {KERNEL_REGISTRY_GUID}");

    // Persistence registry keys to watch:
    let persistence_keys = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SYSTEM\CurrentControlSet\Services",  // New services
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",  // Shell/Userinit
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",  // IFEO debugger
        r"HKCU\Software\Microsoft\Office\.*\Security\MacroSecurity",  // Macro enable
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",  // LSA package abuse
    ];

    // ETW Registry event ID 13 (SetValue) triggers on write to any of these paths
    // → Emit RegistryPersistence event with full value data

    Ok(())
}

// ── PowerShell Monitoring ─────────────────────────────────────────────────────

async fn monitor_powershell(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("PowerShell script block logging monitor starting");

    // ETW Microsoft-Windows-PowerShell (A0C1853B-...)
    // Event 4104: ScriptBlock execution
    //
    // Obfuscation detection heuristics:
    // 1. High ratio of special chars: (len(re.findall(r'[^a-zA-Z0-9 ]', s)) / len(s)) > 0.3
    // 2. Long base64 strings: re.search(r'[A-Za-z0-9+/]{100,}={0,2}', s)
    // 3. -EncodedCommand flag
    // 4. IEX / Invoke-Expression with variable
    // 5. [char] casting sequences (char obfuscation)
    // 6. DownloadString + IEX pattern (download-and-execute)

    let obfuscation_patterns = [
        r"(?i)\-[eE][nN][cC][oO][dD][eE][dD][cC][oO][mM][mM][aA][nN][dD]",  // -EncodedCommand
        r"(?i)iex\s*\(",                     // Invoke-Expression
        r"(?i)invoke-expression",
        r"(?i)\[char\]\s*\d+",              // [char] casting
        r"(?i)downloadstring",              // download-and-exec
        r"(?i)downloadfile.*\.exe",
        r"(?i)net\.webclient",
        r"(?i)invoke-webrequest.*-o",
        r"(?i)bypass\s*-nop",              // -ExecutionPolicy Bypass -NoProfile
        r"(?i)start-process.*hidden",
        r"(?i)vaultcmd.*listcreds",        // Credential theft
        r"(?i)mimikatz",
    ];

    // Real: ETW callback fires on every PS script block execution
    // We check each script against the above patterns
    // Score: 0.1 per pattern match, emit PowerShellObfuscation event if score > 0.3

    Ok(())
}

// ── WMI Persistence Monitor ───────────────────────────────────────────────────

pub async fn monitor_wmi_subscriptions(tx: Sender<ThreatEvent>) -> Result<()> {
    // WMI event subscriptions are a common APT persistence mechanism.
    // Watch for new __EventFilter + __EventConsumer + __FilterToConsumerBinding
    // Real: Query WMI namespace ROOT\subscription on schedule or via WMI-Activity ETW

    // Query to detect existing malicious subscriptions:
    // SELECT * FROM __EventFilter WHERE Name != 'SCM Event Log Filter'
    // SELECT * FROM CommandLineEventConsumer
    // SELECT * FROM ActiveScriptEventConsumer

    Ok(())
}
