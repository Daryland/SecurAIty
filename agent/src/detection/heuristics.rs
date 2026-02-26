//! Behavioral Heuristics Scorer
//!
//! Purely rule-based scoring for behaviors that don't require ML.
//! Fast, deterministic, and explainable.
//!
//! Each heuristic contributes a delta to the score with an explanation.
//! Total is clamped to [0.0, 1.0] before returning.

use crate::monitor::{EventKind, ThreatEvent};

#[derive(Debug)]
pub struct HeuristicResult {
    pub score: f32,
    pub reasons: Vec<String>,
}

/// Score a ThreatEvent using behavioral heuristics.
/// Must complete in <1ms.
pub fn score(event: &ThreatEvent) -> HeuristicResult {
    let mut total: f32 = 0.0;
    let mut reasons = Vec::new();

    // ── HEURISTIC 1: Process injection sequence ───────────────────────────────
    if matches!(
        event.kind,
        EventKind::ProcessInjection | EventKind::ProcessHollowing
    ) {
        total += 0.40;
        reasons.push("Process injection/hollowing detected".into());
    }

    // ── HEURISTIC 2: Shell spawn from suspicious parent ───────────────────────
    if matches!(event.kind, EventKind::ShellSpawn) {
        if let Some(ref cmd) = event.cmdline {
            let lower = cmd.to_lowercase();
            // Web server spawning shell = likely RCE
            let web_parents = [
                "nginx", "apache", "iis", "tomcat", "php", "node", "python", "ruby",
            ];
            if web_parents.iter().any(|p| lower.contains(p)) {
                total += 0.35;
                reasons.push("Shell spawned from web server process (RCE indicator)".into());
            }
        }
    }

    // ── HEURISTIC 3: Suspicious command line patterns ─────────────────────────
    if let Some(ref cmd) = event.cmdline {
        let lower = cmd.to_lowercase();

        // PowerShell obfuscation
        let ps_flags = [
            (
                "-encodedcommand",
                0.25,
                "PowerShell -EncodedCommand (obfuscation)",
            ),
            ("-nop -w hidden", 0.20, "PowerShell hidden window (evasion)"),
            (
                "invoke-expression",
                0.15,
                "Invoke-Expression (dynamic execution)",
            ),
            ("downloadstring", 0.20, "DownloadString (download-execute)"),
            ("net.webclient", 0.15, "WebClient (network download)"),
            ("-bypass", 0.15, "ExecutionPolicy bypass"),
            (
                "convertto-securestring",
                0.10,
                "SecureString handling (credential theft)",
            ),
            ("mimikatz", 0.40, "Mimikatz string detected"),
            ("lsadump", 0.35, "LSA dump (credential theft)"),
            ("sekurlsa", 0.35, "Sekurlsa (Mimikatz module)"),
            ("wce.exe", 0.35, "Windows Credential Editor"),
            ("pwdump", 0.35, "PWDump (credential extraction)"),
        ];

        for (pattern, delta, reason) in &ps_flags {
            if lower.contains(pattern) {
                total += delta;
                reasons.push((*reason).to_string());
            }
        }

        // Living-off-the-land (LOL) binary abuse
        let lolbins = [
            (
                "certutil.exe -decode",
                0.25,
                "CertUtil decode (LOLBin payload extraction)",
            ),
            (
                "certutil.exe -urlcache",
                0.25,
                "CertUtil URL cache (file download)",
            ),
            ("mshta.exe http", 0.30, "MSHTA remote execution"),
            ("regsvr32.exe /s /n /u /i:http", 0.30, "Regsvr32 squiblydoo"),
            ("rundll32.exe javascript:", 0.30, "Rundll32 JS execution"),
            ("wmic process call create", 0.25, "WMIC process creation"),
            (
                "cmd.exe /c echo",
                0.10,
                "Cmd.exe echo (possible command execution)",
            ),
            (
                "bitsadmin /transfer",
                0.20,
                "BITSAdmin file transfer (LOLBin)",
            ),
        ];

        for (pattern, delta, reason) in &lolbins {
            if lower.contains(pattern) {
                total += delta;
                reasons.push((*reason).to_string());
            }
        }

        // Long random-looking arguments (shellcode/encoded payload)
        let arg_entropy = shannon_entropy(lower.as_bytes());
        if arg_entropy > 0.75 && cmd.len() > 200 {
            total += 0.15;
            reasons.push(format!(
                "High entropy command line ({:.2}) suggests encoding",
                arg_entropy
            ));
        }

        // Double extension (e.g., document.pdf.exe)
        if has_double_extension(cmd) {
            total += 0.20;
            reasons.push("Double extension detected (masquerading)".into());
        }
    }

    // ── HEURISTIC 4: Executable in suspicious location ────────────────────────
    if let Some(ref path) = event.path {
        let path_str = path.to_string_lossy().to_lowercase();

        let suspicious_paths = [
            ("\\temp\\", 0.10, "Executable in TEMP directory"),
            ("/tmp/", 0.10, "Executable in /tmp"),
            (
                "\\appdata\\roaming\\",
                0.10,
                "Executable in AppData\\Roaming",
            ),
            ("\\downloads\\", 0.10, "Executable in Downloads folder"),
            ("\\users\\public\\", 0.15, "Executable in Public folder"),
            ("/dev/shm/", 0.20, "Executable in /dev/shm (memory-backed)"),
            ("memfd:", 0.30, "Memfd (anonymous memory execution)"),
        ];

        for (pattern, delta, reason) in &suspicious_paths {
            if path_str.contains(pattern) {
                total += delta;
                reasons.push((*reason).to_string());
            }
        }

        // Check if file is executable but has document icon/extension
        let masq_exts = [".pdf.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".xlsx.exe"];
        if masq_exts.iter().any(|e| path_str.ends_with(e)) {
            total += 0.30;
            reasons.push("File masquerading as document (double extension)".into());
        }
    }

    // ── HEURISTIC 5: Ransomware patterns ─────────────────────────────────────
    if matches!(event.kind, EventKind::MassFileEncryption) {
        total += 0.45;
        reasons.push("Mass file encryption detected (ransomware behavior)".into());
    }
    if matches!(event.kind, EventKind::ShadowCopyDeletion) {
        total += 0.45;
        reasons.push("Shadow copy deletion (ransomware defense evasion)".into());
    }

    // ── HEURISTIC 6: Kernel tampering ────────────────────────────────────────
    if matches!(
        event.kind,
        EventKind::KernelModuleLoad | EventKind::HookInstall
    ) {
        total += 0.30;
        reasons.push("Kernel modification attempt".into());
    }
    if matches!(event.kind, EventKind::LdPreloadSet) {
        total += 0.35;
        reasons.push("LD_PRELOAD manipulation (rootkit technique)".into());
    }

    // ── HEURISTIC 7: Privilege escalation ────────────────────────────────────
    if matches!(event.kind, EventKind::PrivilegeEscalation) {
        total += 0.30;
        reasons.push("Privilege escalation detected".into());
    }

    // ── HEURISTIC 8: Memory anomalies ────────────────────────────────────────
    if matches!(event.kind, EventKind::MemoryProtectionChange) {
        total += 0.20;
        reasons.push("RWX memory protection change (shellcode indicator)".into());
    }
    if matches!(event.kind, EventKind::ReflectiveDllLoad) {
        total += 0.35;
        reasons.push("Reflective DLL load (fileless malware technique)".into());
    }

    // ── HEURISTIC 9: Network C2 indicators ───────────────────────────────────
    if matches!(event.kind, EventKind::C2Beacon) {
        total += 0.40;
        reasons.push("C2 beaconing pattern detected".into());
    }

    HeuristicResult {
        score: total.clamp(0.0, 1.0),
        reasons,
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f32;
    let e: f32 = freq
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum();
    e / 8.0
}

fn has_double_extension(path: &str) -> bool {
    let doc_exts = [
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".jpg", ".png", ".txt",
    ];
    let exe_exts = [".exe", ".com", ".bat", ".ps1", ".vbs", ".js", ".sh"];
    let lower = path.to_lowercase();
    for doc in &doc_exts {
        for exe in &exe_exts {
            if lower.contains(&format!("{}{}", doc, exe)) {
                return true;
            }
        }
    }
    false
}
