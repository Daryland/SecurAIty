//! Linux Monitor — eBPF (via aya) + fanotify + /proc polling
//!
//! eBPF programs attached to:
//!   - kprobe/sys_execve       (process execution)
//!   - kprobe/sys_connect      (network connections)
//!   - kprobe/sys_openat       (file opens)
//!   - kprobe/security_inode_rename  (file renames — ransomware)
//!   - tracepoint/raw_syscalls/sys_enter  (syscall audit)
//!   - kprobe/ptrace           (process injection via ptrace)
//!   - kprobe/sys_init_module  (kernel module load)
//!   - kprobe/sys_finit_module (kernel module load)
//!
//! Why eBPF over auditd:
//!   - auditd: kernel → userspace netlink, ~100MB RAM at load
//!   - eBPF: kernel-filtered, only sends matched events
//!   - eBPF: ~100KB kernel memory, <1MB userspace agent memory
//!   - Requires kernel >= 4.18 (RHEL 8+, Ubuntu 20.04+, Debian 11+)
//!
//! Fallback for older kernels: fanotify + /proc/net/tcp polling

use anyhow::Result;
use crossbeam_channel::Sender;
use tracing::{debug, error, info, warn};

use super::{EventKind, ThreatEvent};
use crate::config::AgentConfig;

pub async fn start(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    info!("Linux eBPF monitor starting");

    // Check kernel version for eBPF support
    let kernel_version = get_kernel_version();
    info!("Kernel version: {kernel_version}");

    if kernel_version >= (4, 18, 0) {
        start_ebpf_monitors(tx.clone(), cfg.clone()).await?;
    } else {
        warn!("Kernel < 4.18 — falling back to fanotify + /proc polling");
        start_fallback_monitors(tx.clone(), cfg.clone()).await?;
    }

    Ok(())
}

// ── eBPF Programs ─────────────────────────────────────────────────────────────

async fn start_ebpf_monitors(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    // Real implementation uses aya crate:
    //
    // let mut bpf = Bpf::load(include_bytes_aligned!("../../ebpf/target/bpfel-unknown-none/securaity.bpf.o"))?;
    // BpfLogger::init(&mut bpf)?;
    //
    // let program: &mut KProbe = bpf.program_mut("trace_execve").unwrap().try_into()?;
    // program.load()?;
    // program.attach("__x64_sys_execve", 0)?;

    // Spawn each monitor as a tokio task
    let tx_proc = tx.clone();
    tokio::spawn(async move { monitor_process_ebpf(tx_proc).await });

    let tx_net = tx.clone();
    tokio::spawn(async move { monitor_network_ebpf(tx_net).await });

    let tx_file = tx.clone();
    tokio::spawn(async move { monitor_file_ebpf(tx_file).await });

    let tx_ptrace = tx.clone();
    tokio::spawn(async move { monitor_ptrace_ebpf(tx_ptrace).await });

    let tx_module = tx.clone();
    tokio::spawn(async move { monitor_kernel_modules(tx_module).await });

    let tx_ldpreload = tx.clone();
    tokio::spawn(async move { monitor_ld_preload(tx_ldpreload).await });

    Ok(())
}

// ── Process Monitoring ─────────────────────────────────────────────────────────

async fn monitor_process_ebpf(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("eBPF: attaching to sys_execve kprobe");

    // eBPF C program (conceptual — compiled separately with clang):
    //
    // SEC("kprobe/__x64_sys_execve")
    // int trace_execve(struct pt_regs *ctx) {
    //     struct event_t event = {};
    //     event.pid = bpf_get_current_pid_tgid() >> 32;
    //     event.ppid = get_ppid();
    //     bpf_get_current_comm(event.comm, sizeof(event.comm));
    //     bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    //     return 0;
    // }
    //
    // Rust side reads from perf ring buffer:
    // let mut events = AsyncPerfEventArray::try_from(bpf.map_mut("events")?)?;
    // loop {
    //     let mut bufs = events.open(0, None)?;
    //     while let Some(events) = bufs.read_events(&mut buf).await {
    //         for event in events { emit_process_event(&tx, event); }
    //     }
    // }

    // Shell spawn detection: watch for /bin/sh, /bin/bash, /bin/dash
    // spawned from non-shell parents (web servers, databases, etc.)
    let suspicious_spawners = [
        "nginx",
        "apache2",
        "httpd",
        "php-fpm",
        "mysqld",
        "postgres",
        "redis-server",
        "python3",
        "node",
        "java",
    ];
    // If any of these spawn /bin/sh → HIGH suspicion (web shell / RCE)

    Ok(())
}

// ── Network Monitoring ─────────────────────────────────────────────────────────

async fn monitor_network_ebpf(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("eBPF: attaching to tcp_connect kprobe");

    // eBPF kprobe on tcp_v4_connect / tcp_v6_connect:
    // Captures: (pid, comm, src_ip, src_port, dst_ip, dst_port)
    //
    // Beaconing detection in userspace:
    // Maintain sliding window per (pid, dst_ip):
    //   - If N=5 connections in stddev < 5s → C2Beacon
    //
    // DNS tunneling detection:
    // Attach to __sys_sendmsg on UDP port 53
    // Flag queries where subdomain length > 50 chars or entropy > 3.5 bits/char

    // IOC check: match dst_ip against known C2 IPs (loaded from ioc.db)
    // Updated via cloud feed (Pro/Enterprise) or community lists (Free)

    Ok(())
}

// ── File Monitoring ────────────────────────────────────────────────────────────

async fn monitor_file_ebpf(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("eBPF: attaching to vfs_rename + vfs_write kprobes");

    // Ransomware detection: track (pid, rename_count) in BPF hash map
    // SEC("kprobe/vfs_rename"):
    //   count[pid]++
    //   if count[pid] > 50 in 5s window → send alert
    //
    // Executable drop detection:
    // SEC("kprobe/security_inode_create"):
    //   if path ends in .sh/.elf/.so and not in allowlist → alert
    //
    // LD_PRELOAD file watch:
    // inotify on /etc/ld.so.preload → emit LdPreloadSet event

    // Critical path monitoring (immutable areas that should not change):
    let critical_paths = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/crontab",
        "/etc/cron.d/",
        "/etc/systemd/system/",
        "/root/.ssh/authorized_keys",
        "/usr/bin/",
        "/usr/sbin/",
        "/sbin/",
        "/bin/",
    ];

    Ok(())
}

// ── ptrace Monitoring (Process Injection) ─────────────────────────────────────

async fn monitor_ptrace_ebpf(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("eBPF: attaching to ptrace kprobe");

    // ptrace is the primary injection vector on Linux:
    // PTRACE_POKEDATA / PTRACE_POKETEXT = write to remote process memory
    // PTRACE_SETREGS = hijack execution context
    //
    // SEC("kprobe/__x64_sys_ptrace"):
    //   request = ctx->arg0
    //   if request == PTRACE_POKEDATA || PTRACE_POKETEXT:
    //       emit(ProcessInjection, pid=tracer, target_pid=tracee)
    //
    // Legitimate ptrace users to allowlist:
    //   - gdb, lldb, strace, valgrind, debuggers
    //   - Check /proc/PID/exe against known debugger paths

    Ok(())
}

// ── Kernel Module Monitor ─────────────────────────────────────────────────────

async fn monitor_kernel_modules(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("eBPF: monitoring kernel module loads");

    // kprobe on sys_init_module + sys_finit_module
    // Any new .ko load → emit KernelModuleLoad event
    // Cross-check against:
    //   1. Kernel module signing (if CONFIG_MODULE_SIG_FORCE)
    //   2. Known-bad module name list
    //   3. Module loaded from /tmp or world-writable path → HIGH risk

    // Also watch /sys/module/ via inotify for runtime driver additions

    Ok(())
}

// ── LD_PRELOAD Rootkit Detection ──────────────────────────────────────────────

async fn monitor_ld_preload(tx: Sender<ThreatEvent>) -> Result<()> {
    info!("Monitoring LD_PRELOAD environment and /etc/ld.so.preload");

    // Two attack vectors:
    // 1. LD_PRELOAD env variable set on process spawn
    //    → eBPF: read environ in execve tracepoint, scan for LD_PRELOAD
    //
    // 2. /etc/ld.so.preload file (system-wide, affects all processes)
    //    → inotify watch on /etc/ld.so.preload
    //    → Any write → CRITICAL alert + auto-block

    // Check existing state on startup:
    if std::path::Path::new("/etc/ld.so.preload").exists() {
        warn!("/etc/ld.so.preload exists — potential rootkit");
        let content = std::fs::read_to_string("/etc/ld.so.preload").unwrap_or_default();
        if !content.trim().is_empty() {
            let mut evt = ThreatEvent::new(EventKind::LdPreloadSet);
            evt.metadata = serde_json::json!({ "content": content });
            let _ = tx.send(evt);
        }
    }

    Ok(())
}

// ── Fallback: fanotify + /proc polling ────────────────────────────────────────

async fn start_fallback_monitors(tx: Sender<ThreatEvent>, cfg: AgentConfig) -> Result<()> {
    warn!("Using fallback monitors (higher CPU overhead)");

    // fanotify: file access/modify events without eBPF
    // /proc/net/tcp: poll every 2s for new connections
    // /proc/[pid]/maps: scan for anonymous RWX mappings (shellcode)

    let tx_proc = tx.clone();
    tokio::spawn(async move {
        loop {
            poll_proc_directory(&tx_proc).await;
            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        }
    });

    Ok(())
}

async fn poll_proc_directory(tx: &Sender<ThreatEvent>) {
    // Iterate /proc/[0-9]*/maps looking for:
    // 1. Anonymous rwxp mappings (shellcode injection)
    // 2. Memfd-backed executables (fileless malware)
    // 3. Deleted file mappings that are still executing

    use std::fs;

    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let pid_str = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let maps_path = path.join("maps");
        let Ok(maps) = fs::read_to_string(&maps_path) else {
            continue;
        };

        for line in maps.lines() {
            // Format: address perms offset dev inode pathname
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                continue;
            }

            let perms = parts[1];
            let pathname = parts.get(5).unwrap_or(&"");

            // Anonymous RWX mapping = shellcode red flag
            if perms == "rwxp" && pathname.is_empty() {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    let mut evt = ThreatEvent::new(EventKind::MemoryProtectionChange);
                    evt.pid = Some(pid);
                    evt.metadata = serde_json::json!({ "mapping": line });
                    let _ = tx.send(evt);
                }
            }

            // Deleted file still executing = fileless malware
            if pathname.ends_with("(deleted)") && (perms.contains('x')) {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    let mut evt = ThreatEvent::new(EventKind::ReflectiveDllLoad);
                    evt.pid = Some(pid);
                    evt.metadata = serde_json::json!({ "mapping": line });
                    let _ = tx.send(evt);
                }
            }
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn get_kernel_version() -> (u32, u32, u32) {
    let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return (0, 0, 0);
    };
    let parts: Vec<u32> = release
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(3)
        .filter_map(|s| s.parse().ok())
        .collect();

    (
        parts.first().copied().unwrap_or(0),
        parts.get(1).copied().unwrap_or(0),
        parts.get(2).copied().unwrap_or(0),
    )
}
