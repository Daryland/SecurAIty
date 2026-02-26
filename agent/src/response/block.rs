//! Process kill and firewall blocking — cross-platform.

use anyhow::Result;
use tracing::{info, warn};

/// Kill a process by PID.
pub async fn kill_process(pid: u32) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        kill_process_windows(pid).await
    }
    #[cfg(unix)]
    {
        kill_process_unix(pid).await
    }
}

#[cfg(target_os = "windows")]
async fn kill_process_windows(pid: u32) -> Result<()> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid)? };
    unsafe {
        TerminateProcess(handle, 1)?;
    }
    info!("Terminated PID {pid} (Windows)");
    Ok(())
}

#[cfg(unix)]
async fn kill_process_unix(pid: u32) -> Result<()> {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;

    kill(Pid::from_raw(pid as i32), Signal::SIGKILL)?;
    info!("Killed PID {pid} (Unix SIGKILL)");
    Ok(())
}

/// Add a firewall block rule for an IP/domain.
pub async fn add_firewall_block(dest: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        block_windows_firewall(dest).await
    }
    #[cfg(target_os = "linux")]
    {
        block_iptables(dest).await
    }
    #[cfg(target_os = "macos")]
    {
        block_pf(dest).await
    }
}

#[cfg(target_os = "windows")]
async fn block_windows_firewall(dest: &str) -> Result<()> {
    // Add outbound block rule via netsh (or Windows Firewall COM API)
    let output = tokio::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name=SecurAIty_Block_{}", sanitize(dest)),
            "dir=out",
            "action=block",
            &format!("remoteip={dest}"),
        ])
        .output()
        .await?;

    if !output.status.success() {
        anyhow::bail!("netsh failed: {}", String::from_utf8_lossy(&output.stderr));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn block_iptables(dest: &str) -> Result<()> {
    // Extract IP from dest (strip port)
    let ip = dest.split(':').next().unwrap_or(dest);

    // Try iptables first, fall back to nftables
    let result = tokio::process::Command::new("iptables")
        .args(["-I", "OUTPUT", "-d", ip, "-j", "DROP"])
        .output()
        .await;

    match result {
        Ok(out) if out.status.success() => {
            info!("iptables rule added: block {ip}");
        }
        _ => {
            // Try nftables
            tokio::process::Command::new("nft")
                .args([
                    "add",
                    "rule",
                    "inet",
                    "filter",
                    "output",
                    &format!("ip daddr {} drop", ip),
                ])
                .output()
                .await?;
            info!("nftables rule added: block {ip}");
        }
    }

    Ok(())
}

#[cfg(target_os = "macos")]
async fn block_pf(dest: &str) -> Result<()> {
    let ip = dest.split(':').next().unwrap_or(dest);

    // Append to SecurAIty anchor in /etc/pf.conf
    let rule = format!("block out quick from any to {ip}\n");
    let anchor_file = "/etc/pf.anchors/securaity";
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(anchor_file)?
        .write_all(rule.as_bytes())?;

    // Reload pf
    tokio::process::Command::new("pfctl")
        .args(["-f", "/etc/pf.conf"])
        .output()
        .await?;

    info!("pf rule added: block {ip}");
    Ok(())
}

fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric() || *c == '.' || *c == '_')
        .collect()
}

use std::io::Write;
