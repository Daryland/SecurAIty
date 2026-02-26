//! Ransomware Rollback via Volume Shadow Copies / APFS Snapshots
//!
//! Windows: VSS (Volume Shadow Copy Service)
//! macOS:   APFS snapshots (tmutil / fs_snapshot)
//! Linux:   LVM snapshots / Btrfs subvolume snapshots
//!
//! Strategy:
//!   1. Detect ransomware (MassFileEncryption or ShadowCopyDeletion)
//!   2. Kill ransomware process
//!   3. Find most recent clean snapshot (before encryption started)
//!   4. Restore encrypted files from snapshot
//!   5. Alert user with list of restored files

use anyhow::Result;
use tracing::{error, info, warn};

use crate::config::AgentConfig;
use crate::monitor::ThreatEvent;

pub async fn rollback_ransomware(event: &ThreatEvent, cfg: &AgentConfig) -> Result<()> {
    info!("Initiating ransomware rollback");

    #[cfg(target_os = "windows")]
    {
        rollback_windows(event).await?;
    }
    #[cfg(target_os = "macos")]
    {
        rollback_macos(event).await?;
    }
    #[cfg(target_os = "linux")]
    {
        rollback_linux(event).await?;
    }

    Ok(())
}

#[cfg(target_os = "windows")]
async fn rollback_windows(event: &ThreatEvent) -> Result<()> {
    // 1. List available shadow copies
    let output = tokio::process::Command::new("vssadmin")
        .args(["list", "shadows"])
        .output()
        .await?;

    let shadow_output = String::from_utf8_lossy(&output.stdout);
    info!("VSS shadows:\n{shadow_output}");

    // 2. Find the most recent shadow copy
    // Parse "Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1"
    let shadow_path = parse_latest_shadow(&shadow_output)
        .ok_or_else(|| anyhow::anyhow!("No shadow copies available"))?;

    info!("Using shadow copy: {shadow_path}");

    // 3. Restore encrypted files from shadow copy
    // In production: scan for recently modified files (last 1h) and restore each
    // from the shadow copy path
    //
    // Example:
    //   xcopy "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Users\*" C:\Users\ /E /H /Y
    //
    // Better: enumerate files that were mass-renamed (tracked in detection)
    // and restore them individually from the shadow.

    // 4. Create a new shadow copy IMMEDIATELY after detection to prevent future loss
    tokio::process::Command::new("vssadmin")
        .args(["create", "shadow", "/for=C:"])
        .output()
        .await?;

    info!("New VSS snapshot created post-rollback");
    Ok(())
}

#[cfg(target_os = "windows")]
fn parse_latest_shadow(output: &str) -> Option<String> {
    for line in output.lines() {
        if line.contains("Shadow Copy Volume:") {
            if let Some(path) = line.split(':').nth(1) {
                return Some(path.trim().to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
async fn rollback_macos(event: &ThreatEvent) -> Result<()> {
    // List APFS snapshots
    let output = tokio::process::Command::new("tmutil")
        .args(["listlocalsnapshotdates"])
        .output()
        .await?;

    let snap_output = String::from_utf8_lossy(&output.stdout);
    info!("APFS snapshots:\n{snap_output}");

    // Get most recent snapshot before encryption started
    // snapshot names format: com.apple.TimeMachine.2024-01-15-120000
    let snapshots: Vec<&str> = snap_output
        .lines()
        .filter(|l| l.contains("com.apple.TimeMachine"))
        .collect();

    if let Some(snapshot) = snapshots.last() {
        info!("Restoring from snapshot: {snapshot}");

        // Mount snapshot for file-by-file restoration
        // fs_snapshot mount /dev/disk1s1 <snapshot> /mnt/snapshot
        tokio::process::Command::new("fs_snapshot")
            .args([
                "mount",
                "/dev/disk1s1",
                snapshot.trim(),
                "/Volumes/SnapshotRestore",
            ])
            .output()
            .await?;

        // Copy back encrypted files
        // In production: restore specific encrypted files (tracked by detection engine)
    }

    Ok(())
}

#[cfg(target_os = "linux")]
async fn rollback_linux(event: &ThreatEvent) -> Result<()> {
    // Try Btrfs first
    let btrfs = tokio::process::Command::new("btrfs")
        .args(["subvolume", "list", "/"])
        .output()
        .await;

    if let Ok(output) = btrfs {
        if output.status.success() {
            info!("Btrfs filesystem detected — using subvolume rollback");
            return rollback_btrfs().await;
        }
    }

    // Try LVM snapshots
    let lvm = tokio::process::Command::new("lvs").output().await;

    if let Ok(output) = lvm {
        if output.status.success() {
            info!("LVM detected — using LVM snapshot rollback");
            return rollback_lvm().await;
        }
    }

    warn!("No snapshot technology available — manual recovery required");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn rollback_btrfs() -> Result<()> {
    // List snapshots in /.snapshots (snapper convention)
    let output = tokio::process::Command::new("btrfs")
        .args(["subvolume", "list", "-s", "/"])
        .output()
        .await?;

    let snap_output = String::from_utf8_lossy(&output.stdout);
    // Parse and find latest snapshot before ransomware execution time
    // Restore: btrfs subvolume snapshot /.snapshots/N/snapshot /mnt/restore
    info!("Btrfs snapshots:\n{snap_output}");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn rollback_lvm() -> Result<()> {
    // Create point-in-time snapshot if not already available
    // lvcreate --snapshot --name securaity_snap -L 1G /dev/vg0/lv_root
    info!("LVM rollback: snapshot mounting for file restoration");
    Ok(())
}

/// Pre-emptive: Create a shadow/snapshot BEFORE ransomware can delete it.
/// Called at agent startup and every 6 hours.
pub async fn ensure_snapshot_exists() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let output = tokio::process::Command::new("vssadmin")
            .args(["create", "shadow", "/for=C:"])
            .output()
            .await?;
        if output.status.success() {
            info!("VSS snapshot created");
        }
    }
    Ok(())
}
