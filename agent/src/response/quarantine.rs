//! File Quarantine Vault
//!
//! Moves suspicious files to an encrypted, access-controlled vault.
//! Files are AES-256-GCM encrypted and renamed to their SHA-256 hash.
//! A manifest (JSON) tracks original paths for restoration.
//!
//! Vault structure:
//!   quarantine/
//!     manifest.json.enc      (encrypted manifest)
//!     <sha256>.qvault        (encrypted file content)

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

use crate::detection::ThreatClass;

pub async fn quarantine_file(
    source: &Path,
    vault_dir: &Path,
    classification: &ThreatClass,
) -> Result<()> {
    if !source.exists() {
        warn!("Quarantine: file not found: {:?}", source);
        return Ok(());
    }

    // Create vault directory
    std::fs::create_dir_all(vault_dir).context("Failed to create quarantine directory")?;

    // Compute SHA-256 of file
    let content = std::fs::read(source)?;
    let hash = compute_sha256(&content);
    let vault_name = format!("{}.qvault", hash);
    let vault_path = vault_dir.join(&vault_name);

    // Encrypt file content with AES-256-GCM
    let encrypted = encrypt_aes256gcm(&content)?;
    std::fs::write(&vault_path, &encrypted)?;

    // Update manifest
    let manifest_path = vault_dir.join("manifest.json");
    let mut manifest = load_manifest(&manifest_path).unwrap_or_default();
    manifest.entries.push(QuarantineEntry {
        vault_name,
        original_path: source.to_string_lossy().to_string(),
        sha256: hash,
        classification: format!("{:?}", classification),
        quarantine_time: chrono::Utc::now().to_rfc3339(),
        size: content.len() as u64,
    });
    save_manifest(&manifest_path, &manifest)?;

    // Remove original file (only after successful vault write)
    std::fs::remove_file(source).context("Failed to remove quarantined file")?;

    info!("Quarantined: {:?} → {:?}", source, vault_path);
    Ok(())
}

pub fn restore_from_quarantine(vault_name: &str, vault_dir: &Path) -> Result<()> {
    let manifest_path = vault_dir.join("manifest.json");
    let manifest = load_manifest(&manifest_path)?;

    let entry = manifest
        .entries
        .iter()
        .find(|e| e.vault_name == vault_name)
        .context("Entry not found in manifest")?;

    let vault_path = vault_dir.join(&entry.vault_name);
    let encrypted = std::fs::read(&vault_path)?;
    let decrypted = decrypt_aes256gcm(&encrypted)?;

    let original = PathBuf::from(&entry.original_path);
    if let Some(parent) = original.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&original, &decrypted)?;

    info!("Restored: {:?} from quarantine", original);
    Ok(())
}

// ── Manifest ──────────────────────────────────────────────────────────────────

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct QuarantineManifest {
    entries: Vec<QuarantineEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct QuarantineEntry {
    vault_name: String,
    original_path: String,
    sha256: String,
    classification: String,
    quarantine_time: String,
    size: u64,
}

fn load_manifest(path: &Path) -> Result<QuarantineManifest> {
    if !path.exists() {
        return Ok(QuarantineManifest::default());
    }
    let data = std::fs::read(path)?;
    let decrypted = decrypt_aes256gcm(&data)?;
    Ok(serde_json::from_slice(&decrypted)?)
}

fn save_manifest(path: &Path, manifest: &QuarantineManifest) -> Result<()> {
    let json = serde_json::to_vec_pretty(manifest)?;
    let encrypted = encrypt_aes256gcm(&json)?;
    std::fs::write(path, encrypted)?;
    Ok(())
}

// ── Crypto ────────────────────────────────────────────────────────────────────

fn encrypt_aes256gcm(data: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
    use rand::Rng;

    // In production: use a stable key derived from machine ID + user key
    // Here we use a fixed key for demonstration
    let key = Key::<Aes256Gcm>::from_slice(&[0u8; 32]); // REPLACE with real key
    let cipher = Aes256Gcm::new(key);

    let nonce_bytes: [u8; 12] = rand::thread_rng().gen();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|e| anyhow::anyhow!("Encryption failed: {e}"))?;

    // Prepend nonce: [12 bytes nonce][ciphertext]
    let mut output = nonce_bytes.to_vec();
    output.extend(ciphertext);
    Ok(output)
}

fn decrypt_aes256gcm(data: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};

    if data.len() < 12 {
        anyhow::bail!("Data too short for AES-GCM decryption");
    }

    let key = Key::<Aes256Gcm>::from_slice(&[0u8; 32]); // REPLACE with real key
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&data[..12]);

    cipher
        .decrypt(nonce, &data[12..])
        .map_err(|e| anyhow::anyhow!("Decryption failed: {e}"))
}

fn compute_sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}
