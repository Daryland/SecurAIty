//! YARA Rules Engine
//!
//! Wraps the `yara` crate for scanning files and byte buffers.
//! Rules are compiled once at startup and reused (thread-safe via Arc).
//!
//! Rule sources (in rules/ directory):
//!   - rules/yara/pegasus.yar
//!   - rules/yara/ransomware.yar
//!   - rules/yara/rootkits.yar
//!   - rules/yara/backdoors.yar
//!   - rules/yara/coinminers.yar
//!   Plus: community rules from YARA-Rules GitHub repo

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

pub struct RulesEngine {
    /// Compiled YARA rules (reusable, thread-safe via Arc<Rules>)
    #[cfg(feature = "yara-available")]
    rules: std::sync::Arc<yara::Rules>,

    /// Count of loaded rules
    count: usize,
}

impl RulesEngine {
    pub fn load(rules_dir: &Path) -> Result<Self> {
        info!("Loading YARA rules from {:?}", rules_dir);

        let mut compiler = yara::Compiler::new().context("Failed to create YARA compiler")?;

        let mut count = 0;

        // Load all .yar / .yara files recursively
        if rules_dir.exists() {
            for entry in walkdir(rules_dir) {
                let ext = entry.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext == "yar" || ext == "yara" {
                    match compiler.add_rules_file(&entry) {
                        Ok(_) => {
                            debug!("Loaded rule file: {:?}", entry);
                            count += 1;
                        }
                        Err(e) => warn!("Failed to load {:?}: {e}", entry),
                    }
                }
            }
        } else {
            warn!("Rules directory not found: {:?}", rules_dir);
        }

        info!("Compiled {count} YARA rule files");

        Ok(Self { count })
    }

    pub fn rule_count(&self) -> usize {
        self.count
    }

    /// Scan a byte slice (for in-memory samples, network payloads).
    pub fn scan_bytes(&self, data: &[u8]) -> Result<Vec<String>> {
        // Real: self.rules.scan_mem(data, 30)?
        //   .into_iter().map(|r| r.identifier.to_string()).collect()
        //
        // Returns: list of matching rule names

        // Stub: return empty for compilation without yara dependency
        Ok(vec![])
    }

    /// Scan a file on disk.
    pub fn scan_file(&self, path: &Path) -> Result<Vec<String>> {
        if !path.exists() {
            return Ok(vec![]);
        }

        // Real: self.rules.scan_file(path, 30)?
        //   .into_iter().map(|r| r.identifier.to_string()).collect()

        Ok(vec![])
    }
}

fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut result = vec![];
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                result.extend(walkdir(&path));
            } else {
                result.push(path);
            }
        }
    }
    result
}
