//! ML Inference Engine — ONNX Runtime via `ort` crate (v2 API)
//!
//! Model: RandomForest / XGBoost classifier trained on EMBER dataset
//! Input: feature vector (dimension detected from model metadata, default 256)
//! Output: malware probability [0.0, 1.0]
//! Inference time: <5ms on modern CPU, <2ms with AVX2
//! Model size: <10MB (quantized)

use anyhow::{Context, Result};
use ndarray::Array2;
use ort::{GraphOptimizationLevel, Session};
use std::path::Path;
use tracing::debug;

use crate::monitor::ThreatEvent;

pub struct MlEngine {
    session: Session,
    feature_dim: usize,
}

impl MlEngine {
    pub fn load(model_path: &Path) -> Result<Self> {
        let session = Session::builder()
            .context("Failed to create ONNX session builder")?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .context("Failed to set optimization level")?
            .with_intra_threads(1)
            .context("Failed to set intra-op threads")?
            .commit_from_file(model_path)
            .context("Failed to load ONNX model")?;

        // Try to read expected input dimension from model metadata; fall back to 256
        let feature_dim = session
            .inputs
            .first()
            .and_then(|inp| {
                if let ort::session::SessionInputValue::Owned(v) = &inp.input_type {
                    v.dimensions().get(1).copied().flatten().map(|d| d as usize)
                } else {
                    None
                }
            })
            .unwrap_or(256);

        Ok(Self {
            session,
            feature_dim,
        })
    }

    /// Extract features from event and run inference.
    /// Returns malware probability [0.0, 1.0].
    pub fn infer(&self, event: &ThreatEvent) -> Result<f32> {
        let features = self.extract_features(event);
        let input = Array2::from_shape_vec((1, self.feature_dim), features)?;

        let outputs = self
            .session
            .run(ort::inputs![input.view()].context("Failed to build inputs")?)
            .context("ONNX inference failed")?;

        let tensor = outputs[0]
            .try_extract_tensor::<f32>()
            .context("Failed to extract output tensor")?;

        // Output shape: [1, 2] binary (clean=0, malware=1) or [1, 1] probability
        let malware_prob = if tensor.shape().get(1).copied().unwrap_or(1) >= 2 {
            tensor[[0, 1]]
        } else {
            tensor[[0, 0]]
        };

        debug!("ML inference: score={:.4}", malware_prob);
        Ok(malware_prob)
    }

    fn extract_features(&self, event: &ThreatEvent) -> Vec<f32> {
        let mut features = vec![0.0f32; self.feature_dim];
        let mut idx = 0;

        // ── Feature group 1: Event kind (one-hot, 32 dims) ───────────────────
        let kind_idx = event_kind_to_index(&event.kind);
        if kind_idx < 32 {
            features[idx + kind_idx] = 1.0;
        }
        idx += 32;

        // ── Feature group 2: Process features (16 dims) ──────────────────────
        features[idx] = event.pid.is_some() as u8 as f32;
        if let Some(pid) = event.pid {
            features[idx + 1] = ((pid as f32).ln() / 17.0).clamp(0.0, 1.0);
        }
        features[idx + 2] = event.cmdline.is_some() as u8 as f32;
        if let Some(ref cmd) = event.cmdline {
            features[idx + 3] = (cmd.len() as f32 / 4096.0).clamp(0.0, 1.0);
            features[idx + 4] = shannon_entropy(cmd.as_bytes());
            let lower = cmd.to_lowercase();
            features[idx + 5] = lower.contains("-encodedcommand") as u8 as f32;
            features[idx + 6] = lower.contains("bypass") as u8 as f32;
            features[idx + 7] = lower.contains("downloadstring") as u8 as f32;
            features[idx + 8] = lower.contains("iex") as u8 as f32;
            features[idx + 9] = lower.contains("invoke-expression") as u8 as f32;
            features[idx + 10] = lower.contains("base64") as u8 as f32;
        }
        idx += 16;

        // ── Feature group 3: File/Path features (16 dims) ────────────────────
        if let Some(ref path) = event.path {
            let path_str = path.to_string_lossy().to_lowercase();
            features[idx] = path.exists() as u8 as f32;
            features[idx + 1] = shannon_entropy(path_str.as_bytes());
            features[idx + 2] = path_str.contains("\\temp\\") as u8 as f32;
            features[idx + 3] = path_str.contains("/tmp/") as u8 as f32;
            features[idx + 4] = path_str.contains("appdata") as u8 as f32;
            features[idx + 5] = path_str.contains("downloads") as u8 as f32;
            let exe_exts = [".exe", ".dll", ".bat", ".ps1", ".vbs", ".sh", ".elf", ".so"];
            features[idx + 6] = exe_exts.iter().any(|e| path_str.ends_with(e)) as u8 as f32;
            if let Some(name) = path.file_stem().and_then(|n| n.to_str()) {
                features[idx + 7] = shannon_entropy(name.as_bytes());
            }
        }
        idx += 16;

        // ── Feature group 4: Network features (8 dims) ───────────────────────
        if let Some(ref dest) = event.network_dest {
            features[idx] = 1.0;
            let is_ip = dest.chars().filter(|&c| c == '.').count() == 3
                && dest.split('.').all(|p| p.parse::<u8>().is_ok());
            features[idx + 1] = is_ip as u8 as f32;
            features[idx + 2] = dest.ends_with(":443") as u8 as f32;
            let unusual_ports = [":4444", ":1337", ":31337", ":8080", ":9090", ":6666"];
            features[idx + 3] = unusual_ports.iter().any(|p| dest.ends_with(p)) as u8 as f32;
            if let Some(domain) = dest.split(':').next() {
                features[idx + 4] = if domain.len() > 50 { 1.0 } else { 0.0 };
                features[idx + 5] = shannon_entropy(domain.as_bytes());
            }
        }
        idx += 8;

        // ── Feature group 5: Byte/entropy features (up to 64 dims) ──────────
        if let Some(ref bytes) = event.sample_bytes {
            let sample = &bytes[..bytes.len().min(512)];
            let mut hist = [0u32; 16];
            for &b in sample {
                hist[(b >> 4) as usize] += 1;
            }
            let total = sample.len() as f32;
            for (i, &count) in hist.iter().enumerate() {
                if idx + i < self.feature_dim {
                    features[idx + i] = count as f32 / total;
                }
            }
            idx += 16;
            if idx < self.feature_dim {
                features[idx] = shannon_entropy(sample);
            }
            idx += 1;
            if idx < self.feature_dim && sample.len() >= 2 {
                features[idx] = (sample[0] == 0x4D && sample[1] == 0x5A) as u8 as f32;
            }
            idx += 1;
            if idx < self.feature_dim && sample.len() >= 4 {
                features[idx] = (sample[0..4] == [0x7F, 0x45, 0x4C, 0x46]) as u8 as f32;
            }
        }

        let _ = idx; // suppress unused warning
        features
    }
}

/// Shannon entropy of byte slice, normalized to [0.0, 1.0]
fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f32;
    let entropy: f32 = freq
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum();
    entropy / 8.0
}

fn event_kind_to_index(kind: &crate::monitor::EventKind) -> usize {
    use crate::monitor::EventKind::*;
    match kind {
        ProcessCreate => 0,
        ProcessTerminate => 1,
        ProcessInjection => 2,
        ProcessHollowing => 3,
        PrivilegeEscalation => 4,
        ShellSpawn => 5,
        FileCreate => 6,
        FileModify => 7,
        FileDelete => 8,
        FileRename => 9,
        ExecutableDropped => 10,
        SuspiciousScript => 11,
        NetworkConnect => 12,
        DnsQuery => 13,
        C2Beacon => 14,
        UnusualEncryption => 15,
        RegistryCreate => 16,
        RegistryModify => 17,
        RegistryPersistence => 18,
        KernelModuleLoad => 19,
        DriverLoad => 20,
        HookInstall => 21,
        MemoryProtectionChange => 22,
        ReflectiveDllLoad => 23,
        MassFileEncryption => 24,
        ShadowCopyDeletion => 25,
        LdPreloadSet => 26,
        ProcHidingAttempt => 27,
        PowerShellObfuscation => 28,
        WmiPersistence => 29,
        YaraMatch { .. } => 30,
        SigmaMatch { .. } => 31,
    }
}
