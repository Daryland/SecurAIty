# SecurAIty — AI-Powered Endpoint Detection & Response

> "McAfee on steroids, built for the post-AI threat era."

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)]()
[![RAM](https://img.shields.io/badge/idle%20RAM-%3C2MB-green)]()
[![CPU](https://img.shields.io/badge/idle%20CPU-0%25-green)]()

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SecurAIty Agent (Rust)                       │
│                                                                     │
│  ┌──────────────────┐   ┌────────────────────┐   ┌───────────────┐ │
│  │  PLATFORM MONITOR│   │  DETECTION ENGINE  │   │RESPONSE ENGINE│ │
│  │                  │   │                    │   │               │ │
│  │ Windows: ETW/WMI │──▶│ ML Scorer (ONNX)   │──▶│ Kill Process  │ │
│  │ Linux:   eBPF    │   │ YARA/Sigma Rules   │   │ Firewall Block│ │
│  │ macOS:   ESF     │   │ Heuristic Scorer   │   │ Quarantine    │ │
│  │                  │   │ IOC Matcher        │   │ VSS Rollback  │ │
│  └──────────────────┘   └────────────────────┘   └───────────────┘ │
│           │                      │                       │          │
│           └──────────────────────┴───────────────────────┘          │
│                                  │                                   │
│                     ┌────────────▼────────────┐                     │
│                     │  EVENT BUS (tokio/mpsc)  │                     │
│                     └────────────┬────────────┘                     │
│                ┌─────────────────┼──────────────────┐               │
│                ▼                 ▼                  ▼               │
│         ┌──────────┐    ┌──────────────┐   ┌──────────────────┐    │
│         │  SQLite  │    │   NOTIFIER   │   │   IPC/Tauri      │    │
│         │  Logger  │    │ Email│Slack  │   │   Bridge         │    │
│         │ (enc AES)│    │ Discord│SIEM │   │                  │    │
│         └──────────┘    └──────────────┘   └──────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │      Tauri UI (React/TS)     │
                    │  Tray Icon │ Dashboard       │
                    │  Threat Map │ Alerts │ Scan  │
                    └─────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| Core Agent | **Rust** | Zero-cost abstractions, memory safety, <2MB binary overhead |
| Platform Hooks | **ETW** (Win), **eBPF/aya** (Linux), **ESF** (macOS) | Kernel-level, zero polling |
| ML Inference | **ONNX Runtime** (`ort` crate) | Cross-platform, <10MB model, <5ms inference |
| ML Training | **Python + scikit-learn/XGBoost** | Offline train on EMBER/VirusShare |
| Rules Engine | **YARA** (`yara` crate) + **Sigma** | Industry-standard, community rules |
| Database | **SQLite** (`rusqlite`) + AES-256 encryption | Local-first, <1MB overhead |
| IPC | **Tauri v2** commands + events | Secure, native OS integration |
| UI | **React 18 + TypeScript + TailwindCSS** | Component-based, fast renders |
| Notifications | **lettre** (email), **reqwest** (Slack/Discord webhooks) | Async, non-blocking |
| Auto-update | **tauri-plugin-updater** via HTTPS/GitHub Releases | Signed update manifests |
| Packaging | **tauri-bundler** → .exe/.dmg/.deb | Single binary, no runtime deps |

---

## Tiers

| Tier | Price | Features |
|------|-------|---------|
| **Free** | $0 | Core detection, local ML, YARA rules, tray UI, local encrypted logs |
| **Pro** | $9.99/mo | Cloud ML model updates, VPN killswitch, family sharing (5 devices), priority alerts |
| **Enterprise** | $99/user/mo | SIEM export (JSON/CEF/Syslog), REST API, custom YARA/Sigma rules, SSO, 24/7 support |

---

## Resource Targets

| State | RAM | CPU |
|-------|-----|-----|
| Idle daemon | <2 MB | 0% |
| Active monitoring | <15 MB | <0.5% |
| Full scan (burst, 60s) | <100 MB | <10% |
| ML inference (per event) | +3 MB | <5ms |

---

## Folder Structure

```
securaixty/
├── Cargo.toml                    # Rust workspace
├── agent/                        # Core monitoring daemon (Rust)
│   ├── Cargo.toml
│   ├── build.rs
│   └── src/
│       ├── main.rs               # Entry: daemon init, signal handling
│       ├── config.rs             # Config loading (TOML)
│       ├── monitor/
│       │   ├── mod.rs            # Platform dispatcher
│       │   ├── windows.rs        # ETW + WMI + Registry
│       │   ├── linux.rs          # eBPF (aya) + fanotify + /proc
│       │   └── macos.rs          # Endpoint Security Framework
│       ├── detection/
│       │   ├── mod.rs            # Detection coordinator + threat scoring
│       │   ├── ml.rs             # ONNX inference engine
│       │   ├── rules.rs          # YARA + Sigma rule engine
│       │   ├── heuristics.rs     # Behavioral heuristic scorer
│       │   └── ioc.rs            # IOC database (IPs, domains, hashes)
│       ├── response/
│       │   ├── mod.rs            # Response action coordinator
│       │   ├── block.rs          # Process kill + firewall rules
│       │   ├── quarantine.rs     # File quarantine vault
│       │   └── rollback.rs       # VSS/snapshot ransomware rollback
│       ├── notifier/
│       │   └── mod.rs            # Email/Slack/Discord/SIEM notifications
│       ├── db/
│       │   └── mod.rs            # SQLite encrypted event store
│       └── ipc/
│           └── mod.rs            # Tauri IPC bridge commands
├── ui/                           # Tauri + React frontend
│   ├── src-tauri/
│   │   ├── Cargo.toml
│   │   ├── tauri.conf.json
│   │   └── src/
│   │       └── main.rs           # Tauri app + command bridge
│   └── src/
│       ├── App.tsx               # Root component
│       ├── components/
│       │   ├── Dashboard.tsx     # Main threat dashboard
│       │   ├── ThreatMap.tsx     # Live threat visualization
│       │   ├── AlertFeed.tsx     # Real-time alert stream
│       │   ├── ScanPanel.tsx     # Manual scan controls
│       │   └── Settings.tsx      # Config UI
│       └── lib/
│           ├── tauri.ts          # Tauri API wrapper
│           └── types.ts          # Shared TypeScript types
├── ml-trainer/                   # Offline ML training (Python)
│   ├── requirements.txt
│   ├── train.py                  # Train on EMBER/VirusShare
│   ├── export_onnx.py            # Export to ONNX format
│   └── features.py               # Feature extraction
├── rules/                        # Detection rules
│   ├── yara/
│   │   ├── pegasus.yar           # Pegasus spyware IOCs
│   │   ├── ransomware.yar        # Ransomware families
│   │   ├── rootkits.yar          # Kernel rootkit patterns
│   │   ├── backdoors.yar         # Common backdoor signatures
│   │   └── coinminers.yar        # Cryptominer detection
│   └── sigma/
│       ├── process_injection.yml # Process hollowing/injection
│       ├── lateral_movement.yml  # Pass-the-hash, PSExec
│       └── c2_comms.yml          # C2 beaconing patterns
├── models/                       # Pre-trained ONNX models
│   ├── classifier_v1.onnx        # Primary malware classifier (<10MB)
│   └── anomaly_v1.onnx           # Behavioral anomaly detector
├── install/
│   ├── install.sh                # Linux/macOS one-liner installer
│   ├── install.ps1               # Windows PowerShell installer
│   └── uninstall.sh
├── config/
│   └── default.toml              # Default agent configuration
└── LICENSE                       # MIT
```

---

## Quick Install

**Linux/macOS:**
```bash
curl -fsSL https://securaixty.io/install.sh | bash
```

**Windows (PowerShell as Admin):**
```powershell
irm https://securaixty.io/install.ps1 | iex
```

**Manual build:**
```bash
git clone https://github.com/securaixty/securaixty
cd securaixty
cargo build --release --workspace
cd ui && npm install && npm run tauri build
```

---

## Legal

MIT License. No warranties. Use at your own risk.
This software is designed for **defensive** security purposes only.
YARA rules sourced from community projects under their respective licenses.
