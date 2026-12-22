# SecurAIty — AI-Powered Endpoint Detection & Response

> "McAfee on steroids, built for the post-AI threat era."

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/Daryland/SecurAIty/actions/workflows/ci.yml/badge.svg)](https://github.com/Daryland/SecurAIty/actions/workflows/ci.yml)
[![Release](https://github.com/Daryland/SecurAIty/actions/workflows/release.yml/badge.svg)](https://github.com/Daryland/SecurAIty/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)]()
[![RAM](https://img.shields.io/badge/idle%20RAM-%3C2MB-green)]()
[![CPU](https://img.shields.io/badge/idle%20CPU-0%25-green)]()

---

## Build Status

| Platform | UI Build | Installer | Agent (daemon) |
| -------- | -------- | --------- | -------------- |
| **Windows 10/11 x64** | ✅ Compiles | ✅ `.exe` + `.msi` via NSIS/WiX | 🔧 Scaffolded — ETW hooks pending runtime |
| **macOS 12+ (Intel / ARM)** | 🔧 Architecture complete | 🔧 `.dmg` pending macOS build env | 🔧 ESF hooks pending notarisation |
| **Linux x64** | 🔧 Architecture complete | 🔧 `.deb` + `.AppImage` pending Linux build env | 🔧 eBPF hooks pending kernel headers |

> The desktop UI runs fully in **demo mode** when no agent daemon is present — live stats, alert feed, scan panel, and settings all work out of the box.

---

## Download

> **No release has been published yet.** Once a version tag is pushed (see [Release a New Version](#release-a-new-version) below), GitHub Actions will automatically build and publish installers for all platforms.

When v1.0.0 is released, installers will be available at [github.com/Daryland/SecurAIty/releases](https://github.com/Daryland/SecurAIty/releases):

| Platform | Installer |
| -------- | --------- |
| **Windows 10/11 (x64)** | `SecurAIty_*_x64-setup.exe` — NSIS installer (recommended) |
| **Windows 10/11 (x64)** | `SecurAIty_*_x64_en-US.msi` — MSI for enterprise/GPO |
| **macOS 12+ (Intel)** | `SecurAIty_*_x64.dmg` — Drag to Applications |
| **macOS 12+ (Apple Silicon)** | `SecurAIty_*_aarch64.dmg` — Drag to Applications |
| **Ubuntu / Debian (x64)** | `securaity_*_amd64.deb` — `sudo dpkg -i` |
| **Linux (x64)** | `securaity_*_amd64.AppImage` — Portable, no install needed |

> After installing, SecurAIty launches a **tray icon** and starts protecting immediately.
> Open the dashboard any time by clicking the tray icon → **Open Dashboard**.

---

## What You Get

- **System tray icon** — stays out of your way; shows a red badge when a threat is detected
- **Live dashboard** — real-time stats (threats blocked, RAM/CPU, event rate), recent alert feed
- **Threat alerts** — color-coded by severity (low / medium / high / critical) with one-click quarantine
- **Manual scanner** — quick, full, or custom path scan with progress bar and results
- **Quarantine vault** — encrypted vault; restore any quarantined file with one click
- **Auto-updates** — silent background updates via GitHub Releases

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
| Auto-update | **tauri-plugin-updater** via GitHub Releases | Signed update manifests |
| Packaging | **tauri-bundler** → .exe / .msi / .dmg / .deb / .AppImage | One installer, no runtime deps |
| CI/CD | **GitHub Actions** (ci.yml + release.yml) | Automated multi-platform builds on every tag |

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

## Build from Source

See [BUILD.md](BUILD.md) for full prerequisites and detailed steps. Quick summary:

```bash
# 1. Clone
git clone https://github.com/Daryland/SecurAIty.git
cd SecurAIty

# 2. Install frontend deps
cd ui && npm install

# 3a. Dev mode (hot reload, demo data)
npm run tauri:dev

# 3b. Build release installer
npm run tauri:build
# → ui/src-tauri/target/release/bundle/  (.exe / .dmg / .deb)
```

**Prerequisites:** Rust stable 1.75+, Node.js 20 LTS, platform build tools (see [BUILD.md](BUILD.md)).

---

## Release a New Version

Pushing a version tag triggers the GitHub Actions release pipeline, which builds all platform installers and publishes them to GitHub Releases automatically:

```bash
# Bump version in: Cargo.toml, ui/package.json, ui/src-tauri/tauri.conf.json
git add -A
git commit -m "chore: bump version to v0.2.0"
git tag v0.2.0
git push && git push --tags
```

GitHub Actions will:

1. Build `.exe` + `.msi` (Windows), `.dmg` x2 (macOS Intel + Apple Silicon), `.deb` + `.AppImage` (Linux)
2. Publish a GitHub Release with all artifacts attached
3. Update `latest.json` so existing installs auto-update silently

---

## Folder Structure

```text
SecurAIty/
├── Cargo.toml                    # Rust workspace
├── BUILD.md                      # Full build instructions
├── agent/                        # Core monitoring daemon (Rust)
│   ├── Cargo.toml
│   ├── build.rs
│   └── src/
│       ├── main.rs               # Daemon entry: init, signal handling, event loop
│       ├── config.rs             # Config loading (TOML) + Tier enum
│       ├── monitor/
│       │   ├── mod.rs            # ThreatEvent type, rate limiter, platform dispatch
│       │   ├── windows.rs        # ETW + WMI + Registry + PowerShell script logging
│       │   ├── linux.rs          # eBPF (aya) kprobes + fanotify + /proc fallback
│       │   └── macos.rs          # Endpoint Security Framework + Pegasus detection
│       ├── detection/
│       │   ├── mod.rs            # Detection coordinator + additive threat scoring
│       │   ├── ml.rs             # ONNX inference (graceful fallback if no model)
│       │   ├── rules.rs          # YARA rule compilation + scan
│       │   ├── heuristics.rs     # 9 behavioral heuristic groups
│       │   └── ioc.rs            # IOC DB (IPs, domains, hashes) + cloud update
│       ├── response/
│       │   ├── mod.rs            # Response action coordinator
│       │   ├── block.rs          # Process kill + firewall rules (netsh/iptables/pf)
│       │   ├── quarantine.rs     # AES-256-GCM encrypted file vault
│       │   └── rollback.rs       # VSS / APFS snapshots / Btrfs rollback
│       ├── notifier/
│       │   └── mod.rs            # Email / Slack / Discord / SIEM notifications
│       ├── db/
│       │   └── mod.rs            # SQLite WAL + AES-256-GCM encrypted event store
│       └── ipc/
│           └── mod.rs            # Unix socket / Windows named pipe IPC server
├── ui/                           # Tauri + React desktop app
│   ├── package.json              # npm scripts: dev / build / tauri:dev / tauri:build
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   ├── index.html
│   ├── src-tauri/
│   │   ├── Cargo.toml            # Tauri v2 + all plugins
│   │   ├── build.rs
│   │   ├── tauri.conf.json       # Bundle config (NSIS/WiX/DMG/deb, auto-updater)
│   │   └── src/
│   │       ├── main.rs           # Binary entry point — calls lib::run()
│   │       ├── lib.rs            # Tauri app builder: plugins, tray, update checker
│   │       ├── commands.rs       # All Tauri IPC commands (stats, alerts, scan, quarantine)
│   │       ├── agent.rs          # Agent integration: service IPC or sidecar + demo loop
│   │       └── tray.rs           # System tray menu + window toggle
│   └── src/
│       ├── App.tsx               # Root component, tab nav, real-time event listener
│       ├── index.css             # Tailwind base + dark theme
│       └── components/
│           ├── Dashboard.tsx     # Stats grid, status banner, recent threats
│           ├── AlertFeed.tsx     # Filterable alert list + detail panel + actions
│           ├── ScanPanel.tsx     # Scan controls + progress + quarantine vault UI
│           └── Settings.tsx      # Threshold sliders, monitor toggles, allowlist editor
├── ml-trainer/                   # Offline ML training pipeline (Python)
│   ├── requirements.txt
│   ├── train.py                  # LightGBM/XGBoost on EMBER 2018 dataset
│   ├── export_onnx.py            # Export trained model to ONNX
│   └── features.py               # Feature extraction (entropy, PE headers, etc.)
├── rules/                        # Detection rules
│   ├── yara/
│   │   ├── pegasus.yar           # Pegasus spyware IOCs (Citizen Lab)
│   │   ├── ransomware.yar        # WannaCry, REvil, LockBit, generic patterns
│   │   ├── rootkits.yar          # LD_PRELOAD, SSDT/IAT hooks, kernel modules
│   │   └── backdoors.yar         # Meterpreter, Cobalt Strike, web shells
│   └── sigma/
│       ├── process_injection.yml
│       ├── lateral_movement.yml
│       └── c2_comms.yml
├── models/                       # Pre-trained ONNX models (download separately)
│   ├── classifier_v1.onnx        # Primary malware classifier (<10MB)
│   └── anomaly_v1.onnx           # Behavioral anomaly detector
├── install/
│   ├── install.sh                # Linux/macOS standalone installer (non-Tauri)
│   └── install.ps1               # Windows PowerShell standalone installer
├── config/
│   └── default.toml              # Default agent configuration
├── .github/
│   └── workflows/
│       ├── ci.yml                # Rust check/clippy + frontend type-check on push/PR
│       └── release.yml           # Multi-platform Tauri builds triggered by v* tags
└── LICENSE                       # MIT
```

---

## Legal

MIT License. No warranties. Use at your own risk.
This software is designed for **defensive** security purposes only.
YARA rules sourced from community projects under their respective licenses.

---

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

## License

This project is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE).
