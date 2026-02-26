# Building SecurAIty from Source

## Prerequisites

### All platforms
- [Rust](https://rustup.rs/) stable (1.75+) - winget install Rustlang.Rustup
- [Node.js](https://nodejs.org/) 20 LTS
- [Git](https://git-scm.com/)

### Windows
```powershell
# Install WebView2 (already on Win11, needed for Win10)
winget install Microsoft.EdgeWebView2Runtime

# Install Visual Studio Build Tools (C++ workload)
winget install Microsoft.VisualStudio.2022.BuildTools

# Optional: YARA (for rule scanning)
choco install yara
```

### macOS
```bash
xcode-select --install
brew install yara
```

### Linux (Ubuntu/Debian)
```bash
sudo apt-get install -y \
  libgtk-3-dev libwebkit2gtk-4.1-dev \
  libappindicator3-dev librsvg2-dev \
  patchelf libssl-dev pkg-config libyara-dev
```

### Linux (Fedora/RHEL)
```bash
sudo dnf install -y \
  gtk3-devel webkit2gtk4.1-devel \
  openssl-devel yara-devel
```

---

## Build Steps

### 1. Clone
```bash
git clone https://github.com/Daryland/SecurAIty.git
cd SecurAIty
```

### 2. Install frontend dependencies
```bash
cd ui
npm install
```

### 3a. Run in development mode (hot reload)
```bash
# From the ui/ directory:
npm run tauri:dev
```
This opens the dashboard with live reload. The agent runs in embedded demo mode.

### 3b. Build release installer
```bash
# From the ui/ directory:
npm run tauri:build
```

Output files:
| Platform | Location |
|----------|----------|
| Windows NSIS installer | `ui/src-tauri/target/release/bundle/nsis/SecurAIty_*_x64-setup.exe` |
| Windows MSI | `ui/src-tauri/target/release/bundle/msi/SecurAIty_*_x64_en-US.msi` |
| macOS DMG | `ui/src-tauri/target/release/bundle/dmg/SecurAIty_*.dmg` |
| Linux .deb | `ui/src-tauri/target/release/bundle/deb/securaity_*.deb` |
| Linux AppImage | `ui/src-tauri/target/release/bundle/appimage/securaity_*.AppImage` |

### 4. Build the standalone agent (optional)
```bash
# From project root:
cargo build --release --package securaity-agent
# Binary: target/release/securaity-agent(.exe)
```

---

## Release a new version

```bash
# Bump version in:
#   ui/src-tauri/tauri.conf.json  → "version"
#   ui/package.json               → "version"
#   agent/Cargo.toml              → version (workspace inherits)
#   Cargo.toml                    → workspace version

git add -A
git commit -m "chore: bump version to v0.2.0"
git tag v0.2.0
git push && git push --tags
```

GitHub Actions will automatically:
1. Build `.exe` (Windows), `.dmg` (macOS x64 + arm64), `.deb` + `.AppImage` (Linux)
2. Create a GitHub Release with all artifacts attached
3. Publish the `latest.json` updater manifest so existing installs auto-update

---

## Project structure (key paths)
```
SecurAIty/
├── agent/              → Rust core daemon (cargo build here for standalone agent)
├── ui/
│   ├── src/            → React + TypeScript frontend
│   ├── src-tauri/      → Tauri Rust backend (Tauri commands, tray, sidecar)
│   └── package.json    → npm scripts: dev / build / tauri:build
├── rules/yara/         → YARA detection rules (bundled into installer)
├── models/             → ONNX ML models (download separately or train with ml-trainer/)
├── install/            → Standalone bash/PowerShell installers (non-Tauri)
└── .github/workflows/  → CI (ci.yml) + Release builds (release.yml)
```
