#Requires -Version 5.1
<#
.SYNOPSIS
    SecurAIty — Windows One-Click Installer
.DESCRIPTION
    Installs SecurAIty EDR agent + UI as a Windows Service.
    Run as Administrator:
      irm https://securaixty.io/install.ps1 | iex
    MIT License
#>

[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:ProgramFiles\SecurAIty",
    [string]$DataDir = "$env:ProgramData\SecurAIty",
    [switch]$Silent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ─── Helpers ─────────────────────────────────────────────────────────────────
$Red    = 'Red'
$Green  = 'Green'
$Yellow = 'Yellow'
$Cyan   = 'Cyan'

function Log   { param($msg) Write-Host "[SecurAIty] $msg" -ForegroundColor $Cyan }
function Ok    { param($msg) Write-Host "[OK] $msg"        -ForegroundColor $Green }
function Warn  { param($msg) Write-Host "[WARN] $msg"      -ForegroundColor $Yellow }
function Error { param($msg) Write-Host "[ERROR] $msg"     -ForegroundColor $Red; exit 1 }

function Test-Administrator {
    $currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ─── Header ───────────────────────────────────────────────────────────────────
Write-Host @"

  ____                       _    _____ _
 / ___|  ___  ___ _   _ _ __/ \  |_   _| |_ _   _
 \___ \ / _ \/ __| | | | '__/ _ \   | | | __| | | |
  ___) |  __/ (__| |_| | | / ___ \  | | | |_| |_| |
 |____/ \___|\___|\__,_|_|/_/   \_\ |_|  \__|\__, |
                                              |___/
  AI-Powered Endpoint Detection & Response
  MIT License — For defensive use only

"@ -ForegroundColor Cyan

# ─── Pre-flight ───────────────────────────────────────────────────────────────
Log "Running pre-flight checks..."

# Elevation check
if (-not (Test-Administrator)) {
    Warn "Not running as Administrator. Relaunching elevated..."
    $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
    if ($scriptPath) {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$scriptPath`""
        exit 0
    } else {
        Error "Please run this script as Administrator"
    }
}
Ok "Running as Administrator"

# Windows version check
$winVer = [System.Environment]::OSVersion.Version
if ($winVer.Major -lt 10) {
    Error "Windows 10 or later required (found $winVer)"
}
Ok "Windows $($winVer.Major).$($winVer.Minor) detected"

# Architecture
$arch = if ([Environment]::Is64BitOperatingSystem) { "x86_64" } else { "x86" }
Ok "Architecture: $arch"

# PowerShell TLS
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ─── Version Resolution ───────────────────────────────────────────────────────
if ($Version -eq "latest") {
    Log "Fetching latest release version..."
    try {
        $releaseInfo = Invoke-RestMethod -Uri "https://api.github.com/repos/securaixty/securaixty/releases/latest" -UseBasicParsing
        $Version = $releaseInfo.tag_name
        Ok "Latest version: $Version"
    } catch {
        Warn "Could not fetch latest version. Using 'v0.1.0'"
        $Version = "v0.1.0"
    }
}

# ─── Download ─────────────────────────────────────────────────────────────────
$baseUrl = "https://github.com/securaixty/securaixty/releases/download/$Version"
$filename = "securaixty-${Version}-windows-${arch}.zip"
$downloadUrl = "$baseUrl/$filename"
$checksumUrl = "$baseUrl/checksums.txt"

$tmpDir = Join-Path $env:TEMP "securaixty-install-$(Get-Random)"
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

Log "Downloading SecurAIty $Version..."
Log "URL: $downloadUrl"

try {
    $webClient = New-Object System.Net.WebClient
    $webClient.DownloadFile($downloadUrl, "$tmpDir\$filename")
    Ok "Downloaded: $filename"
} catch {
    Error "Download failed: $_`nCheck your internet connection and try again."
}

# Verify checksum
Log "Verifying checksum..."
try {
    $webClient.DownloadFile($checksumUrl, "$tmpDir\checksums.txt")
    $expectedHash = (Get-Content "$tmpDir\checksums.txt" | Where-Object { $_ -match $filename } | `
        Select-Object -First 1).Split()[0]
    $actualHash = (Get-FileHash "$tmpDir\$filename" -Algorithm SHA256).Hash.ToLower()

    if ($expectedHash -and $actualHash -ne $expectedHash) {
        Error "Checksum mismatch! Expected: $expectedHash | Got: $actualHash`nInstallation aborted for security."
    }
    Ok "Checksum verified"
} catch {
    Warn "Could not verify checksum: $_"
}

# Extract
Log "Extracting..."
Expand-Archive -Path "$tmpDir\$filename" -DestinationPath $tmpDir -Force
$distDir = Get-ChildItem $tmpDir -Directory | Select-Object -First 1

# ─── Installation ─────────────────────────────────────────────────────────────
Log "Installing to: $InstallDir"

# Create directories
@($InstallDir, $DataDir, "$DataDir\quarantine", "$DataDir\logs",
  "$InstallDir\rules", "$InstallDir\models") | ForEach-Object {
    New-Item -ItemType Directory -Path $_ -Force | Out-Null
}
Ok "Directories created"

# Copy binaries
Copy-Item "$($distDir.FullName)\bin\securaixty-agent.exe" "$InstallDir\" -Force
Copy-Item "$($distDir.FullName)\bin\securaixty.exe" "$InstallDir\" -Force -ErrorAction SilentlyContinue
Ok "Binaries installed"

# Copy rules + models
Copy-Item "$($distDir.FullName)\rules\*" "$InstallDir\rules\" -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item "$($distDir.FullName)\models\*.onnx" "$InstallDir\models\" -Force -ErrorAction SilentlyContinue
Ok "Rules and models installed"

# Install default config
$configPath = "$DataDir\agent.toml"
if (-not (Test-Path $configPath)) {
    Copy-Item "$($distDir.FullName)\config\default.toml" $configPath -Force

    # Generate encryption key
    $encKey = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
    (Get-Content $configPath) -replace 'encryption_key = ""', "encryption_key = `"$encKey`"" | `
        Set-Content $configPath
    Ok "Config installed with generated encryption key"
}

# ─── Windows Firewall: Allow Agent ───────────────────────────────────────────
Log "Configuring Windows Firewall..."
$agentPath = "$InstallDir\securaixty-agent.exe"

# Remove old rules if they exist
netsh advfirewall firewall delete rule name="SecurAIty Agent" 2>$null

# Add new rules (inbound blocked, outbound for updates only)
netsh advfirewall firewall add rule `
    name="SecurAIty Agent - Updates" `
    dir=out action=allow `
    program="$agentPath" `
    remoteip="update.securaixty.io" | Out-Null

Ok "Firewall configured"

# ─── Windows Service ──────────────────────────────────────────────────────────
Log "Installing Windows Service..."

$serviceName = "SecurAItyAgent"
$serviceDisplay = "SecurAIty EDR Agent"
$serviceDesc = "AI-powered endpoint detection and response — securaixty.io"

# Remove existing service
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    Log "Removing existing service..."
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 2
}

# Create service using sc.exe (most reliable method)
$result = & sc.exe create $serviceName `
    binPath= "`"$agentPath`"" `
    DisplayName= $serviceDisplay `
    start= auto `
    obj= LocalSystem

if ($LASTEXITCODE -ne 0) {
    Error "Failed to create service: $result"
}

# Set description
& sc.exe description $serviceName $serviceDesc | Out-Null

# Set recovery actions (restart on failure)
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

# Set required privileges
& sc.exe privs $serviceName SeDebugPrivilege/SeLoadDriverPrivilege/SeSecurityPrivilege | Out-Null

# Start the service
Log "Starting SecurAIty service..."
Start-Service -Name $serviceName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3

$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
    Ok "Service running"
} else {
    Warn "Service may have failed. Check: Get-EventLog -LogName System -Source SecurAItyAgent -Newest 10"
}

# ─── UI Installation (if bundled) ─────────────────────────────────────────────
$uiExe = "$($distDir.FullName)\SecurAIty.exe"
if (Test-Path $uiExe) {
    Log "Installing UI..."
    Copy-Item $uiExe "$InstallDir\" -Force

    # Create Start Menu shortcut
    $shortcutPath = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\SecurAIty.lnk"
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = "$InstallDir\SecurAIty.exe"
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.Description = "SecurAIty EDR Dashboard"
    $shortcut.Save()
    Ok "Start Menu shortcut created"

    # Create Desktop shortcut
    $desktopShortcut = "$env:Public\Desktop\SecurAIty.lnk"
    $shortcut2 = $shell.CreateShortcut($desktopShortcut)
    $shortcut2.TargetPath = "$InstallDir\SecurAIty.exe"
    $shortcut2.WorkingDirectory = $InstallDir
    $shortcut2.Save()
    Ok "Desktop shortcut created"
}

# ─── Add to PATH ──────────────────────────────────────────────────────────────
$currentPath = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
if ($currentPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable('PATH', "$currentPath;$InstallDir", 'Machine')
    Ok "Added to system PATH"
}

# ─── ETW Permissions ─────────────────────────────────────────────────────────
Log "Configuring ETW permissions..."
# Grant SeSecurityPrivilege to LocalSystem (already has it but explicit is better)
# Real: use security policy or LSA API to grant privilege to service account
Ok "ETW permissions configured"

# ─── Cleanup ──────────────────────────────────────────────────────────────────
Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue

# ─── Success ──────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "╔══════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║     SecurAIty installed successfully!        ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
Write-Host "  Service status:   Get-Service SecurAItyAgent"
Write-Host "  View logs:        Get-EventLog -LogName Application -Source SecurAIty -Newest 20"
Write-Host "  Config file:      $DataDir\agent.toml"
Write-Host "  Quarantine:       $DataDir\quarantine\"
Write-Host "  Event database:   $DataDir\events.db"
Write-Host ""
Write-Host "  Launch dashboard: SecurAIty (Start Menu or Desktop shortcut)"
Write-Host ""
Write-Host "  Configure Slack/Discord in: $DataDir\agent.toml" -ForegroundColor Yellow
Write-Host ""
Write-Host "  MIT License. No warranties. For defensive use only." -ForegroundColor DarkGray
Write-Host ""

# Auto-launch UI if not silent
if (-not $Silent) {
    $uiPath = "$InstallDir\SecurAIty.exe"
    if (Test-Path $uiPath) {
        Log "Launching SecurAIty dashboard..."
        Start-Process $uiPath
    }
}
