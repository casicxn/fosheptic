# Fosheptic

Open-source, 100% local **Windows System Scanner, File Classifier, Security & System Integrity Suite, Storage & Repair Toolkit, and Live Diagnostics** — installed cleanly via Windows Setup (`Fosheptic-Setup-1.0.0.exe`).

- **Zero Telemetry & Default-Offline** — Zero accounts, zero analytics, zero background network calls (**0 B outbound** by default). Optional network actions are strictly user-initiated.
- **Clean Windows Installer & SHA-256 Verified Updater** — Downloads as a single `Fosheptic-Setup-1.0.0.exe` installer from GitHub Releases, installs self-contained runtime files into `C:\Program Files\Fosheptic\`, and supports an opt-in in-app updater verified against `SHA256SUMS.txt`.
- **Dark Metallic Studio (`EN / TR`)** — Opens directly into the full Dark Metallic Studio in English by default (with Turkish available via the header switcher), auto-loads the latest saved scan if available, and runs scans only on demand.
- **160+ Automated Unit Tests** — Core collectors, parsers, file classifiers, security/repair engines, CLI, and updater logic are backed by 160+ automated xUnit v3 unit tests.

## Features

### 1. System Forensics & 5-Tier File Classification
- **18 Built-In Local Collectors** — Inspects running processes & loaded modules, binary/DLL integrity, user-space executables, Prefetch, BAM/DAM, AppCompat/ShimCache, Amcache, SRUM, USN Journal, ShellBags, Recent/LNK targets, USB history & external drive activity, Windows Defender/security state, PowerShell history, autoruns, crash artifacts, and Windows Event logs.
- **5-Tier File Classification** — Separates every artifact into **Verified Windows OS**, **Trusted 3rd-Party**, **Unsigned / Unverified**, **System / Admin Tool**, and **Suspicious / Anomalous** — keeping verified Windows/Microsoft binaries out of false-positive alerts and 3rd-party lists, with click-to-expand details on every row.
- **PE Deep Profiler & File Inspector** — Drag-and-drop inspection computing SHA-256 & MD5, Authenticode trust, compiler/packer heuristics, maximum section entropy, `imphash`, imported DLL counts, disk tamper checks, offline reference matches, and optional browser-only VirusTotal lookup.
- **Offline USB VID/PID Decoder & Reference Guide** — Decodes USB hardware vendors and provides offline verification commands without touching the network.

### 2. Security & Virus Center
- **Windows Defender Integration (`MpCmdRun`)** — Triggers local Quick/Full/Custom Defender scans, checks protection status, and supports user-initiated signature updates via `MpCmdRun.exe`.
- **Persistence & Hijack Cleaner** — Audits and safely remediates IFEO debugger hijacks, WMI event subscriptions, suspicious Run/RunOnce entries, Winlogon/AppInit_DLLs, and scheduled persistence hooks with reversible JSON backups.
- **Offline IOC Scanner** — Matches local artifacts against built-in offline Indicators of Compromise (paths, hashes, command patterns) with zero cloud lookups.
- **Reversible Quarantine Vault** — Isolates flagged files into a local Quarantine Vault with metadata tracking so false positives can be restored cleanly at any time.

### 3. System Integrity & Remnants
- **System Integrity & Security Posture Auditor** — Checks Windows platform integrity prerequisites such as Secure Boot, TPM 2.0, HVCI / Core Isolation, VBS, Test-Signing / DSE state, and Windows Defender health.
- **Kernel Driver & BYOVD Auditor** — Audits loaded kernel drivers with signature verification, Windows-signed vs. unsigned badges, BYOVD (Bring Your Own Vulnerable Driver) risk warnings, normalized paths, and SHA-256 hashes.
- **BYOVD & Proxy DLL Remnant Cleaner** — Detects and safely removes leftover vulnerable driver artifacts and proxy DLL remnants (to the Windows Recycle Bin / Quarantine) without installing any kernel driver or injecting into any process.

### 4. Storage & System Repair
- **Disk & Duplicate Analyzer** — Maps large folders and identifies duplicate files locally by size and SHA-256 hash.
- **Shader Cache & Windows Update Cleaner** — Safely clears GPU shader caches (NVIDIA/AMD/DirectX) and stale Windows Update download caches.
- **SFC / DISM & Restore Points** — Guided 1-click System File Checker (`sfc /scannow`), DISM image health repair (`RestoreHealth`), and Windows System Restore Point creation.
- **Protected UWP/Appx & Scheduled Tasks Manager** — Inspects and manages non-critical UWP/Appx packages and scheduled tasks while guarding critical Windows system components against accidental removal.
- **Reversible Performance, Privacy & HOSTS Suite** — 1-click Power Plan switcher, Game Mode & HAGS toggles, RAM working-set trim, DNS cache flush, App-Aware Cache Cleaner, Orphaned App Leftover Scanner (Recycle Bin), Startup Manager, and HOSTS/Telemetry toggles backed up to `perf-backup.json` for 1-click restore.

### 5. Network, Game, BSOD & Hardware Diagnostics
- **Live Network Connection Mapper & DNS Benchmark** — Enumerates active TCP/UDP endpoints with PID, process name, and 5-tier classification badges, plus an optional user-initiated DNS latency benchmark.
- **Game & BSOD Crash Diagnostics** — Parses Windows minidumps/BSOD bugchecks and recent application crash events to surface offending drivers or modules.
- **Hardware Health, Memory & Process Diagnostics** — Auto-updating CPU & GPU temperatures, CPU/RAM/Disk usage, physical drive S.M.A.R.T. health/wear telemetry, on-demand Memory Anomaly Scanner (`private-rwx-region`, `unbacked-pe-header`), and Process Tree & File-Lock Finder.

### 6. Power-User Workflow, Baselines & Headless CLI
- **Golden Baseline & Scan Diff** — Save any trusted scan as your Golden Baseline and compare future scans against it to surface newly added/removed artifacts, new suspicious findings, and driver changes.
- **Local Allowlist** — Allowlist trusted files by SHA-256 or path directly from the UI (`%LocalAppData%\FOSHEPTIC\allowlist.json`).
- **Multi-Format & PII-Redacted Export** — Automatically stores up to 30 scans in `%LocalAppData%\FOSHEPTIC\scans\` and exports self-contained **HTML**, **Markdown (`.md`)**, **JSON**, and **PII-Redacted Support Bundles** (masking usernames, machine names, and user-profile paths).
- **Headless CLI Mode** — Automate scans, baseline diffs, and redacted exports directly from PowerShell or scheduled scripts:

```powershell
FOSHEPTIC.exe --help
FOSHEPTIC.exe --scan --export-json report.json --redact
FOSHEPTIC.exe --scan --diff-baseline --export-json diff-report.json
```

## Transparent Opt-In Network Policy

Fosheptic sends **0 B outbound by default** — no background telemetry, no analytics, and no automatic update checks on startup (`CheckUpdatesOnStartup` defaults to `false`). Only **3 strictly user-initiated features** make network requests when explicitly triggered:

| Feature | Default State | Trigger | Destination / Mechanism |
| :--- | :--- | :--- | :--- |
| **GitHub Releases In-App Updater** | **Off** (`CheckUpdatesOnStartup = false`) | User clicks **Check for Updates** (or enables opt-in check) | Strict HTTPS allowlist (`api.github.com`, `github.com`, `objects.githubusercontent.com`); verifies `SHA256SUMS.txt` before running installer |
| **DNS Latency Benchmark** | **Off** | User clicks **Run DNS Benchmark** | Sends DNS latency probes only to the benchmark resolver list |
| **Defender Signature Update** | **Off** | User clicks **Update Defender Signatures** | Invokes local Windows Defender (`MpCmdRun.exe -SignatureUpdate`) |

*(Clicking a VirusTotal link in the File Inspector opens the URL in your default web browser; Fosheptic itself never uploads files or hashes in the background.)*

See [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md) for full details.

## GDPR, KVKK & ePrivacy Compliance

- **Zero External Fonts or CDNs:** Uses 100% local/system typography — zero requests to external font servers (`fonts.googleapis.com` or CDNs) and zero third-party IP leaks.
- **Zero Cookies, Tracking, or Telemetry:** Zero cookies, zero `localStorage` tracking, zero analytics SDKs, and zero background telemetry.
- **100% Local Execution:** All scanning, classification, and diagnostics run locally on your machine; outbound network activity occurs only when you explicitly trigger one of the 3 user-initiated actions above (GitHub Releases SHA-256 updater, DNS latency benchmark, or Defender signature update).

## Install (GitHub Releases)

Download the latest Windows installer from the [Releases](https://github.com/casicxn/fosheptic/releases) page:

- `Fosheptic-Setup-1.0.0.exe` — Windows x64 installer (English & Turkish UI)
- `SHA256SUMS.txt` — SHA-256 checksum for verification

Verify the installer checksum in PowerShell:

```powershell
Get-FileHash .\Fosheptic-Setup-1.0.0.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

See [installer/SETUP_README.md](installer/SETUP_README.md) for installer behavior, SmartScreen notice, and clean uninstall details.

## Open-Source Principle

This repository contains **source code only** — zero precompiled `.exe`, `.dll`, or `.msi` binaries are committed to Git. You can either install the checksummed Setup from **GitHub Releases** (built automatically by GitHub Actions from this source) or compile the installer yourself locally.

## Build from Source

### Requirements

- Windows 10/11 (x64)
- [.NET 10 SDK](https://dotnet.microsoft.com/) (`10.0.100` or newer)
- [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`) — required only to build `Fosheptic-Setup-<version>.exe`

### Build & Run Tests

```powershell
dotnet restore Fosheptic.slnx
dotnet build Fosheptic.slnx -c Release --no-restore
dotnet run --project tests/Fosheptic.Scanner.Tests.csproj -c Release --no-build
```

### Build Windows Installer

```powershell
./scripts/Build-Release.ps1 -Version 1.0.0
```

Outputs:

- `artifacts/release/Fosheptic-Setup-1.0.0.exe`
- `artifacts/release/SHA256SUMS.txt`

## Project Structure

```text
scanner/        WPF desktop app, 18 collectors, 5-tier classifier, Security/Anti-Cheat/Repair/Diagnostics & CLI
shared/         Shared scan report & evidence wire models (JSON export/import)
tests/          160+ xUnit v3 unit tests for collectors, parsers, classification, security/repair tools, updater & CLI
installer/      Inno Setup 6 Windows installer definition (Fosheptic.iss) & SETUP_README.md
scripts/        Installer & release build script (Build-Release.ps1)
.github/        GitHub Actions CI and tag-triggered Release workflows
```

## Disclaimers & Safe Use

- **Non-Affiliation Notice:** Fosheptic is an independent, community open-source project. It is **not affiliated with, endorsed by, or associated with** Riot Games (Riot Vanguard), FACEIT, Epic Games (Easy Anti-Cheat / EAC), BattlEye Innovations, or Microsoft Corporation. All product names and trademarks belong to their respective owners.
- **No Kernel Driver / No Injection:** Fosheptic operates strictly in user mode using documented Windows APIs (`DllImportSearchPath.System32`), loads zero kernel drivers, and performs zero process injection or memory patching.
- **Authorized Local Use & No Warranty:** Provided `"AS IS"` without warranty of any kind under the [MIT License](LICENSE), strictly for authorized local diagnostics and maintenance on systems you own or have explicit permission to administer.
