# Fosheptic

Open-source, 100% local **Windows System Scanner, File Classifier, Live Diagnostics & Performance Suite** — installed cleanly via Windows Setup (`Fosheptic-Setup-<version>.exe`).

- **100% Local-Only & Open Source** — Zero accounts, zero telemetry, zero remote servers, zero background network calls.
- **Clean Windows Installer** — Downloads as a single `Fosheptic-Setup-<version>.exe` installer from GitHub Releases; installs runtime files into `C:\Program Files\Fosheptic\`, creates a clean Desktop shortcut, and uninstalls cleanly via Windows Settings.
- **Dark Metallic Studio (`EN / TR`)** — Opens directly into the full Dark Metallic Studio in English by default (with Turkish available via the header switcher), auto-loads the latest saved scan if available, and runs scans only on demand.

## Features

### 1. System Forensics & 5-Tier File Classification
- **18 Built-In Windows Telemetry Collectors** — Inspects running processes & loaded modules, binary/DLL integrity, user-space executables, Prefetch, BAM/DAM, AppCompat/ShimCache, Amcache, SRUM, USN Journal, ShellBags, Recent/LNK targets, USB history & external drive activity, Windows Defender/security state, PowerShell history, autoruns, crash artifacts, and Windows Event logs.
- **5-Tier File Classification** — Separates every artifact into **Verified Windows OS**, **Trusted 3rd-Party**, **Unsigned / Unverified**, **System / Admin Tool**, and **Suspicious / Anomalous** — keeping verified Windows/Microsoft binaries out of false-positive alerts and 3rd-party lists, with click-to-expand details on every row.
- **PE Deep Profiler** — Inspects portable executables for compiler/packer heuristics, maximum section entropy, import hash (`imphash`), imported DLL counts, and risky import flags inside both the File Inspector and Evidence Detail Drawer.
- **Drag-and-Drop File Inspector** — Computes SHA-256 & MD5, Authenticode signature trust, PE deep profile, disk tamper checks, offline reference matches, and one-click VirusTotal browser lookup.
- **Offline USB VID/PID Decoder & Reference Guide** — Decodes USB hardware vendors and provides offline verification commands without touching the network.

### 2. Live Diagnostics & Hardware Health
- **Live Network Connection Mapper** — Enumerates active TCP/UDP endpoints with protocol, local/remote `IP:Port`, state, PID, process name, and 5-tier classification badges.
- **Kernel Driver & BYOVD Auditor** — Audits loaded kernel drivers with signature verification, Windows-signed vs. unsigned badges, BYOVD risk warnings, normalized paths, and SHA-256 hashes.
- **On-Demand Memory Anomaly Scanner** — Scans running processes for `private-rwx-region` and `unbacked-pe-header` anomalies with expandable inspection details.
- **Process Tree & File-Lock Finder** — Displays parent-child process hierarchy and identifies which running processes currently hold a lock on any selected file path.
- **Live System Health & S.M.A.R.T. Disk Telemetry** — Auto-updating CPU & GPU temperatures, CPU/RAM/Disk usage, Security Posture (Secure Boot, TPM 2.0, HVCI, Defender), and physical drive S.M.A.R.T. health status, temperature, and wear indicators.

### 3. Safe Reversible Performance & Maintenance
- **Performance Center (1-Click Reversible)** — Safe Windows & GPU shader cache cleaner, Power Plan switcher, Game Mode & HAGS toggles, RAM working-set trim, DNS cache flush, and 1-click restore from `perf-backup.json` (with inline descriptions for every option).
- **App-Aware Cache Cleaner** — Previews and cleans per-application cache folders (cache files only; never touches cookies, sessions, or saved passwords).
- **Orphaned App Leftover Scanner** — Detects leftover folders from uninstalled apps with safe confirmation-gated removal to the Windows Recycle Bin.
- **Reversible Privacy, Service & HOSTS Manager** — Safe toggles for Windows Telemetry, Advertising ID, and DiagTrack (backed up to `perf-backup.json` for 1-click revert), plus a built-in HOSTS viewer/editor with automatic timestamped backups.
- **Startup Manager** — Enumerates `HKCU`/`HKLM` Run entries with signature badges and non-destructive `StartupApproved` enable/disable toggles.

### 4. Power-User Workflow, Baselines & Headless CLI
- **Golden Baseline & Scan Diff** — Save any trusted scan as your Golden Baseline and compare future scans against it to surface newly added/removed artifacts, new suspicious findings, and driver changes.
- **Local Allowlist** — Allowlist trusted files by SHA-256 or path directly from the UI (`%LocalAppData%\FOSHEPTIC\allowlist.json`) and manage rules in one place.
- **Multi-Format & PII-Redacted Export** — Automatically stores up to 30 scans in `%LocalAppData%\FOSHEPTIC\scans\` and exports self-contained **HTML**, **Markdown (`.md`)**, **JSON**, and **PII-Redacted Support Bundles** (masking usernames, machine names, and user-profile paths).
- **Headless CLI Mode** — Automate scans, baseline diffs, and redacted exports directly from PowerShell or scheduled scripts:

```powershell
FOSHEPTIC.exe --help
FOSHEPTIC.exe --scan --export-json report.json --redact
FOSHEPTIC.exe --scan --diff-baseline --export-json diff-report.json
```

## Install (GitHub Releases)

Download the latest Windows installer from the **Releases** page:

- `Fosheptic-Setup-<version>.exe` — Windows x64 installer (English & Turkish UI)
- `SHA256SUMS.txt` — SHA-256 checksum for verification

What the installer does:

1. Installs application and self-contained runtime files into `C:\Program Files\Fosheptic\`.
2. Creates a clean **Fosheptic** shortcut on your Desktop (and Start Menu entry).
3. Registers a standard Windows uninstaller (`Settings -> Apps -> Installed apps -> Fosheptic`) that cleanly removes `C:\Program Files\Fosheptic\` and shortcuts while leaving your saved scan history in `%LocalAppData%\FOSHEPTIC\` untouched unless you delete it manually.

Verify the installer checksum in PowerShell:

```powershell
Get-FileHash .\Fosheptic-Setup-0.9.0.exe -Algorithm SHA256
```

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
./scripts/Build-Release.ps1 -Version 0.9.0
```

Outputs:

- `artifacts/release/Fosheptic-Setup-0.9.0.exe`
- `artifacts/release/SHA256SUMS.txt`

## Project Structure

```text
scanner/        WPF desktop app, 18 Windows collectors, 5-tier classifier, live diagnostics, system tools & CLI
shared/         Shared scan report & evidence wire models (JSON export/import)
tests/          xUnit v3 unit tests for collectors, parsers, classification, system tools, CLI & WPF startup
installer/      Inno Setup 6 Windows installer definition (Fosheptic.iss)
scripts/        Installer & release build script (Build-Release.ps1)
.github/        GitHub Actions CI and tag-triggered Release workflows
```

## Local Data & Privacy

- Fosheptic never phones home or transmits scan data.
- VirusTotal lookups only open in your browser when explicitly clicked.
- Local files are stored exclusively under `%LocalAppData%\FOSHEPTIC\`:
  - `scans\` — Up to 30 saved JSON scan records
  - `baseline.json` — Optional Golden Baseline scan for drift comparisons
  - `allowlist.json` — Local SHA-256 / path allowlist rules
  - `backups\perf-backup.json` — Reversible snapshot for 1-click performance & privacy restore
  - `settings.json` — Language preference (`en` / `tr`)
- Elevating as Administrator enables deeper access to protected Windows artifacts (Prefetch, USN Journal, service memory traces, Security event logs, S.M.A.R.T., HOSTS) and system-wide tweaks; non-elevated execution degrades gracefully.

## License

Released under the [MIT License](LICENSE).
