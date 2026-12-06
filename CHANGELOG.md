# Changelog

All notable releases and improvements to **Fosheptic** are documented in this file.

## [v1.0.3]

### In-App Updater Fix
- **GitHub Release Asset CDN Redirect Allowlist:** Added `release-assets.githubusercontent.com` and `github-releases.githubusercontent.com` to `AppUpdateService.AllowedHosts` so SHA-256 checksums and signed GitHub Releases installers download cleanly across GitHub's CDN redirects.

## [v1.0.2]

### Bug Fixes & Performance
- **Accurate Disk & File Size Formatting:** Fixed `FormatSize` formatting bug in Storage & Repair so GB/MB values display with clean decimals instead of trailing literal digits.
- **Safe Persistence Audit:** Hardened browser shortcut hijack enumeration against localized NTFS junctions (e.g. `Start Menu\Programlar`) and added graceful error handling in `PersistenceAndHijackCleaner` and the UI.
- **3-Stage Parallel Duplicate Scanner:** Upgraded duplicate detection to Stage 1 size indexing, Stage 2 Head+Tail 32 KB partial hashing, and Stage 3 bounded-parallel 256 KB sequential full SHA-256 verification with localized stage progress.

### UI, Multi-Select & Cleanup
- **Unclipped Findings Toolbar & Columns:** Reorganized `PanelFindings` into a clean two-row layout with a `Select All` button and widened the `CLASSIFICATION` column so filter chips and badges never clip.
- **Safe Bloatware & Context Menu Filtering:** Added `Show protected Windows system packages` toggle (off by default) and disabled removal/toggle actions when protected Windows system packages or `System32`/`shell32.dll` shell extensions are selected.
- **Multi-Select Batch Log & Trace Deletion:** Enabled `Extended` multi-select across Findings, Evidence, 3rd-Party, Diff, IOC, Vault, Appx, Tasks, Context Menu, and Integrity grids with batch Recycle Bin / trace cleanup, persistent removal across all stored scans, and optional Admin NTFS USN Journal reset.
- **Actionable Compare Scans (`PanelDiff`):** Added plain-language risk delta explanations and 1-click `Allowlist Selected`, `Recycle Selected Files`, `Clean Traces & Logs`, and `Go to Findings` actions.

## [v1.0.1]

### Visual & UI Polish
- **Pure Monochrome Zero-Blue Liquid Glass UI:** Eliminated all remaining slate/blue color tints across every panel, modal, theme brush, and HTML report export, unifying the interface on neutral obsidian, charcoal, silver, and crisp white with liquid-glass borders.
- **Single-Row In-App Updater Modal:** Widened the updater modal and refined button sizing so `Close` / `Kapat`, `Check Now` / `Şimdi Denetle`, `Download & Verify` / `İndir ve Doğrula`, and `Install & Restart` / `Kur ve Yeniden Başlat` fit cleanly on one horizontal row without wrapping.

### Startup & Release Automation
- **Windows Boot-to-Tray Auto-Start:** Added `WindowsAutoStartService` (`HKCU\...\Run`), `--tray` silent startup flag, flash-free minimized tray boot, and `Start in System Tray with Windows` / `Windows ile Sistem Tepsisinde Başlat` toggles in both Overview and Auto-Boost settings.
- **Auto-Latest Release Alias & Direct Links:** Added `Fosheptic-Setup-Latest.exe` release asset generation with SHA-256 checksum coverage in `SHA256SUMS.txt` and updated Discord patch-note download links to `fosheptic.xyz`.

## [v1.0.0]

### Security & Virus Center
- **Windows Defender (`MpCmdRun`) Integration:** Trigger signature updates, Quick Scans, Full Scans, and Custom Folder Scans directly from the Studio, plus inspect and remove unauthorized Defender exclusions in 1 click.
- **Persistence & Hijack Cleaner:** Audit and clean Image File Execution Options (IFEO), WMI event subscriptions, Winlogon/AppInit DLL hijacks, and suspicious browser shortcut/policy hijacks with 1-click default restoration.
- **Offline IOC Scanner & Quarantine Vault:** Scan local files or folders against offline IOC rules and manage quarantined files in a local vault with 1-click Restore or permanent Delete.

### System Integrity & Remnants
- **System Readiness Checklist:** Inspect Secure Boot, TPM 2.0, HVCI (Memory Integrity), VBS, Kernel DMA Protection, `bcdedit` boot flags (`TestSigning`, `Debug`, `NoIntegrityChecks`) with 1-click Safe Restore, and Root Certificate trust.
- **BYOVD / Orphaned Kernel Service & Proxy DLL Cleaner:** Scan kernel driver services and Event ID 7045 installs, safely remove orphaned/non-Microsoft services with backups, and clean game-folder proxy DLL or loader remnants with Quarantine/Recycle Bin support and full Rollback Log restoration.

### Storage & Repair
- **Disk & Duplicate Analyzer:** Analyze large folders and files by category and find exact SHA-256 duplicates to move selected copies safely to the Recycle Bin.
- **Deep System Cleaner & Live Windows Repair:** Clean GPU shader caches, Windows Update downloads, Delivery Optimization, Minidumps, and WER reports; run live `SFC /scannow`, `DISM /RestoreHealth`, `DISM /AnalyzeComponentStore`, and Icon/Font cache rebuilds; create and list Windows Restore Points.
- **Protected UWP/Appx, Scheduled Tasks & Context Menu Manager:** Safely remove non-protected UWP bloatware (protecting Store, Defender, WebView2, and core Shell apps) and toggle Scheduled Tasks or Shell Context Menu extensions with automatic backups.

### Network, Game Mode & Crash Diagnostics
- **Auto Game/Focus Mode & Power Management:** Automatically switch power plans and throttle background apps for configured watch executables, plus inspect Battery Health and Hibernation status.
- **DNS Latency Benchmark & Network Repair:** Benchmark Cloudflare, Google, Quad9, AdGuard, and OpenDNS latency/jitter/packet loss, apply or restore DHCP DNS in 1 click, and run automated network stack repair.
- **BSOD Crash Analyzer, Hardware Identity & File Tools:** Plain-English/Turkish summaries of Windows minidumps and crash events, Hardware & 3rd-party driver export, 3-Pass File Shredder (with SSD wear-leveling warning), and SHA-256 / Authenticode signature verification.

### UI, Telemetry, Updater & Privacy
- **Monochrome Black & White 120 FPS Frosted Glass HUD:** Floating frosted glass sidebar and command bar, Bento Overview with circular Arc Gauge and 5-tier proportional bar, and razor-sharp chrome wordmark with 120 FPS shine animation.
- **1:1 Live Telemetry (`LIVE · 1s` / `CANLI · 1sn`):** Real-time 1-second CPU, RAM, GPU, and Disk area-charts, live Overview System Pulse bars, and visual Disk Usage progress bars.
- **SHA-256 Verified GitHub Releases Updater:** Strictly user-initiated in-app updater (opt-in startup check defaults to `false`) that enforces HTTPS allowlisted GitHub hosts and verifies `SHA256SUMS.txt` before launching the installer.
- **GDPR / KVKK / ePrivacy Zero-Telemetry Compliance:** 100% local execution with zero telemetry, zero background network calls, zero cookies, and zero external font/CDN requests.
