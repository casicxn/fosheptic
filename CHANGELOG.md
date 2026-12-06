# Changelog

All notable releases and improvements to **Fosheptic** are documented in this file.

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
