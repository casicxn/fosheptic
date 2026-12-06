# Privacy Policy

**Fosheptic** is built on a **Zero-Telemetry, Local-First** architecture.

## Zero-Telemetry Guarantee

- **Default 0 B Outbound:** On launch, during scans, and during idle operation, Fosheptic makes **zero** outbound network requests.
- **No Tracking or Accounts:** There are no user accounts, no analytics SDKs, no crash-reporting servers, and no advertising identifiers.
- **No Scan Uploads:** Scan results, file hashes, process lists, and system diagnostics (including System Integrity & Remnants checks) never leave your machine.

## GDPR, KVKK & ePrivacy Compliance

- **Zero External Fonts or CDNs:** Fosheptic uses 100% self-hosted/local system typography — no requests are ever made to external font providers or CDNs, preventing third-party IP address leaks.
- **Zero Cookies or `localStorage` Tracking:** No cookies, no `localStorage` tracking, no fingerprinting, and no behavioral telemetry exist anywhere in the application.
- **100% Local Execution:** All 18 collectors, 5-tier classification, Security & Virus Center, System Integrity & Remnants, and Storage & Repair features execute strictly locally. Outbound network connections occur **only** when explicitly initiated by the user via the 3 optional features documented below.

## Local-Only Data Storage

All persistent application data is stored exclusively on your local drive under **`%LocalAppData%\FOSHEPTIC\`** (Windows case-insensitive path `%LocalAppData%\Fosheptic\`):

| Path | Purpose |
| :--- | :--- |
| `scans\` | Up to 30 locally saved JSON scan records |
| `baseline.json` | Optional Golden Baseline scan for local drift comparison |
| `allowlist.json` | Local SHA-256 / path allowlist rules |
| `quarantine\` | Reversible Quarantine Vault items and metadata |
| `backups\perf-backup.json` | Reversible snapshot for 1-click performance, privacy & HOSTS restore |
| `settings.json` | UI language (`en` / `tr`) and local preferences (including opt-in update toggle) |
| `crash.log` | Local-only diagnostic log if an unhandled exception occurs |

During an explicitly user-initiated update, the downloaded installer and `SHA256SUMS.txt` are staged temporarily under `%TEMP%\Fosheptic-Update\` and removed on verification failure or completion.

Uninstalling Fosheptic via **Windows Settings → Apps → Installed apps** removes `C:\Program Files\Fosheptic\` and shortcuts; your local data in `%LocalAppData%\FOSHEPTIC\` stays on your disk unless you delete it manually.

## Optional User-Initiated Network Features

Only **3 features** in Fosheptic can initiate outbound network traffic, and all 3 are **off by default** and require explicit user action:

1. **GitHub Releases In-App Updater**
   - `CheckUpdatesOnStartup` defaults to `false`.
   - When triggered by the user (or opted in), Fosheptic contacts only `api.github.com`, `github.com`, and `objects.githubusercontent.com` over HTTPS to check the latest release tag, download `SHA256SUMS.txt` and `Fosheptic-Setup-<version>.exe`, and verify the SHA-256 digest locally.
2. **DNS Latency Benchmark**
   - Runs only when the user clicks **Run DNS Benchmark** in Network & Game Diagnostics to measure local latency to standard public DNS resolvers.
3. **Windows Defender Signature Update (`MpCmdRun`)**
   - Runs only when the user clicks **Update Defender Signatures** in Security & Virus Center, invoking the local Windows Defender CLI (`MpCmdRun.exe -SignatureUpdate`).

*(Clicking a VirusTotal button in the File Inspector opens `https://www.virustotal.com/` in your default browser; Fosheptic never submits files or hashes automatically.)*

## PII-Redacted Support Exports

When exporting reports (`HTML`, `Markdown`, `JSON`), you can enable **PII Redaction** (`--redact` in CLI or the UI export option) to mask Windows usernames, machine names, and user-profile directory paths before sharing a report with someone else.
