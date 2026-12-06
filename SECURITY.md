# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Fosheptic**, please report it responsibly rather than opening a public issue with exploit details.

- **Preferred Channel:** Open a private **GitHub Security Advisory** at `https://github.com/casicxn/fosheptic/security/advisories/new`.
- **What to Include:**
  - Affected version (e.g., `v1.0.0`) and component (collector, parser, cleaner, updater, or CLI).
  - Step-by-step reproduction instructions or a minimal proof-of-concept.
  - Impact assessment (e.g., local privilege boundary, parser crash, path traversal, or integrity bypass).
- **Response Expectations:** Reports are triaged on a best-effort basis by maintainers. Once confirmed, fixes are shipped in a source-only commit and a checksummed GitHub Release.

## Release Integrity & Verification

- **Source-Only Repository:** Zero precompiled `.exe`, `.dll`, or `.msi` binaries are committed to Git. Official Windows installers (`Fosheptic-Setup-<version>.exe`) are built from source by GitHub Actions CI.
- **SHA-256 Verification (`SHA256SUMS.txt`):** Every GitHub Release publishes `SHA256SUMS.txt` alongside `Fosheptic-Setup-<version>.exe`. Verify before running:

```powershell
Get-FileHash .\Fosheptic-Setup-1.0.0.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

## In-App Updater Security Model

Fosheptic's optional in-app updater (`AppUpdateService`) enforces strict transport and integrity controls:

- **Default-Off:** `CheckUpdatesOnStartup` defaults to `false`. No network request is made unless the user explicitly initiates an update check or opts in.
- **Strict HTTPS Host Allowlist:** Every request and redirect URI is validated to use `https://` and belong strictly to:
  - `api.github.com`
  - `github.com`
  - `objects.githubusercontent.com`
- **Mandatory SHA-256 Verification:** Before launching the Inno Setup installer (`/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS`), the updater verifies the downloaded installer against `SHA256SUMS.txt` from the same release. Any mismatch **aborts the update and deletes the downloaded file immediately**.

## Secure Coding & Defender-Safe Architecture

- **Safe P/Invoke Search Paths:** All native Windows API declarations carry `[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]` to prevent DLL preloading / search-order hijacking.
- **Zero Kernel Drivers:** Fosheptic never installs, drops, or loads any kernel-mode driver (`NtLoadDriver` / `ZwLoadDriver` are never used).
- **Zero Process Injection:** Fosheptic never performs remote process injection or memory patching (`WriteProcessMemory`, `CreateRemoteThread`, `VirtualAllocEx`, and `SetWindowsHookEx` are never used).
- **No Shell Execution or Obfuscation:** Process invocations avoid `cmd.exe` and `UseShellExecute = true`, and no binary packing or obfuscation is used.
- **Zero External Fonts, CDNs, or Tracking:** All UI typography and System Integrity & Remnants / Security Center assets are 100% local — zero external font/CDN requests, zero cookies, zero `localStorage` tracking, and zero telemetry (GDPR / KVKK / ePrivacy compliant).
- **Least Privilege:** Runs as a standard user by default; Administrator elevation is optional and only requested when accessing protected system artifacts or running repair tools (e.g., SFC/DISM, Defender scans, HOSTS edits).
