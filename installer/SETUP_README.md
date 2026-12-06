# Fosheptic Windows Setup (`Fosheptic-Setup-1.0.0.exe`)

**Fosheptic v1.0.0** is a free, open-source, local-first Windows 10/11 (x64) System Scanner, 5-Tier File Classifier, Security & System Integrity & Remnants Suite, Storage & Repair Toolkit, and Live Hardware/Process Diagnostics app licensed under the [MIT License](../LICENSE).

---

## English

### What This Installer Does
- Installs the self-contained Fosheptic application files into **`C:\Program Files\Fosheptic\`** (no external .NET runtime download required).
- Creates a clean Start Menu entry and an optional Desktop shortcut (**`FOSHEPTIC.exe`**).
- Stores scan history, Golden Baselines, local allowlist rules, Quarantine Vault items, and 1-click rollback backups (`perf-backup.json`) strictly locally under **`%LocalAppData%\FOSHEPTIC\`**.
- Runs **0 B outbound by default** — zero background services, zero cloud telemetry, zero accounts, and zero automatic startup network calls.

### SHA-256 Verified In-App Updater
- Automatic update checks on startup are **disabled by default** (`CheckUpdatesOnStartup = false`).
- When you manually trigger **Check for Updates** (or opt in), Fosheptic queries only an enforced HTTPS allowlist (`api.github.com`, `github.com`, `objects.githubusercontent.com`), downloads the installer to `%TEMP%\Fosheptic-Update\`, and verifies its SHA-256 digest against `SHA256SUMS.txt`.
- If the SHA-256 checksum does not match, the downloaded file is **immediately aborted and deleted** before any installer execution.

### Reversible Operations & Safety
- **Quarantine Vault:** Flagged items isolated in Security & Virus Center are moved reversibly with metadata so they can be restored cleanly.
- **JSON Backups:** Performance, Privacy, Startup, and HOSTS adjustments save a local snapshot (`perf-backup.json` / timestamped HOSTS backups) for 1-click rollback.
- **Recycle Bin Removals:** Orphaned app leftovers and remnant cleanups move files to the Windows Recycle Bin rather than permanently shredding them.

### Source-Only Repository Principle & Checksum Verification
- The GitHub source repository contains **only auditable source code** (zero precompiled `.exe` binaries).
- Precompiled Windows installers (`Fosheptic-Setup-1.0.0.exe`) are built from source by GitHub Actions CI and published exclusively on **GitHub Releases** alongside `SHA256SUMS.txt`.

Verify the installer digest in PowerShell before running:
```powershell
Get-FileHash .\Fosheptic-Setup-1.0.0.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### Windows SmartScreen Notice
Because this is an independent, non-commercial open-source release without a paid Authenticode EV certificate, Windows SmartScreen may show *"Windows protected your PC"*. You can verify the SHA-256 checksum above or build directly from source (`./scripts/Build-Release.ps1 -Version 1.0.0`) before choosing **More info → Run anyway**.

### Uninstall, GDPR/KVKK/ePrivacy & MIT No-Warranty Notice
- Uninstall cleanly anytime from **Windows Settings → Apps → Installed apps → Fosheptic** (your local data and backups in `%LocalAppData%\FOSHEPTIC\` remain preserved unless you remove them).
- **GDPR / KVKK / ePrivacy Compliance:** 100% local execution with zero external fonts or CDNs (zero IP leaks to third-party font servers), zero cookies, zero `localStorage` tracking, and zero telemetry. The only network actions are strictly user-initiated (GitHub Releases SHA-256 updater, DNS latency benchmark, Defender signature update).
- **Non-Affiliation:** Fosheptic is an independent open-source tool and is not affiliated with Riot Vanguard, FACEIT, Easy Anti-Cheat (EAC), BattlEye, or Microsoft.
- **No Warranty:** Provided `"AS IS"` without warranty of any kind under the MIT License, for authorized local diagnostics on systems you own or are explicitly authorized to administer (TCK m. 243–245 / CFAA).

---

## Türkçe

### Bu Kurulum Dosyası Ne Yapar?
- Bağımsız (self-contained) Fosheptic v1.0.0 uygulama dosyalarını **`C:\Program Files\Fosheptic\`** klasörüne kurar (ek .NET kurulumu gerektirmez).
- Başlat Menüsü girişi ve isteğe bağlı Masaüstü kısayolu (**`FOSHEPTIC.exe`**) oluşturur.
- Tarama geçmişini, Altın Taban (Golden Baseline) kayıtlarını, yerel izin listesini, Karantina Kasasını (Quarantine Vault) ve tek tıkla geri alma yedeklerini (`perf-backup.json`) yalnızca yerel olarak **`%LocalAppData%\FOSHEPTIC\`** altında saklar.
- **Varsayılan olarak 0 B dış ağ trafiği** üretir — arka plan servisi, bulut telemetrisi, hesap sistemi ve açılışta otomatik ağ çağrısı içermez.

### SHA-256 Doğrulamalı Uygulama İçi Güncelleyici
- Açılışta otomatik güncelleme denetimi **varsayılan olarak kapalıdır** (`CheckUpdatesOnStartup = false`).
- Kullanıcı **Güncellemeleri Denetle** seçeneğini tetiklediğinde yalnızca sıkı HTTPS izin listesine (`api.github.com`, `github.com`, `objects.githubusercontent.com`) bağlanır ve indirilen kurulum dosyasını `SHA256SUMS.txt` ile SHA-256 doğrulamasından geçirir.
- Özet (hash) uyuşmazsa dosya **anında iptal edilir ve silinir**.

### Geri Alınabilir İşlemler & Güvenlik
- **Karantina Kasası, JSON Yedekleri (`perf-backup.json`) ve Geri Dönüşüm Kutusu:** Güvenlik, performans, gizlilik ve artık dosya temizleme işlemleri geri alınabilir şekilde tasarlanmıştır.

### Bütünlük Doğrulama (PowerShell SHA-256)
```powershell
Get-FileHash .\Fosheptic-Setup-1.0.0.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### Kaldırma, GDPR/KVKK/ePrivacy, Bağımsızlık & MIT Garantisiz Kullanım Bildirimi
- **Windows Ayarlar → Uygulamalar → Yüklü uygulamalar → Fosheptic** üzerinden tek tıkla kaldırılabilir.
- **GDPR / KVKK / ePrivacy Uyumu:** Harici yazı tipi veya CDN kullanmaz (üçüncü taraf font sunucularına IP sızıntısı yoktur), çerez (cookie), `localStorage` takibi ve telemetri içermez. Tüm tarama ve **Sistem Bütünlüğü & Kalıntılar** analizleri %100 yerel çalışır; ağ istekleri yalnızca kullanıcı tarafından başlatılan 3 işlemle (GitHub Releases SHA-256 güncelleyici, DNS gecikme testi, Defender imza güncellemesi) sınırlıdır.
- Fosheptic bağımsız bir açık kaynak aracıdır; Riot Vanguard, FACEIT, Easy Anti-Cheat (EAC), BattlEye veya Microsoft ile hiçbir bağlantısı yoktur.
- MIT Lisansı kapsamında hiçbir garanti olmaksızın `"OLDUĞU GİBİ"` sunulur; yalnızca kendi cihazınızda veya açık yetkiniz olan sistemlerde yerel tanılama amacıyla kullanılmalıdır (TCK m. 243–245).
