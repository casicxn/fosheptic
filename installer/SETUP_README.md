# Fosheptic Windows Setup (`Fosheptic-Setup-<version>.exe`)

**Fosheptic** is a free, open-source, 100% offline Windows 10/11 (x64) System Scanner, 5-Tier File Classifier, Live Hardware/Process Diagnostics, and 1-Click Reversible Performance Suite licensed under the MIT License.

---

## English

### What This Installer Does
- Installs the self-contained Fosheptic application files into **`C:\Program Files\Fosheptic\`** (no external .NET runtime download required).
- Creates a clean Start Menu entry and an optional Desktop shortcut (**`FOSHEPTIC.exe`**).
- Stores scan history, Golden Baselines, local allowlist rules, and 1-click performance/privacy rollback backups (`perf-backup.json`) strictly locally under **`%LocalAppData%\FOSHEPTIC\`**.
- Zero background services, zero cloud telemetry, zero accounts, and zero outbound network connections.

### Source-Only Repository Principle
- The GitHub source repository contains **only auditable source code** (zero precompiled `.exe` binaries).
- Precompiled Windows installers (`Fosheptic-Setup-<version>.exe`) are built from source by GitHub Actions CI and published exclusively on the **GitHub Releases** page with `SHA256SUMS.txt`.

### Verify Integrity (PowerShell SHA-256)
Before running the installer, verify its SHA-256 digest against `SHA256SUMS.txt` from the same Release:
```powershell
Get-FileHash .\Fosheptic-Setup-0.9.0.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### Windows SmartScreen Notice
Because this is an independent, non-commercial open-source release without a paid Authenticode EV certificate, Windows SmartScreen may show *"Windows protected your PC"*. You can verify the SHA-256 checksum above or build directly from source (`./scripts/Build-Release.ps1`) before choosing **More info → Run anyway**.

### Uninstall & Authorized Local Use
- Uninstall cleanly anytime from **Windows Settings → Apps → Installed apps → Fosheptic** (your local backups in `%LocalAppData%\FOSHEPTIC\` remain preserved unless you remove them).
- Provided `"AS IS"` under the MIT License for authorized local diagnostics on systems you own or are explicitly authorized to administer (TCK m. 243–245 / CFAA).

---

## Türkçe

### Bu Kurulum Dosyası Ne Yapar?
- Bağımsız (self-contained) Fosheptic uygulama dosyalarını **`C:\Program Files\Fosheptic\`** klasörüne kurar (ek .NET kurulumu gerektirmez).
- Başlat Menüsü girişi ve isteğe bağlı Masaüstü kısayolu (**`FOSHEPTIC.exe`**) oluşturur.
- Tarama geçmişini, Altın Taban (Golden Baseline) kayıtlarını, yerel izin listesini ve tek tıkla geri alma yedeklerini (`perf-backup.json`) yalnızca yerel olarak **`%LocalAppData%\FOSHEPTIC\`** altında saklar.
- Arka plan servisi, bulut telemetrisi, hesap sistemi ve dış ağ bağlantısı içermez.

### Yalnızca Kaynak Kodlu Repo İlkesi
- GitHub kaynak kod deposu **yalnızca denetlenebilir açık kaynak kodları** içerir (derlenmiş `.exe` bulundurmaz ve depodan doğrudan `.exe` çalıştırılmaz).
- Kurulum dosyası (`Fosheptic-Setup-<version>.exe`) GitHub Actions tarafından kaynak koddan derlenerek yalnızca **GitHub Releases** sayfasında `SHA256SUMS.txt` ile birlikte yayınlanır.

### Bütünlük Doğrulama (PowerShell SHA-256)
```powershell
Get-FileHash .\Fosheptic-Setup-0.9.0.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### Kaldırma & Yetkili Yerel Kullanım
- **Windows Ayarlar → Uygulamalar → Yüklü uygulamalar → Fosheptic** üzerinden tek tıkla kaldırılabilir.
- MIT Lisansı kapsamında yalnızca kendi cihazınızda veya açık yetkiniz olan sistemlerde yerel tanılama amacıyla kullanılmak üzere `"OLDUĞU GİBİ"` sunulur (TCK m. 243–245).
