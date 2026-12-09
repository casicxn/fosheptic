# Changelog

## [v1.0.7]

**EN**
• Added a persistent `Updates` button directly in the top command bar for instant access from any screen.
• Eliminated chronic CPU/Disk telemetry desync and refresh-click jitter by serializing live sampling (`950ms` rate-limit gate), syncing primary CPU % with Windows Task Manager (`GetSystemTimes`), and using `\PhysicalDisk(_Total)\% Idle Time`.

**TR**
• Her ekrandan tek tıkla erişilebilmesi için üst komut çubuğuna doğrudan `Güncellemeler` butonu eklendi.
• Örnekleme kapısı (`950ms` hız sınırı + seri kilit), Windows Görev Yöneticisi ile uyumlu birincil `GetSystemTimes` CPU % ölçümü ve `\PhysicalDisk(_Total)\% Idle Time` ile kronik senkronizasyon ve anlık yenileme bozulmaları kalıcı olarak giderildi.

## [v1.0.6]

**EN**
• Fixed CPU % sampling to match Task Manager (`% Processor Utility` / `GetSystemTimes`) and enriched Disk & Thermal card with real Disk R/W MB/s + NVMe temperature.
• Fixed live Camera/Mic active detection via `ConsentStore` + WASAPI audio capture sessions, deduplicated stale app version folders, and sorted active apps first.
• Upgraded Clean Trace / Log to genuinely wipe matching OS traces (Prefetch, BAM/DAM, MuiCache, UserAssist, Recent, and DPS memory cache).
• Redesigned Findings toolbar & filter chips into a sleek single-row dark layout, and upgraded Windows Auto-Start to an elevated Task Scheduler logon task (`--tray`).

**TR**
• İşlemci % ölçümü Görev Yöneticisi ile eşitlendi (`% Processor Utility` / `GetSystemTimes`) ve Disk & Sıcaklık kartına gerçek Disk Okuma/Yazma MB/s ile NVMe sıcaklığı eklendi.
• Kamera/Mikrofon aktiflik tespiti `ConsentStore` + canlı WASAPI yakalama oturumlarıyla düzeltildi, eski sürüm klasörleri tekilleştirildi ve aktif uygulamalar en üste taşındı.
• İzi / Logu Temizle işlemi Prefetch, BAM/DAM, MuiCache, UserAssist, Recent ve DPS bellek önbelleğini PC'den gerçekten temizleyecek şekilde yenilendi.
• Bulgular araç çubuğu ve filtre çipleri sade tek satırlı görünüme alındı; PC açılışında otomatik başlatma yönetici yetkili Task Scheduler görevi (`--tray`) ile düzeltildi.

## [v1.0.5]

**EN**
• Redesigned Mini HUD into a sleek top-right click-through overlay (`Ctrl+Shift+H`).
• Simplified all sections and inner tabs into a cleaner, easier-to-use layout.
• Added Driver Update Checker (official vendor links) and 1-Click Windows Update Hub.
• Fixed clipped letters on buttons/tables, added Select All + batch app updates, and lowered idle CPU/RAM usage.

**TR**
• Mini HUD, sağ üstte tıklamaları arkaya geçiren şık oyun overlay tasarımına yenilendi (`Ctrl+Shift+H`).
• Ana menü ve iç sekmeler çok daha sade, anlaşılır ve kullanıcı dostu hale getirildi.
• Güncel olmayan sürücü denetimi (resmi üretici sayfaları) ve 1-Tık Windows Güncelleme eklendi.
• Buton/tablolardaki yarım harf sorunları düzeltildi, Tümünü Seç + toplu uygulama güncelleme eklendi ve boşta CPU/RAM kullanımı düşürüldü.

## [v1.0.4]

**EN**
• Added 1-Click Smart Care audit & fix on the Overview dashboard.
• Added Windows Update Remnants cleaner and 4-step System Corruption Repair (DISM, SFC, CHKDSK).
• Added Pro Guard & Tools tab: Startup & Hosts Guard, 1-Click Firewall Blocker, Camera/Mic Monitor, Browser Extension Auditor, Privacy Shield, USB Shield, Revo-style Uninstaller & Leftover Cleaner, File Unlocker, Winget Updater, Game Server Ping, LAN Scanner, Boot Analyzer, Disk Speed Benchmark, Pre-Format Backup, and Thermal Alerts.
• Added `Ctrl+K` Command Palette and optional Mini Floating Desktop HUD.

**TR**
• Genel Bakış ekranına 1-Tık Akıllı Bakım denetimi ve onarımı eklendi.
• Windows Update kalıntı temizleyici ve 4 adımlı Sistem Bozulma Onarımı (DISM, SFC, CHKDSK) eklendi.
• Pro Guard & Araçlar sekmesi eklendi: Başlangıç & HOSTS Koruması, 1-Tık Güvenlik Duvarı Engelleyici, Kamera/Mikrofon İzleyici, Tarayıcı Eklenti Denetimi, Gizlilik Kalkanı, USB Kalkanı, Revo Tipi Kaldırıcı & Artık Temizleyici, Dosya Kilit Açıcı, Winget Güncelleyici, Oyun Sunucusu Ping Testi, LAN Tarayıcı, Açılış Analizi, Disk Hız Testi, Format Öncesi Yedek ve Sıcaklık Uyarıları.
• `Ctrl+K` Komut Paleti ve isteğe bağlı Mini Masaüstü HUD penceresi eklendi.

## [v1.0.3]

**EN**
• Fixed an issue where in-app updates could fail while downloading.

**TR**
• Uygulama içi güncelleme indirilirken oluşan bağlantı hatası düzeltildi.

## [v1.0.2]

**EN**
• Fixed overlapping buttons and text clipping across tabs.
• Added multi-select deletion from both Fosheptic logs and Windows traces.
• Fixed persistence scan crash and incorrect disk size numbers.
• Sped up duplicate file scanning and protected critical Windows packages.
• Added clear explanations and cleanup actions when comparing scans.

**TR**
• Sekmelerdeki iç içe geçen butonlar ve taşan yazılar düzeltildi.
• Hem Fosheptic kayıtlarından hem Windows izlerinden çoklu seçimle silme eklendi.
• Kalıcılık taramasındaki çökme ve hatalı disk GB değerleri düzeltildi.
• Çift dosya taraması hızlandırıldı ve kritik Windows paketleri korumaya alındı.
• Tarama karşılaştırmasına neden özeti ve temizleme butonları eklendi.

## [v1.0.1]

**EN**
• Polished dark monochrome liquid-glass interface with zero blue tints.
• Added option to auto-start Fosheptic minimized in the system tray with Windows.
• Fixed in-app updater button alignment.

**TR**
• Tüm mavi tonlar kaldırılarak sade siyah/beyaz cam arayüzü tamamlandı.
• Windows açılışında sistem tepsisinde otomatik başlatma seçeneği eklendi.
• Güncelleme penceresindeki buton dizilimi düzeltildi.
