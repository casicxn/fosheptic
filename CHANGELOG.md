# Changelog

## [v1.1.7] - Hotfix

### English
- **New Brand Logo & Identity (`Fosheptic PC Manager`)**: Replaced `brand-f.png`, `brand-f.ico` (7 Windows sizes), and `brand-intro.png` with the new chrome F-sliders emblem and updated user-facing application titles, system tray labels, and installer display name to **Fosheptic PC Manager**.

### Türkçe
- **Yeni Uygulama Logosu ve İsim (`Fosheptic PC Manager`)**: `brand-f.png`, `brand-f.ico` (7 Windows boyutu) ve `brand-intro.png` yeni krom F amblemiyle yenilendi; pencere başlıkları, sistem tepsisi ve kurulum görünen adı **Fosheptic PC Manager** olarak güncellendi.

## [v1.1.6] - Hotfix

### English
- **Unclipped Visuals & Gauge Glow**: Expanded the Home risk score ring container to an unclipped `112x112` canvas so the circular arc and radial glow never clip into a square box; removed square corner bleed on `StudioView`, enabled dynamic-width sparklines in Live Health, and inset the top-notch rim stroke by `0.5` DIP.
- **1:1 Windows Task Manager Telemetry Parity**: Switched CPU telemetry to Windows Task Manager's `\Processor Information(_Total)\% Processor Utility` counter (with boost-clock-scaled fallback), matched RAM % directly to `GlobalMemoryStatusEx.dwMemoryLoad`, and replaced the bounded per-PID GPU query with a persistent `PdhGetFormattedCounterArrayW` wildcard query across all primary WDDM engines.
- **Simultaneous Multi-View Lockstep Sync**: Subscribed Home, Live Health, Fan Control, Mini HUD, and the Top Desktop Bar directly to `SystemHealthMonitor.LiveSampleUpdated` (`1s` cadence with `450ms` initial prime and coalesced `_refreshPending` updates) using shared integer formatting so all surfaces match Windows Task Manager simultaneously.

### Türkçe
- **Kırpılmayan Görünüm & Halka Parıltısı**: Ana Sayfa risk skoru halkası kırpılmayan `112x112` tuvale taşındı; pencere köşe taşmaları giderildi, Canlı Sağlık sparkline grafikleri dinamik genişliğe geçirildi ve üst çubuk kenar çizgisi `0.5` DIP içeri alınarak kırpılma kaldırıldı.
- **Görev Yöneticisi ile 1:1 Birebir Telemetri**: CPU ölçümü Windows Görev Yöneticisi'nin `\Processor Information(_Total)\% Processor Utility` sayacına geçirildi, RAM yüzdesi doğrudan `dwMemoryLoad` ile eşitlendi ve GPU kullanımı kalıcı `PdhGetFormattedCounterArrayW` WDDM motor dizisi sorgusuyla birebir hizalandı.
- **Tüm Ekranlarda Eşzamanlı Senkronizasyon**: Ana Sayfa, Canlı Sağlık, Fan Kontrolü, Mini HUD ve Üst Masaüstü Çubuğu ortak `1sn` `LiveSampleUpdated` akışına ve ortak tam sayı biçimlendiricilerine bağlanarak tüm değerlerin aynı anda güncellenmesi sağlandı.

## [v1.1.5] - Hotfix

### English
- **Bezel-Fused Concave Top Notch Bar**: Replaced the detached floating pill with a monitor-integrated concave-shoulder top notch (flush top edge, continuous acrylic glass blur + vertical rim gradient, zero-pixel auto-hide when away, smooth VSync extrusion animation).
- **1-to-1 Attached App Views**: Clicking any tab in the top bar now opens the full real Fosheptic view directly attached below the bar with top-bar on/off toggles in the title bar, Home, and system tray.
- **Balanced Simplified Home**: Redesigned the Home screen into a clean 3-row Bento layout (1-Click Boost & Security Score, 4 Feature Cards, Live System Pulse & Quick Controls) eliminating empty bottom space.

### Türkçe
- **Monitöre Bitişik İçbükey Üst Çubuk (Notch)**: Havada asılı duran kapsül yerine monitör çerçevesiyle birleşik içbükey omuzlu üst çubuk (üst kenar sıfır boşluk, gerçek zamanlı cam bulanıklığı + dikey çerçeve gradyanı, uzaklaşınca sıfır piksel gizlenme, akıcı VSync açılış/kapanış animasyonu).
- **Birebir Bağlı Uygulama Görünümleri**: Üst çubuktaki herhangi bir sekmeye tıklandığında ilgili gerçek Fosheptic ekranı doğrudan çubuğun altında açılır; başlık çubuğu, Ana Sayfa ve sistem tepsisinde üst çubuk Aç/Kapat anahtarı eklendi.
- **Dengeli ve Sade Ana Sayfa**: Alt kısımdaki boşluğu kaldıran 3 satırlı dengeli Bento düzeni (Tek Tıkla Hızlandırma & Güvenlik Skoru, 4 Özellik Kartı, Canlı Sistem Nabzı ve Hızlı Kontroller).

## [v1.1.4] - Hotfix

**EN**
• Hotfix: Eliminated the black-box acrylic backdrop artifact on the Desktop Command Dock (`CommandDockWindow`) by hiding the window completely (`Hide()`, zero pixels & zero CPU) until the cursor touches the screen edge, then sliding the acrylic window smoothly from the monitor bezel (`y = -h → 0`).
• Hotfix: Aligned the frosted flyout drawer cleanly with the dock width (`HorizontalAlignment="Stretch"`) and preserved the translucent `TintOpacity 0.15` acrylic glass + metallic border aesthetic with zero gap at the top screen edge.

**TR**
• Hotfix: Masaüstü Çubuğu'ndaki (`CommandDockWindow`) siyah kutu sorunu giderildi; fare ekranın en üst kenarına götürülmedikçe pencere tamamen gizli (`Hide()`, 0 piksel ve 0 CPU) kalır, kenara değildiğinde akrilik cam çubuk doğrudan üst kenardan (`y = -h → 0`) sıfır boşlukla kayarak açılır.
• Hotfix: Alt çekmece (`DockFlyoutBorder`) çubuk genişliğine tam hizalandı ve `TintOpacity 0.15` yarı saydam akrilik cam + metalik kenarlık tasarımı korundu.

## [v1.1.3] - Hotfix

**EN**
• Hotfix: Redesigned the Desktop Command Dock (`CommandDockWindow`) as a flush-attached zero-gap edge drawer that stays cleanly tucked at the screen edge and slides out smoothly on hover, with native translucent acrylic blur-behind and adaptive rounded corners.
• Hotfix: Added a `500ms` focus-transition guard and flyout fullscreen lock so clicking dock tabs while in a game or borderless window no longer bounces focus or closes the drawer.
• Hotfix: Added automatic app relaunch after silent updates (`skipifnotsilent` + `/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS`), enabled startup update checks by default, and added prominent `"New Update"` badges across the top bar, sidebar, and dock.

**TR**
• Hotfix: Masaüstü Çubuğu (`CommandDockWindow`) ekran kenarına sıfır boşlukla birleşik gömülü duran, fare kenara götürüldüğünde pürüzsüz animasyonla açılan, gerçek yarı saydam akrilik bulanıklaştırmalı yeni tasarımla güncellendi.
• Hotfix: Oyundayken veya çerçevesiz pencerede dok sekmelerine tıklandığında odağın oyuna kaçıp çekmecenin kapanmasını önleyen `500ms` odak koruması eklendi.
• Hotfix: Sessiz güncellemelerden sonra uygulamanın otomatik yeniden açılması (`skipifnotsilent`), açılışta otomatik güncelleme kontrolü ve üst bar, sol menü ile masaüstü çubuğunda belirgin `"Yeni Güncelleme"` bildirimi eklendi.

## [v1.1.2] - Hotfix

**EN**
• Hotfix: Added embedded interactive 6-tab frosted-glass flyout panels directly inside the Desktop Command Dock (`Home`, `Security`, `Clean`, `Updates`, `System & Fan`, `Theme`) so every section opens right at the dock without launching the full window.
• Hotfix: Switched Live Health telemetry to Windows Task Manager's exact kernel/PDH sources (`ntdll.dll` `NtQuerySystemInformation(8)` for CPU %, `GlobalMemoryStatusEx` `Total - Available` for RAM %, and filtered 2048-engine WDDM counters for GPU %).
• Hotfix: Fixed Windows boot auto-start reliability (`LogonTrigger` without `UserId`, default-checked Inno Setup Task Scheduler task, and `settings.json` sync) and cleaned the S.M.A.R.T. status note.

**TR**
• Hotfix: Masaüstü Çubuğu'na (`CommandDockWindow`) 6 ana sekmenin (`Ana Sayfa`, `Güvenlik`, `Temizlik`, `Güncelle`, `Sistem & Fan`, `Tema`) doğrudan çubuk altında açılan interaktif buzlu cam çekmece panelleri eklendi.
• Hotfix: Canlı Sağlık verileri doğrudan Görev Yöneticisi'nin çekirdek/PDH kaynaklarına geçirildi (CPU % için `ntdll.dll` `NtQuerySystemInformation(8)`, RAM % için `Total - Available` ve GPU % için 2048 motorlu filtrelenmiş WDDM sayaçları).
• Hotfix: Windows açılışta otomatik başlatma (`UserId` kısıtı kaldırılmış `LogonTrigger`, kurulumda varsayılan işaretli görev kaydı ve `settings.json` senkronizasyonu) düzeltildi; S.M.A.R.T. durum notu temizlendi.

## [v1.1.1] - Hotfix

**EN**
• Hotfix: Redesigned the Desktop Command Dock (`CommandDockWindow`) with a frosted-glass metallic border (`CornerRadius 10`, metallic gradient border, vector icons) and direct 1-click access to all 6 app tabs (`Home`, `Security`, `Clean`, `Updates`, `System`, `Theme`).
• Hotfix: Eliminated desktop dock show/hide lag and stutter by removing software-rendered `DropShadowEffect`, moving taskbar/fullscreen detection off the UI thread (`350ms`), and adding a smooth `150ms` `CubicEase` fade & slide animation.

**TR**
• Hotfix: Masaüstü Çubuğu (`CommandDockWindow`) buzlu cam & metalik kenarlık (`CornerRadius 10`, vektör ikonlar) ile yenilendi ve uygulamanın 6 ana sekmesine (`Ana Sayfa`, `Güvenlik`, `Temizlik`, `Güncelle`, `Sistem`, `Tema`) doğrudan tek tıkla erişim eklendi.
• Hotfix: Yazılım tabanlı `DropShadowEffect` kaldırılarak, görev çubuğu/tam ekran kontrolü UI thread dışına (`350ms`) alınarak ve `150ms` `CubicEase` yumuşak açılış animasyonu eklenerek masaüstünde belirme gecikmesi ve donma giderildi.

## [v1.1.0] - 2026-12-11

**EN**
• Added Floating Desktop Command Dock (`CommandDockWindow`) that automatically docks opposite the Windows taskbar (Top/Bottom/Left/Right), auto-hides during fullscreen apps/games, inherits Theme Studio colors live, and provides 1-click RAM clean, protected Cache clean, Fan mode toggle, Quick Scan, and Mini HUD controls.
• Upgraded Windows Boot Auto-Start to native `Schedule.Service` COM API (`TryQueryTaskViaCom` / `TryCreateTaskViaCom` / `TryDeleteTaskViaCom`) with `schtasks.exe` fallback and live status summary.
• Added embedded Visual HSV Color Picker (2D Saturation/Value pad, Rainbow Hue bar, 6 clickable slot selectors, and 18 quick swatches) in Theme Studio, and eliminated 8-bit ambient glow banding with a 256×256 dithered `WriteableBitmap` `ImageBrush`.
• Fixed Task Manager CPU % parity (`GetSystemTimes` 1s delta + `% Processor Time` instead of boost-inflated `% Processor Utility`), eliminated 8-second GPU NVML spikes via `ResolveGpuUtilization`, and fixed Live Health GPU card header text overlap.

**TR**
• Windows görev çubuğunun tam karşısında otomatik konumlanan (Üst/Alt/Sol/Sağ), tam ekran oyun/videoda otomatik gizlenen, Tema Stüdyosu renklerini canlı alan ve tek tıkla RAM/Cache temizliği, Fan modu, Hızlı Tarama ve Mini HUD sunan Yüzen Masaüstü Çubuğu (`CommandDockWindow`) eklendi.
• Windows açılışta otomatik başlatma native `Schedule.Service` COM API (`TryQueryTaskViaCom` / `TryCreateTaskViaCom` / `TryDeleteTaskViaCom`) + `schtasks.exe` yedeği ile güçlendirildi.
• Tema Stüdyosu'na gömülü Görsel HSV Renk Seçici (2D Doygunluk/Parlaklık alanı, Gökkuşağı Ton çubuğu, 6 hedef alan ve 18 hazır renk) eklendi; 256×256 dithered `WriteableBitmap` (`ImageBrush`) ile arka plan halkalanması (banding) giderildi.
• CPU % Görev Yöneticisi ile eşitlendi (`GetSystemTimes` + `% Processor Time`), WDDM GPU yenilemesindeki 8 saniyelik NVML sıçraması giderildi (`ResolveGpuUtilization`) ve GPU kart başlığındaki yazı çakışması düzeltildi.

## [v1.0.9]

**EN**
• Added Custom Theme Studio in its own bottom-left sidebar tab with 7 curated presets, live hex + ColorDialog pickers, WCAG contrast buttons, glass/glow sliders, and JSON import/export.
• Fixed Live Health 1000ms telemetry jitter by removing slow WMI queries from the fast-path sampler, matching Windows Task Manager GPU % via WDDM `\GPU Engine(*)\Utilization Percentage`, and offloading slow disk/thermal caches off the UI thread.
• Added direct NVMe/SSD temperature reading via Win32 `IOCTL_STORAGE_QUERY_PROPERTY` and fixed header text overlap on the Live Health GPU/Disk cards.

**TR**
• Sol alt kenar çubuğuna 7 hazır tema, canlı Hex + Windows renk seçici, otomatik kontrast, cam/parıltı kaydırıcıları ve JSON içe/dışa aktarma destekli Özel Tema Stüdyosu eklendi.
• Canlı Sağlık 1sn döngüsünden yavaş WMI çağrısı çıkarılarak takılma giderildi, GPU % ölçümü WDDM (`\GPU Engine(*)\Utilization Percentage`) ile Görev Yöneticisi'ne eşitlendi ve ağır önbellek sorguları UI thread dışına taşındı.
• Win32 `IOCTL_STORAGE_QUERY_PROPERTY` ile doğrudan NVMe/SSD sıcaklık okuması eklendi ve GPU/Disk kart başlıklarındaki yazı çakışması düzeltildi.

## [v1.0.8]

**EN**
• Synchronized CPU (`GetSystemTimes` 1000ms delta) & RAM (`Total - Avail - Modified`) across Overview, Live Health, and Mini HUD to match Windows Task Manager.
• Added MSI Afterburner-style GPU Fan Control via signed `nvml.dll` (`Auto VBIOS`, `Manual %`, draggable 5-point `Custom Curve`, saved profile startup option, and safe restore-to-Auto on exit).
• Added Single-Instance Guard (`Mutex` + `EventWaitHandle` tray wakeup), dark System Tray quick HUD/Fan menu & live tooltip, and Mini HUD GPU Fan % display.
• Hardened Task Scheduler logon auto-start (`<Delay>PT5S</Delay>` + CLI fallback), pinned all assembly P/Invokes to `System32` + hardened `winget`/`msiexec`, and added persistent Game/Shader & App Cache Protection exclusions across all cleaners.

**TR**
• CPU (`GetSystemTimes` 1000ms delta) ve RAM (`Total - Avail - Modified`) ölçümleri Ana Sayfa, Canlı Sağlık ve Mini HUD genelinde Windows Görev Yöneticisi ile birebir senkronize edildi.
• Resmi imzalı `nvml.dll` üzerinden MSI Afterburner tarzı GPU Fan Kontrolü (`Otomatik VBIOS`, `Manuel %`, fareyle sürüklenebilir 5 noktalı `Özel Eğri`, açılış profili ve çıkışta otomatik VBIOS'a dönüş) eklendi.
• Tek-örnek koruması (tepsiden uyandırma), koyu Sistem Tepsisi HUD/Fan hızlı menüsü, canlı tepsi özeti ve Mini HUD GPU Fan % göstergesi eklendi.
• Açılışta otomatik başlatma (`PT5S` gecikme + CLI yedeği), assembly düzeyinde `System32` DLL sabitlemesi + `winget`/`msiexec` sertleştirmesi ve tüm temizleyicilerde kalıcı Oyun/Shader & Program Önbellek Koruması eklendi.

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
