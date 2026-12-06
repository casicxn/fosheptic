using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace Fosheptic.Scanner.UI;

internal static class UiLocalizer
{
    private static readonly (string En, string Tr)[] Pairs =
    [
        // Common Buttons & Toggles
        ("Hide to Tray", "Tepsiye Gizle"),
        ("Start Quick Scan", "Hızlı Tarama Başlat"),
        ("Clean RAM Now", "RAM'i Şimdi Temizle"),
        ("Open System Health", "Sistem Sağlığını Aç"),
        ("Configure Auto-Boost", "Oto-Boost Ayarla"),
        ("QUICK DIAGNOSTIC", "HIZLI TEŞHİS"),
        ("18 Local Collectors", "18 Yerel Toplayıcı"),
        ("MEMORY OPTIMIZER", "BELLEK İYİLEŞTİRİCİ"),
        ("SYSTEM HEALTH", "SİSTEM SAĞLIĞI"),
        ("AUTO-BOOST & TRAY", "OTO-BOOST & TEPSİ"),
        ("AUTO RAM & BACKGROUND OPTIMIZATION", "OTO RAM & ARKA PLAN OPTİMİZASYONU"),
        ("Auto RAM Clean", "Otomatik RAM Temizliği"),
        ("Auto-Trim Idle Background Apps", "Boştaki Uygulamaları Otomatik Kırp"),
        ("Safe Temp Clean on Startup", "Başlangıçta Güvenli Temp Temizliği"),
        ("Keep Running in System Tray", "Sistem Tepsisinde Çalışmaya Devam Et"),
        ("Automatically frees standby RAM when usage exceeds threshold on your chosen interval.", "Kullanım seçtiğiniz eşiği aştığında beklemedeki RAM'i belirlenen aralıkla otomatik temizler."),
        ("Safely trims idle working sets of non-foreground user apps during RAM cleanup.", "RAM temizliği sırasında arka plandaki boştaki kullanıcı uygulamalarının çalışma kümesini güvenle kırpar."),
        ("Runs a safe, non-destructive user temp folder cleanup once when Fosheptic starts.", "Fosheptic açıldığında güvenli ve zararsız kullanıcı Temp temizliğini bir kez çalıştırır."),
        ("Closing the window hides Fosheptic to the Windows System Tray so Auto RAM stays active.", "Pencereyi kapatmak Fosheptic'i Sistem Tepsisine gizler; böylece Oto RAM aktif kalır."),
        ("Purges Windows standby memory list and optionally trims idle background processes when RAM usage crosses your threshold.", "RAM kullanımı eşiği aştığında Windows bekleme belleğini temizler ve isteğe bağlı olarak boştaki arka plan işlemlerini kırpar."),
        ("Apply Safe Preset", "Güvenli Profili Uygula"),
        ("Apply Gaming Preset", "Oyun Profilini Uygula"),
        ("Restore All Backups", "Tüm Yedekleri Geri Yükle"),
        ("SAFE, 100% REVERSIBLE DEEP PC OPTIMIZATION SUITE", "GÜVENLİ, %100 GERİ ALINABİLİR DERİN PC OPTİMİZASYON PAKETİ"),
        ("All", "Tümü"),
        ("CPU & Scheduler", "CPU & Zamanlayıcı"),
        ("GPU & Display", "GPU & Ekran"),
        ("Network Latency", "Ağ Gecikmesi"),
        ("Storage & Memory", "Depolama & Bellek"),
        ("Safe Services", "Güvenli Servisler"),
        ("Input & Visual", "Giriş & Görsel"),
        ("Select All", "Tümünü Seç"),
        ("Clear", "Temizle"),
        ("Clean Trace / Log", "İzi / Logu Temizle"),
        ("Automatically frees RAM the moment usage rises above your chosen % — no waiting for a timer.", "RAM kullanımı seçtiğiniz % değerini aştığı anda otomatik temizler — zamanlayıcı beklemez."),
        ("Copy Path", "Yolu Kopyala"),
        ("Open Folder", "Klasörü Aç"),
        ("Show in Folder", "Klasörde Göster"),
        ("Inspect File", "Dosyayı İncele"),
        ("Allowlist", "İzin Listesi"),
        ("Allowlist This File", "İzin Listesine Ekle"),
        ("Allowlisted ✓", "İzin Listesinde ✓"),
        ("Copy Summary", "Özeti Kopyala"),
        ("Copy Aliases", "Aliasları Kopyala"),
        ("Copy PowerShell", "PowerShell Kopyala"),
        ("Copy USN Query", "USN Sorgusu Kopyala"),
        ("Copy", "Kopyala"),
        ("Refresh", "Yenile"),
        ("Refresh Now", "Anlık Yenile"),
        ("Refresh Tree", "Ağacı Yenile"),
        ("Toggle", "Değiştir"),
        ("Delete", "Sil"),
        ("Compare", "Karşılaştır"),
        ("Load Scan", "Taramayı Yükle"),
        ("Browse...", "Gözat..."),
        ("Browse File...", "Dosya Seç..."),
        ("Remove Selected", "Seçiliyi Kaldır"),
        ("Clear Baseline", "Bazı Temizle"),
        ("Set as Golden Baseline", "Altın Baz Olarak Kaydet"),
        ("Compare with Baseline", "Baz ile Karşılaştır"),
        ("Hide Windows System Files", "Windows Sistem Dosyalarını Gizle"),
        ("Merge Duplicates", "Tekrarları Birleştir"),
        ("With Path Only", "Sadece Konumu Olanlar"),

        // Deep Inspect Sub-tabs & Actions
        ("Live Network (#1)", "Canlı Ağ (#1)"),
        ("Kernel Drivers & BYOVD (#5)", "Çekirdek Sürücüleri & BYOVD (#5)"),
        ("Memory Anomalies (#2)", "Bellek Anomalileri (#2)"),
        ("Process Tree & File-Lock (#6)", "İşlem Ağacı & Dosya Kilidi (#6)"),
        ("100% passive local inspection", "%100 pasif yerel inceleme"),
        ("Audit Drivers", "Sürücüleri Denetle"),
        ("Scan Memory Now", "Belleği Şimdi Tara"),
        ("Check File Lock", "Dosya Kilidini Kontrol Et"),
        ("IN-MEMORY ANOMALY & INJECTION SCANNER (READ-ONLY)", "BELLEK ANOMALİ & ENJEKSİYON TARAYICI (SALT-OKUNUR)"),
        ("FILE-LOCK FINDER:", "DOSYA KİLİDİ BULUCU:"),

        // Performance, App Cache, Orphans, Privacy & HOSTS
        ("Scan Caches", "Önbellekleri Tara"),
        ("Clean Selected", "Seçilileri Temizle"),
        ("Scan Leftovers", "Artıkları Tara"),
        ("Move to Recycle Bin", "Geri Dönüşüm Kutusuna Taşı"),
        ("Restore Privacy Defaults", "Gizlilik Varsayılanlarını Geri Yükle"),
        ("Reload HOSTS", "HOSTS Yenile"),
        ("Save HOSTS (Auto-Backup)", "HOSTS Kaydet (Oto-Yedek)"),
        ("APP-AWARE CACHE CLEANER (BROWSERS & APPS)", "UYGULAMA ÖNBELLEK TEMİZLEYİCİ (TARAYICI & UYGULAMALAR)"),
        ("ORPHANED APP & UNINSTALL LEFTOVER SCANNER", "ARTIK UYGULAMA & KALDIRMA KALINTI TARAYICISI"),
        ("REVERSIBLE PRIVACY & HOSTS MANAGER", "GERİ ALINABİLİR GİZLİLİK & HOSTS YÖNETİCİSİ"),
        ("Privacy toggles are backed up in perf-backup.json (1-Click Restore reverts all). HOSTS edits automatically create a timestamped backup before saving.",
         "Gizlilik ayarları perf-backup.json içine yedeklenir (1-Tık Geri Al hepsini döndürür). HOSTS düzenlemeleri kaydetmeden önce otomatik tarihli yedek oluşturur."),
        ("Windows Telemetry", "Windows Telemetri"),
        ("Advertising ID", "Reklam Kimliği"),
        ("DiagTrack Service", "DiagTrack Servisi"),
        ("Windows Game Mode", "Windows Oyun Modu"),
        ("HAGS (GPU Scheduling)", "HAGS (GPU Zamanlama)"),

        // Section Headers & Card Labels
        ("VERIFICATION & COMMANDS", "DOĞRULAMA & KOMUTLAR"),
        ("LIVE VID / PID VENDOR DECODER", "CANLI VID / PID ÜRETİCİ ÇÖZÜMLEYİCİ"),
        ("Example: VID_1A86&PID_7523 · 0951:1666 · VID_10EE", "Örnek: VID_1A86&PID_7523 · 0951:1666 · VID_10EE"),
        ("MANUAL VERIFICATION GUIDE", "MANUEL DOĞRULAMA KILAVUZU"),
        ("LOCAL SCAN STORAGE · GOLDEN BASELINE · CLI", "YEREL TARAMA DEPOSU · ALTIN BAZ · CLI"),
        ("SIZE & TIMESTAMPS", "BOYUT & TARİHLER"),
        ("DIGITAL SIGNATURE TRUST", "DİJİTAL İMZA GÜVENİ"),
        ("PE HEURISTICS & INTEGRITY", "PE HEURİSTİK & BÜTÜNLÜK"),
        ("CRYPTOGRAPHIC HASHES", "KRİPTOGRAFİK ÖZETLER"),
        ("PE DEEP PROFILE (COMPILER / PACKER / IMPHASH / RISKY IMPORTS)", "PE DERİN PROFİL (DERLEYİCİ / PACKER / IMPHASH / RİSKLİ API)"),
        ("LOCAL SIGNATURE DATABASE MATCHES", "YEREL İMZA VERİTABANI EŞLEŞMELERİ"),
        ("CPU USAGE", "İŞLEMCİ KULLANIMI"),
        ("CPU TEMPERATURE", "İŞLEMCİ SICAKLIĞI"),
        ("MEMORY (RAM)", "BELLEK (RAM)"),
        ("GPU & TEMPERATURE", "EKRAN KARTI & SICAKLIK"),
        ("HVCI / Memory Integrity", "HVCI / Bellek Bütünlüğü"),
        ("NVME / SATA S.M.A.R.T. PHYSICAL DISK HEALTH", "NVME / SATA S.M.A.R.T. FİZİKSEL DİSK SAĞLIĞI"),

        // Default Empty/Placeholder Hints
        ("No suspicious anomalies or high-risk tampering indicators detected.", "Şüpheli anomali veya yüksek riskli müdahale göstergesi saptanmadı."),
        ("Click any row above to inspect full details.", "Tüm ayrıntıları görmek için yukarıdan bir satır seçin."),
        ("Click any evidence row above to inspect classification, publisher, SHA-256, and provenance.", "Sınıflandırma, yayıncı, SHA-256 ve kaynağı görmek için yukarıdan bir kayıt seçin."),
        ("Click any 3rd-party software row above to view publisher, classification reason, and SHA-256.", "Yayıncı, sınıflandırma nedeni ve SHA-256 görmek için yukarıdan bir yazılım seçin."),
        ("Click any USB device or external drive row above to inspect provenance and full details.", "Kaynak ve ayrıntıları görmek için yukarıdan bir USB veya harici sürücü kaydı seçin."),
        ("Click any saved scan above to preview its summary, collectors, and file location.", "Özet, toplayıcılar ve dosya konumunu görmek için yukarıdan bir tarama seçin."),
        ("Click any live connection row to inspect executable path, signature, and publisher.", "Dosya yolu, imza ve yayıncıyı görmek için bir bağlantı satırı seçin."),
        ("Click any driver row to inspect SHA-256, BYOVD blocklist reason, and base address.", "SHA-256, BYOVD nedeni ve taban adresini görmek için bir sürücü seçin."),
        ("Click 'Scan Memory Now' to walk user-mode processes for private RWX regions and unbacked reflective PE headers.", "Özel RWX bölgeleri ve desteksiz PE başlıkları için 'Belleği Şimdi Tara'ya tıklayın."),
        ("Enter a VID/PID string to decode manufacturer and HID/DMA classification.", "Üretici ve HID/DMA sınıflandırması için bir VID/PID değeri girin."),
        ("Select a signature for details.", "Detay için bir imza seçin."),

        // Search Box Placeholders (Tag)
        ("Search findings, paths, or sources...", "Bulgu, yol veya kaynak ara..."),
        ("Search name, path, SHA-256...", "Ad, yol veya SHA-256 ara..."),
        ("Search 3rd-party software, publisher, or path...", "3. parti yazılım, yayıncı veya yol ara..."),
        ("Enter VID_XXXX&PID_XXXX or XXXX:XXXX...", "VID_XXXX&PID_XXXX veya XXXX:XXXX girin..."),
        ("Search USB device, vendor, or VID...", "USB aygıtı, üretici veya VID ara..."),
        ("Search signatures, aliases, or extensions...", "İmza, alias veya uzantı ara..."),
        ("Search startup apps or commands...", "Başlangıç uygulaması veya komut ara..."),
        ("Filter process, IP, port, state...", "İşlem, IP, port veya durum filtrele..."),
        ("Filter driver name, signer, path...", "Sürücü adı, imzalayan veya yol filtrele..."),
        ("Filter process tree...", "İşlem ağacını filtrele..."),
        ("Paste or browse a file path to see which processes lock it...", "Hangi işlemin kilitlediğini görmek için dosya yolu girin veya seçin..."),

        // DataGrid Column Headers
        ("SEVERITY", "SEVİYE"),
        ("CLASSIFICATION", "SINIFLANDIRMA"),
        ("FINDING", "BULGU"),
        ("SOURCE", "KAYNAK"),
        ("PATH", "YOL"),
        ("FULL PATH", "TAM YOL"),
        ("TIMESTAMP", "ZAMAN DAMGASI"),
        ("TIME", "ZAMAN"),
        ("COLLECTOR", "TOPLAYICI"),
        ("NAME / TITLE", "AD / BAŞLIK"),
        ("NAME", "AD"),
        ("SIGNATURE", "İMZA"),
        ("SOFTWARE", "YAZILIM"),
        ("PUBLISHER", "YAYINCI"),
        ("LAST SEEN", "SON GÖRÜLME"),
        ("FIRST SEEN", "İLK GÖRÜLME"),
        ("RISK", "RİSK"),
        ("DEVICE", "AYGIT"),
        ("VENDOR", "ÜRETİCİ"),
        ("SUMMARY", "ÖZET"),
        ("ACTIVITY TYPE", "ETKİNLİK TÜRÜ"),
        ("FILE / DRIVE", "DOSYA / SÜRÜCÜ"),
        ("EXT", "UZANTI"),
        ("CATEGORY", "KATEGORİ"),
        ("ALIASES", "ALİASLAR"),
        ("DATE / TIME", "TARİH / SAAT"),
        ("VERDICT", "KARAR"),
        ("SCORE", "SKOR"),
        ("EVIDENCE", "KANIT"),
        ("INDICATORS", "GÖSTERGE"),
        ("COLLECTORS", "TOPLAYICI"),
        ("DURATION", "SÜRE"),
        ("MACHINE", "BİLGİSAYAR"),
        ("TYPE", "TÜR"),
        ("VALUE", "DEĞER"),
        ("NOTE", "NOT"),
        ("NOTES", "NOTLAR"),
        ("CHANGE", "DEĞİŞİM"),
        ("BASELINE", "BAZ"),
        ("TARGET", "HEDEF"),
        ("DELTA", "FARK"),
        ("SIZE", "BOYUT"),
        ("FILES", "DOSYA"),
        ("WHAT IT CLEANS", "NE TEMİZLER"),
        ("SEL", "SEÇ"),
        ("APP", "UYGULAMA"),
        ("FOLDER", "KLASÖR"),
        ("ROOT", "KÖK"),
        ("LAST MODIFIED", "SON DEĞİŞİKLİK"),
        ("REASON", "NEDEN"),
        ("ON", "AÇIK"),
        ("IP ADDRESS", "IP ADRESİ"),
        ("HOSTNAME", "ANA BİLGİSAYAR"),
        ("COMMENT", "YORUM"),
        ("STATUS", "DURUM"),
        ("APPLICATION", "UYGULAMA"),
        ("SCOPE", "KAPSAM"),
        ("COMMAND", "KOMUT"),
        ("DRIVE", "SÜRÜCÜ"),
        ("LABEL", "ETİKET"),
        ("FREE", "BOŞ ALAN"),
        ("TOTAL", "TOPLAM"),
        ("USED", "DOLULUK"),
        ("TYPE / BUS", "TÜR / VERİ YOLU"),
        ("HEALTH", "SAĞLIK"),
        ("TEMP", "SICAKLIK"),
        ("WEAR", "AŞINMA"),
        ("HOURS", "SAAT"),
        ("ERRORS", "HATALAR"),
        ("PROTO", "PROTO"),
        ("LOCAL", "YEREL"),
        ("REMOTE", "UZAK"),
        ("STATE", "DURUM"),
        ("PROCESS", "İŞLEM"),
        ("DRIVER", "SÜRÜCÜ"),
        ("SIGNER", "İMZALAYAN"),
        ("NORMALIZED PATH", "NORMALLEŞTİRİLMİŞ YOL"),
        ("ANOMALY", "ANOMALİ"),
        ("ADDRESS", "ADRES"),
        ("PROT", "KORUMA"),
        ("PROCESS TREE", "İŞLEM AĞACI"),
        ("SERVICE", "SERVİS"),
        ("EXECUTABLE PATH", "ÇALIŞTIRILABİLİR YOL"),

        // 1. Security & Virus Center
        ("Security & Virus Center", "Güvenlik & Virüs Merkezi"),
        ("SECURITY & VIRUS CENTER", "GÜVENLİK & VİRÜS MERKEZİ"),
        ("WINDOWS DEFENDER (MPCMDRUN) & EXCLUSIONS", "WINDOWS DEFENDER (MPCMDRUN) & DIŞLAMALAR"),
        ("Update Signatures", "İmzaları Güncelle"),
        ("Quick Scan", "Hızlı Tara"),
        ("Full Scan", "Tam Tarama"),
        ("Custom Folder Scan...", "Özel Klasör Tara..."),
        ("Refresh Exclusions", "Dışlamaları Yenile"),
        ("Remove Selected Exclusion", "Seçili Dışlamayı Kaldır"),
        ("PERSISTENCE & HIJACK AUDIT (IFEO, WMI, WINLOGON, BROWSER)", "KALICILIK & ELE GEÇİRME DENETİMİ (IFEO, WMI, WINLOGON, TARAYICI)"),
        ("Run Persistence Audit", "Kalıcılık Denetimi Başlat"),
        ("Restore Winlogon & AppInit Defaults", "Winlogon & AppInit Varsayılanlarını Geri Yükle"),
        ("Clean Selected IFEO", "Seçili IFEO Temizle"),
        ("Clean Selected WMI", "Seçili WMI Temizle"),
        ("OFFLINE IOC SCANNER & LOCAL QUARANTINE VAULT", "ÇEVRİMDIŞI IOC TARAYICI & YEREL KARANTİNA KASASI"),
        ("Scan File...", "Dosya Tara..."),
        ("Scan Folder...", "Klasör Tara..."),
        ("Quarantine Selected", "Seçiliyi Karantinaya Al"),
        ("Refresh Vault", "Kasayı Yenile"),
        ("Restore Selected", "Seçiliyi Geri Yükle"),
        ("Delete Permanently", "Kalıcı Olarak Sil"),

        // 2. System Integrity & Remnants
        ("System Integrity & Remnants", "Sistem Bütünlüğü & Kalıntılar"),
        ("SYSTEM INTEGRITY & REMNANT CLEANER", "SİSTEM BÜTÜNLÜĞÜ & KALINTI TEMİZLEYİCİ"),
        ("SYSTEM INTEGRITY READINESS CHECKLIST (VANGUARD, FACEIT, EAC, BATTLEYE)", "SİSTEM BÜTÜNLÜĞÜ HAZIRLIK KONTROL LİSTESİ (VANGUARD, FACEIT, EAC, BATTLEYE)"),
        ("Run Readiness Audit", "Hazırlık Denetimi Başlat"),
        ("Safe Restore BCD (1-Click)", "BCD Güvenli Geri Yükle (1-Tık)"),
        ("Restore BCD Backup", "BCD Yedeğini Geri Yükle"),
        ("ORPHANED / BYOVD KERNEL SERVICES & EVENT 7045", "SAHİPSİZ / BYOVD ÇEKİRDEK SERVİSLERİ & OLAY 7045"),
        ("Scan Kernel Services & 7045", "Çekirdek Servisleri & 7045 Tara"),
        ("Remove Selected Safe Service", "Seçili Güvenli Servisi Kaldır"),
        ("GAME FOLDER PROXY DLL & LOADER REMNANTS + ROLLBACK", "OYUN KLASÖRÜ PROXY DLL & YÜKLEYİCİ KALINTILARI + GERİ ALMA"),
        ("Scan Game Folders", "Oyun Klasörlerini Tara"),
        ("Scan Custom Folder...", "Özel Klasör Tara..."),
        ("Refresh Rollback Log", "Geri Alma Günlüğünü Yenile"),
        ("Restore Rollback Entry", "Geri Alma Kaydını Geri Yükle"),

        // 3. Storage & Repair
        ("Storage & Repair", "Depolama & Onarım"),
        ("STORAGE, DEEP CLEANER & SYSTEM REPAIR", "DEPOLAMA, DERİN TEMİZLİK & SİSTEM ONARIMI"),
        ("DISK & LARGE FILE ANALYZER + DUPLICATE FINDER", "DİSK & BÜYÜK DOSYA ANALİZÖRÜ + ÇİFT DOSYA BULUCU"),
        ("Analyze Disk", "Diski Analiz Et"),
        ("Find Duplicates", "Çift Dosyaları Bul"),
        ("Cancel", "İptal"),
        ("Move Selected Duplicates to Recycle Bin", "Seçili Çiftleri Geri Dönüşüme Taşı"),
        ("Folder path to analyze (e.g. C:\\Users)...", "Analiz edilecek klasör yolu (örn. C:\\Users)..."),
        ("DEEP SYSTEM CLEANER, WINDOWS REPAIR & RESTORE POINTS", "DERİN SİSTEM TEMİZLEYİCİ, WINDOWS ONARIM & GERİ YÜKLEME NOKTALARI"),
        ("Preview Clean Targets", "Temizlik Hedeflerini Önizle"),
        ("Clean Selected Targets", "Seçili Hedefleri Temizle"),
        ("SFC /scannow", "SFC /scannow"),
        ("DISM /RestoreHealth", "DISM /RestoreHealth"),
        ("DISM /AnalyzeComponentStore", "DISM /AnalyzeComponentStore"),
        ("Rebuild Icon & Font Cache", "Simge & Yazı Tipi Önbelleğini Yenile"),
        ("Refresh Restore Points", "Geri Yükleme Noktalarını Yenile"),
        ("Create Restore Point", "Geri Yükleme Noktası Oluştur"),
        ("Restore point description...", "Geri yükleme noktası açıklaması..."),
        ("UWP / APPX BLOATWARE, SCHEDULED TASKS & CONTEXT MENU", "UWP / APPX GEREKSİZ UYGULAMALAR, GÖREVLER & SAĞ TIK MENÜSÜ"),
        ("Load Appx Packages", "Appx Paketlerini Yükle"),
        ("Remove Selected Appx", "Seçili Appx'i Kaldır"),
        ("Load Scheduled Tasks", "Zamanlanmış Görevleri Yükle"),
        ("Toggle Selected Task", "Seçili Görevi Değiştir"),
        ("Load Context Menu", "Sağ Tık Menüsünü Yükle"),
        ("Toggle Selected Extension", "Seçili Eklentiyi Değiştir"),

        // 4. Network, Game & Crash
        ("Network, Game & Crash", "Ağ, Oyun & Çökme"),
        ("NETWORK, GAME MODE, CRASH & HARDWARE DIAGNOSTICS", "AĞ, OYUN MODU, ÇÖKME & DONANIM TEŞHİSİ"),
        ("AUTO GAME / FOCUS MODE, POWER PLAN & BATTERY", "OTO OYUN / ODAK MODU, GÜÇ PLANI & PİL"),
        ("Auto Game/Focus Mode Watcher", "Oto Oyun/Odak Modu İzleyicisi"),
        ("Throttle Background Apps", "Arka Plan Uygulamalarını Kıs"),
        ("Save Config", "Yapılandırmayı Kaydet"),
        ("Restore Previous State", "Önceki Durumu Geri Yükle"),
        ("Refresh Power & Battery", "Güç & Pili Yenile"),
        ("Toggle Hibernation", "Hazırda Bekletmeyi Değiştir"),
        ("Comma-separated watch exes (e.g. cs2.exe, valorant.exe)...", "Virgülle ayrılmış izlenecek exe'ler (örn. cs2.exe, valorant.exe)..."),
        ("DNS LATENCY BENCHMARK & NETWORK REPAIR", "DNS GECİKME TESTİ & AĞ ONARIMI"),
        ("Run DNS Benchmark", "DNS Testini Başlat"),
        ("Apply Selected DNS", "Seçili DNS'i Uygula"),
        ("Restore DHCP DNS", "DHCP DNS'i Geri Yükle"),
        ("1-Click Network Repair", "1-Tık Ağ Onarımı"),
        ("BSOD & CRASH ANALYZER, HARDWARE & DRIVERS", "BSOD & ÇÖKME ANALİZÖRÜ, DONANIM & SÜRÜCÜLER"),
        ("Analyze BSOD & Crashes", "BSOD & Çökmeleri Analiz Et"),
        ("Load Hardware & Drivers", "Donanım & Sürücüleri Yükle"),
        ("Export 3rd-Party Drivers...", "3. Parti Sürücüleri Dışa Aktar..."),
        ("FILE SHREDDER (3-PASS) & SHA-256 / AUTHENTICODE VERIFIER", "DOSYA PARÇALAYICI (3-GEÇİŞ) & SHA-256 / İMZA DOĞRULAYICI"),
        ("Shred File (3-Pass)", "Dosyayı Parçala (3-Geçiş)"),
        ("Verify File", "Dosyayı Doğrula"),
        ("Select a file to shred or verify...", "Parçalanacak veya doğrulanacak dosyayı seçin..."),

        // New DataGrid Headers
        ("CATEGORY", "KATEGORİ"),
        ("VALUE", "DEĞER"),
        ("SUSPICIOUS", "ŞÜPHELİ"),
        ("REASON", "NEDEN"),
        ("TARGET", "HEDEF"),
        ("DETAIL", "DETAY"),
        ("FILE", "DOSYA"),
        ("RULE", "KURAL"),
        ("SEVERITY", "ÖNEM"),
        ("INDICATORS", "GÖSTERGELER"),
        ("TRUST", "GÜVEN"),
        ("ORIGINAL PATH", "ORİJİNAL YOL"),
        ("QUARANTINED AT", "KARANTİNA TARİHİ"),
        ("GAME / AC", "OYUN / AC"),
        ("SCORE", "SKOR"),
        ("SUMMARY", "ÖZET"),
        ("FLAGS", "BAYRAKLAR"),
        ("PLATFORM", "PLATFORM"),
        ("KIND", "TÜR"),
        ("ROLLBACK ID", "GERİ ALMA ID"),
        ("MODE", "MOD"),
        ("RESTORED", "GERİ YÜKLENDİ"),
        ("FOLDER", "KLASÖR"),
        ("SIZE", "BOYUT"),
        ("FILES", "DOSYALAR"),
        ("MODIFIED", "DEĞİŞTİRİLDİ"),
        ("KEEP", "KORU"),
        ("DIRECTORY", "DİZİN"),
        ("PACKAGE", "PAKET"),
        ("PUBLISHER", "YAYINCI"),
        ("VERSION", "SÜRÜM"),
        ("PROTECTED", "KORUMALI"),
        ("TASK", "GÖREV"),
        ("AUTHOR", "YAZAR"),
        ("COMMAND", "KOMUT"),
        ("EXTENSION", "EKLENTİ"),
        ("ROOT", "KÖK"),
        ("PROVIDER", "SAĞLAYICI"),
        ("PRIMARY IP", "BİRİNCİL IP"),
        ("SECONDARY IP", "İKİNCİL IP"),
        ("AVG LATENCY", "ORT. GECİKME"),
        ("JITTER", "TİTREŞİM"),
        ("LOSS", "KAYIP"),
        ("REACHABLE", "ERİŞİLEBİLİR"),
        ("DUMP FILE", "DÖKÜM DOSYASI"),
        ("TIMESTAMP", "ZAMAN DAMGASI"),
        ("FORMAT", "FORMAT"),
        ("SOURCE", "KAYNAK"),
        ("EVENT ID", "OLAY ID"),
        ("BUGCHECK", "BUGCHECK"),
        ("PUBLISHED NAME", "YAYINLANAN AD"),
        ("ORIGINAL NAME", "ORİJİNAL AD"),
        ("CLASS", "SINIF"),

        // In-App Updater
        ("Check Updates", "Güncelle"),
        ("Update Available!", "Güncelleme Mevcut!"),
        ("IN-APP UPDATER", "UYGULAMA İÇİ GÜNCELLEYİCİ"),
        ("Software Update", "Yazılım Güncelleme"),
        ("Check for updates on startup", "Açılışta güncellemeleri denetle"),
        ("Close", "Kapat"),
        ("Check Now", "Şimdi Denetle"),
        ("Download & Verify", "İndir ve Doğrula"),
        ("Install & Restart", "Kur ve Yeniden Başlat"),
        ("LIVE SYSTEM PULSE", "CANLI SİSTEM NABZI"),
        ("Start in System Tray with Windows", "Windows ile Sistem Tepsisinde Başlat"),
        ("Launches Fosheptic minimized to the Windows System Tray on sign-in.", "Oturum açıldığında Fosheptic'i Sistem Tepsisine küçültülmüş olarak başlatır."),
        ("Boot Tray: Off", "Açılış Tepsi: Kapalı"),
        ("Boot Tray: On", "Açılış Tepsi: Açık"),
        ("Show protected Windows system packages", "Korumalı Windows sistem paketlerini göster"),
        ("Allowlist Selected", "İzin Listesine Ekle"),
        ("Recycle Selected Files", "Dosyaları Geri Dönüşüme Taşı"),
        ("Clean Traces & Logs", "İz & Logları Temizle"),
        ("Go to Findings", "Bulgulara Git"),
        ("Select two scans and click Compare to see why the risk score changed and take action on new items.", "Risk skorunun neden değiştiğini görmek ve yeni öğeler üzerinde işlem yapmak için iki tarama seçip Karşılaştır'a tıklayın.")
    ];

    private static readonly Dictionary<string, string> EnToTr;
    private static readonly Dictionary<string, string> TrToEn;

    static UiLocalizer()
    {
        EnToTr = new Dictionary<string, string>(StringComparer.Ordinal);
        TrToEn = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (en, tr) in Pairs)
        {
            EnToTr.TryAdd(en, tr);
            TrToEn.TryAdd(tr, en);
        }
    }

    internal static string Translate(string? text, bool toTurkish)
    {
        if (string.IsNullOrEmpty(text)) return text ?? string.Empty;
        if (toTurkish)
            return EnToTr.TryGetValue(text, out var tr) ? tr : text;
        return TrToEn.TryGetValue(text, out var en) ? en : text;
    }

    internal static void ApplyToLogicalTree(DependencyObject root, bool toTurkish)
    {
        LocalizeNode(root, toTurkish);
        foreach (var child in LogicalTreeHelper.GetChildren(root))
        {
            if (child is DependencyObject dep)
                ApplyToLogicalTree(dep, toTurkish);
        }
    }

    private static void LocalizeNode(DependencyObject node, bool toTurkish)
    {
        switch (node)
        {
            case DataGrid dg:
                foreach (var col in dg.Columns)
                {
                    if (col.Header is string h)
                        col.Header = Translate(h, toTurkish);
                }
                break;
            case TextBox tb:
                if (tb.Tag is string placeholder)
                    tb.Tag = Translate(placeholder, toTurkish);
                break;
            case ButtonBase btn:
                if (btn.Content is string content)
                    btn.Content = Translate(content, toTurkish);
                break;
            case TextBlock txt:
                if (!string.IsNullOrEmpty(txt.Text))
                    txt.Text = Translate(txt.Text, toTurkish);
                break;
        }
    }
}
