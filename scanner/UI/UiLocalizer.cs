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
        ("EXECUTABLE PATH", "ÇALIŞTIRILABİLİR YOL")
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
