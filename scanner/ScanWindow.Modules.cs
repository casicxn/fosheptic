using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;
using Fosheptic.Scanner.UI;
using Microsoft.Win32;

namespace Fosheptic.Scanner;

public partial class ScanWindow
{
    private readonly AppSettings _settings = new();
    private readonly PerformanceOptimizer _perf = new();
    private readonly GpuFanControlService _gpuFanControl = new();

    private FileInspectionResult? _lastInspection;
    private IReadOnlyList<StartupEntry> _allStartupEntries = [];
    private DispatcherTimer? _healthTimer;
    private bool _perfLoaded;
    private bool _startupLoaded;
    private bool _healthSampling;
    private bool _healthRefreshPending;
    private bool _liveSamplingActive;
    private long _lastSparklineSeq = -1;
    private bool _suppressFanUiEvents;
    private int _draggedCurvePointIndex = -1;
    private int _fanMinSpeed = 30;
    private readonly Queue<double> _cpuHistory = new(32);
    private readonly Queue<double> _ramHistory = new(32);
    private readonly Queue<double> _gpuHistory = new(32);
    private readonly Queue<double> _diskHistory = new(32);
    private IReadOnlyList<DiskHealthInfo>? _lastDisksRef;
    private IReadOnlyList<SmartDiskSnapshot>? _lastSmartRef;
    private DateTimeOffset _lastSparklineSampleUtc = DateTimeOffset.MinValue;

    private void OnTopUpdatesClick(object sender, RoutedEventArgs args) => SwitchTab("updateshub");

    // =========================================================================
    // EN / TR LANGUAGE SWITCHER & PERSISTENCE (AppSettings — default "en")
    // =========================================================================

    private void InitializeLanguage()
    {
        UiText.Lang = _settings.GetLanguage();
        ApplyLanguage();
    }

    private void OnToggleLanguageClick(object sender, RoutedEventArgs args)
    {
        var next = UiText.IsEn ? "tr" : "en";
        UiText.Lang = next;
        _settings.SetLanguage(next);
        ApplyLanguage();

        if (_activeRecord is not null)
        {
            BindScanRecord(_activeRecord);
            RefreshHistoryList(selectId: _activeRecord.Id);
        }
        else
        {
            ShowEmptyOverviewState();
        }
        if (_perfLoaded) _ = RefreshPerformanceAsync();
        if (_privacyLoaded) _ = RefreshPrivacyAndHostsAsync();
        if (_startupLoaded) RefreshStartupList();
        if (_deepNetLoaded) ApplyLiveNetFilter();
        if (_deepDriversLoaded) ApplyDriverFilter();
        if (_deepProcLoaded) ApplyProcTreeFilter();
        if (_deepTweaksLoaded) ApplyDeepTweakFilter();
        RefreshBaselineStatus();
        RefreshAllowlistGrid();
        RefreshIntelGrid();
        if (PanelHealth.Visibility == Visibility.Visible) _ = RefreshHealthAsync();

        ShowToast(UiText.Pick("Dil Türkçe olarak ayarlandı.", "Language switched to English."));
    }

    internal void ApplyLanguage()
    {
        UiLocalizer.ApplyToLogicalTree(this, UiText.IsTurkish);
        _trayIcon?.UpdateLanguage();
        _commandDock?.UpdateLanguage();
        SyncCommandDockToggleUi();
        UpdateOverviewQuickCards();

        LangToggleButton.Content = UiText.IsEn ? "EN / TR" : "TR / EN";
        WelcomeSubtitleText.Text = UiText.Pick("Hoş geldiniz", "Welcome");
        EmptyStateTitle.Text = UiText.Pick("Henüz kayıtlı bir tarama bulunmuyor", "No saved scans yet");
        EmptyStateDesc.Text = UiText.Pick(
            "18 yerel Windows teşhis toplayıcısını ve 5 katmanlı dosya sınıflandırmasını çalıştırmak için aşağıdaki Tarama Yap düğmesini kullanabilir veya sol menüden Performans Merkezi, Sistem Sağlığı, Başlangıç Yöneticisi ve Dosya İnceleyici araçlarını hemen kullanabilirsiniz.",
            "Click Run Scan below to execute all 18 local Windows diagnostic collectors and 5-tier file classification, or use Performance Center, System Health, Startup Manager, and File Inspector right away.");
        BtnEmptyStartScan.Content = UiText.Pick("Tarama Yap", "Run Scan");
        BtnEmptyImportJson.Content = UiText.Pick("JSON İçe Aktar", "Import JSON");
        BtnQuickOverviewScan.Content = UiText.Pick("Hızlı Tarama Başlat", "Start Quick Scan");
        BtnQuickOverviewRam.Content = UiText.Pick("RAM Temizle", "Clean RAM");
        BtnQuickOverviewHealth.Content = UiText.Pick("Sistem Sağlığı", "System Health");
        BtnQuickOverviewAuto.Content = UiText.Pick("Oto-Boost", "Auto-Boost");
        CompactHeaderLabel.Text = UiText.Pick("YEREL SİSTEM TARAMASI", "LOCAL SYSTEM SCAN");
        CompactRetryButton.Content = UiText.Pick("Tekrar Dene", "Retry");

        BtnExportMenu.Content = UiText.Pick("Dışa Aktar ▾", "Export ▾");
        BtnExportHtml.Header = UiText.Pick("HTML Raporu İndir", "Export HTML Report");
        BtnExportMd.Header = UiText.Pick("Markdown İndir", "Export Markdown");
        BtnExportJson.Header = UiText.Pick("JSON İndir", "Export JSON");
        BtnExportRedacted.Header = UiText.Pick("Maskeli JSON İndir", "Export Redacted JSON");
        BtnImportJson.Header = UiText.Pick("JSON İçe Aktar...", "Import JSON...");
        BtnCheckUpdates.Content = UiText.Pick("Güncelle", "Updates");
        BtnTopUpdates.Content = UiText.Pick("Güncellemeler", "Updates");
        BtnTopUpdates.ToolTip = UiText.Pick("Sürücü, Windows ve Winget Güncellemeleri", "Driver, Windows & Winget Updates");
        LblNavThemeStudio.Text = UiText.Pick("Tema Stüdyosu", "Theme Studio");
        LblThemeStudioTitle.Text = UiText.Pick("Özel Tema Stüdyosu", "Custom Theme Studio");
        LblThemeStudioSub.Text = UiText.Pick(
            "Hazır temalardan seçin veya tüm renkleri, cam opaklığını ve arka plan parıltısını canlı olarak özelleştirin.",
            "Choose a curated preset or customize every color, glass opacity, and ambient glow in real time.");
        LblThemePresetsHeader.Text = UiText.Pick("HAZIR TEMALAR", "CURATED PRESETS");
        LblThemeColorsHeader.Text = UiText.Pick("ÖZEL RENKLER (CANLI ÖNİZLEME)", "CUSTOM COLORS (LIVE PREVIEW)");
        LblThemeEffectsHeader.Text = UiText.Pick("CAM & ORTAM PARILTISI", "GLASS & AMBIENT GLOW");
        BtnSaveCustomTheme.Content = UiText.Pick("Temayı Kaydet & Uygula", "Save & Apply Theme");
        BtnResetDefaultTheme.Content = UiText.Pick("Varsayılan (Carbon)", "Reset Default (Carbon)");
        BtnExportTheme.Content = UiText.Pick("JSON Dışa Aktar", "Export JSON");
        BtnImportTheme.Content = UiText.Pick("JSON İçe Aktar", "Import JSON");
        BtnHideToTray.Content = UiText.Pick("Tepsi", "Tray");
        RescanButton.Content = UiText.Pick("Tarama Yap", "Run Scan");

        SidebarFooterTitle.Text = "FOSHEPTIC PC MANAGER";
        SidebarFooterInfo.Text = UiText.Pick("18 Toplayıcı · 5 Katmanlı · %100 Yerel", "18 Collectors · 5-Tier Classifier · Local");

        LblCatScanResults.Text = UiText.Pick("TARAMA & SONUÇLAR", "SCAN & RESULTS");
        LblCatDeepDiag.Text = UiText.Pick("DERİN TEŞHİS", "DEEP DIAGNOSTICS");
        LblCatHistory.Text = UiText.Pick("GEÇMİŞ & BAZ", "HISTORY & BASELINE");
        LblCatSystem.Text = UiText.Pick("SİSTEM & PERFORMANS", "SYSTEM & PERFORMANCE");
        LblNavOverview.Text = UiText.Pick("Ana Sayfa", "Home");
        LblNavSecurityHub.Text = UiText.Pick("Güvenlik", "Security");
        LblNavCleanHub.Text = UiText.Pick("Temizlik & Onarım", "Clean & Repair");
        LblNavUpdatesHub.Text = UiText.Pick("Güncellemeler", "Updates");
        LblNavSystemHub.Text = UiText.Pick("Sistem & Performans", "System & Performance");
        LblNavFindings.Text = UiText.Pick("Güvenlik Uyarıları", "Security Alerts");
        LblNavEvidence.Text = UiText.Pick("Taranan Öğeler & Arama", "Scanned Items & Search");
        LblNavThirdParty.Text = UiText.Pick("3. Parti Yazılımlar", "3rd-Party Software");
        LblNavUsb.Text = UiText.Pick("USB & Harici Sürücüler", "USB & External Drives");
        LblNavIntel.Text = UiText.Pick("İmza Veritabanı & Kılavuz", "Signature DB & Guide");
        LblNavHistory.Text = UiText.Pick("Tarama Geçmişi", "Scan History");
        LblNavDiff.Text = UiText.Pick("Tarama Karşılaştır", "Compare Scans");
        LblNavInspector.Text = UiText.Pick("Dosya İnceleyici", "File Inspector");
        LblNavDeepInspect.Text = UiText.Pick("Derin İnceleme", "Deep Inspect");

        LblNavPerformance.Text = UiText.Pick("Performans & Temizlik", "Performance & Cleaners");
        LblNavDeepTweaks.Text = UiText.Pick("Derin PC Ayarları", "Deep PC Tweaks");
        LblNavStartup.Text = UiText.Pick("Başlangıç Yöneticisi", "Startup Manager");
        LblNavHealth.Text = UiText.Pick("Sistem Sağlığı", "System Health");
        LblNavSecurityCenter.Text = UiText.Pick("Güvenlik & Virüs Merkezi", "Security & Virus Center");
        LblNavAntiCheat.Text = UiText.Pick("Sistem Bütünlüğü & Kalıntılar", "System Integrity & Remnants");
        LblNavStorageRepair.Text = UiText.Pick("Depolama & Onarım", "Storage & Repair");
        LblNavNetGameDiag.Text = UiText.Pick("Ağ, Oyun & Çökme", "Network, Game & Crash");
        LblNavProSuite.Text = UiText.Pick("Pro Guard & Araçlar", "Pro Guard & Tools");

        LblKpiEvidence.Text = UiText.Pick("TOPLAM KANIT", "TOTAL EVIDENCE");
        LblKpiIndicators.Text = UiText.Pick("ANOMALİ & GÖSTERGELER", "ANOMALIES & INDICATORS");
        LblKpiCollectors.Text = UiText.Pick("TOPLAYICILAR", "COLLECTORS");
        LblKpiCollectorsSub.Text = UiText.Pick("Yerel teşhis kaynakları", "Local diagnostic sources");
        LblKpiDuration.Text = UiText.Pick("TARAMA SÜRESİ", "SCAN DURATION");
        BtnCopySummary.Content = UiText.Pick("Özeti Kopyala", "Copy Summary");
        BtnJumpFindings.Content = UiText.Pick("Bulguları İncele", "Review Findings");
        LblTopFindings.Text = UiText.Pick("ÖNE ÇIKAN ANOMALİ & BULGULAR", "TOP ANOMALIES & FINDINGS");
        LblCollectorMatrix.Text = UiText.Pick("TOPLAYICI SAĞLIK MATRİSİ (18 KAYNAK)", "COLLECTOR HEALTH MATRIX (18 SOURCES)");

        LblDiffBaseline.Text = UiText.Pick("Baz Tarama:", "Baseline Scan:");
        LblDiffTarget.Text = UiText.Pick("Hedef Tarama:", "Target Scan:");
        BtnRunDiff.Content = UiText.Pick("Karşılaştır", "Compare");
        LblDiffRiskDelta.Text = UiText.Pick("RİSK FARKI", "RISK DELTA");
        LblDiffVerdict.Text = UiText.Pick("KARAR DEĞİŞİMİ", "VERDICT CHANGE");
        LblDiffAdded.Text = UiText.Pick("EKLENEN / KALDIRILAN", "ADDED / REMOVED");
        LblDiffIndDelta.Text = UiText.Pick("YENİ / ÇÖZÜLEN GÖSTERGE", "NEW / RESOLVED INDICATORS");
        LblDiffCollectors.Text = UiText.Pick("TOPLAYICI DEĞİŞİMLERİ", "COLLECTOR CHANGES");

        LblInspectorDropTitle.Text = UiText.Pick("Herhangi bir dosyayı buraya sürükleyip bırakın", "Drag & drop any file here to inspect");
        LblInspectorDropSub.Text = UiText.Pick(
            "5 katmanlı sınıflandırma, SHA-256 / MD5 özeti, dijital imza güveni, PE entropi/packer analizi, disk bütünlüğü ve imza eşleşmesi anında hesaplanır.",
            "Instantly computes 5-tier classification, SHA-256 / MD5 hashes, digital signature trust, PE entropy/packer heuristics, disk integrity, and signature matches.");
        BtnInspectorBrowse.Content = UiText.Pick("Dosya Seç...", "Browse File...");
        BtnInspCopySha.Content = UiText.Pick("SHA-256 Kopyala", "Copy SHA-256");
        BtnInspOpenFolder.Content = UiText.Pick("Klasörde Göster", "Show in Folder");
        BtnInspVirusTotal.Content = UiText.Pick("VirusTotal'da Aç", "Open on VirusTotal");

        LblPerfHeader.Text = UiText.Pick("PERFORMANS & OPTİMİZASYON MERKEZİ", "PERFORMANCE & OPTIMIZATION CENTER");
        BtnPerfRefresh.Content = UiText.Pick("Yenile", "Refresh");
        BtnPerfRestore.Content = UiText.Pick("Yedekten Geri Al (1-Tık)", "1-Click Restore Backup");
        LblPerfCacheTitle.Text = UiText.Pick("GÜVENLİ WINDOWS & GPU ÖNBELLEK TEMİZLEYİCİ", "SAFE WINDOWS & GPU CACHE CLEANER");
        LblPerfCacheNote.Text = UiText.Pick(
            "Yalnızca yeniden oluşturulabilen geçici dosyaları, gölgelendirici önbelleklerini ve çökme dökümlerini temizler. Kullanımdaki dosyalar güvenle atlanır; sistem klasörleri korunur.",
            "Deletes only regenerable temporary files, shader caches, and crash dumps. Locked files in use are safely skipped; system directories are strictly protected.");
        BtnCleanCaches.Content = UiText.Pick("Önbellekleri Temizle", "Clean Caches");
        ChkProtectGameCaches.Content = UiText.Pick(
            "Oyun ve GPU Shader önbelleklerini koru (DirectX / NVIDIA / AMD / Intel)",
            "Protect Game & GPU Shader Caches (DirectX / NVIDIA / AMD / Intel)");
        ChkDeepProtectGameCaches.Content = UiText.Pick(
            "Oyun ve GPU Shader önbelleklerini koru (hariç tutulanlar otomatik işaretsiz gelir)",
            "Protect Game & GPU Shader Caches (auto-uncheck protected & excluded apps)");
        BtnAddCacheExclusion.Content = UiText.Pick("Hariç Tut", "Exclude App/Path");
        BtnBrowseCacheExclusion.Content = UiText.Pick("Klasör...", "Folder...");
        CacheExclusionInput.ToolTip = UiText.Pick(
            "Silinmesini istemediğiniz program veya klasör adı yazın (örn: Discord, FiveM, Steam)",
            "Type an app or folder name to exclude (e.g. Discord, FiveM, Steam)");
        LblPerfPower.Text = UiText.Pick("WINDOWS GÜÇ PLANI", "WINDOWS POWER PLAN");
        LblPerfPowerNote.Text = UiText.Pick(
            "CPU frekans gecikmesini azaltmak için powercfg.exe ile etkin güç planını değiştirir. 1-Tık Geri Al ile önceki plana dönülür.",
            "Changes the active power scheme via powercfg.exe to reduce CPU frequency scaling latency. Reverted automatically by 1-Click Restore.");
        BtnPlanBalanced.Content = UiText.Pick("Dengeli (Balanced)", "Balanced");
        BtnPlanHigh.Content = UiText.Pick("Yüksek Performans", "High Performance");
        BtnPlanUltimate.Content = UiText.Pick("Nihai Performans", "Ultimate Performance");
        LblPerfGaming.Text = UiText.Pick("WINDOWS GPU & ZAMANLAMA", "WINDOWS GPU & SCHEDULING");
        LblPerfGameModeNote.Text = UiText.Pick(
            "Tam ekran yüklerde arka plan bildirimlerini ve güncellemeleri bastırmak için HKCU\\...\\GameBar\\AutoGameModeEnabled değerini ayarlar. 1-Tık Geri Al ile geri alınabilir.",
            "Sets HKCU\\Software\\Microsoft\\GameBar\\AutoGameModeEnabled to suppress background Windows Update restarts & notifications during fullscreen workloads. Restorable via 1-Click Restore.");
        LblPerfHagsNote.Text = UiText.Pick(
            "GPU kare zamanlamasını donanıma aktarmak için HKLM\\...\\GraphicsDrivers\\HwSchMode değerini ayarlar (Yönetici + yeniden başlatma gerekir). 1-Tık Geri Al ile geri alınabilir.",
            "Sets HKLM\\...\\GraphicsDrivers\\HwSchMode (requires Admin & reboot) to offload GPU frame scheduling to the GPU processor. Restorable via 1-Click Restore.");
        LblPerfLive.Text = UiText.Pick("ANLIK BELLEK & DNS BAKIMI", "LIVE MEMORY & DNS MAINTENANCE");
        BtnTrimRam.Content = UiText.Pick("RAM Çalışma Kümesini Temizle", "Trim RAM Working Sets");
        LblPerfRamNote.Text = UiText.Pick(
            "Boştaki kullanıcı işlemlerinin çalışma kümesini EmptyWorkingSet ile serbest bırakarak kullanılabilir RAM'i anında artırır (zararsız, yeniden başlatma gerekmez).",
            "Calls EmptyWorkingSet on safe user processes to release idle committed RAM back to Windows immediately (non-destructive, no reboot).");
        BtnFlushDnsPerf.Content = UiText.Pick("DNS Önbelleğini Temizle", "Flush DNS Resolver Cache");
        LblPerfDnsNote.Text = UiText.Pick(
            "Eski yerel DNS kayıtlarını temizlemek için ipconfig.exe /flushdns komutunu çalıştırır.",
            "Runs ipconfig.exe /flushdns to clear stale local DNS entries and resolve stale hostname lookups.");

        BtnStartupRefresh.Content = UiText.Pick("Yenile", "Refresh");
        BtnStartupToggle.Content = UiText.Pick("Etkinleştir / Devre Dışı Bırak", "Enable / Disable");

        BtnHealthRefresh.Content = UiText.Pick("Anlık Yenile", "Refresh Now");
        HealthLiveBadge.Text = UiText.Pick("CANLI · 1sn", "LIVE · 1s");
        LblHealthGpuTemp.Text = UiText.Pick("EKRAN KARTI", "GPU");
        LblHealthCpuTemp.Text = UiText.Pick("DİSK & SICAKLIK", "DISK & THERMAL");
        LblHealthSecurity.Text = UiText.Pick("GÜVENLİK DURUŞU (DONANIM & OS)", "SECURITY POSTURE (HARDWARE & OS)");
        LblHealthDisks.Text = UiText.Pick("SABİT DİSKLER", "FIXED DISKS");

        LblRescanTag.Text = UiText.Pick("YENİ TARAMA ONAYI", "NEW SCAN CONFIRMATION");
        LblRescanPrompt.Text = UiText.Pick("Yeni tarama başlatılacak. Onaylıyor musunuz?", "A new scan will start. Do you confirm?");
        LblRescanDesc.Text = UiText.Pick(
            "Pencere kompakt tarama moduna geçecek, 18 yerel Windows teşhis toplayıcısı çalıştırılacak ve sonuç yerel geçmişe kaydedilecektir.",
            "The window will switch to compact scan mode, run all 18 local Windows diagnostic collectors, and save the fresh result to local history.");
        BtnRescanCancel.Content = UiText.Pick("Vazgeç", "Cancel");
        BtnRescanConfirm.Content = UiText.Pick("Onayla ve Tara", "Confirm & Scan");
    }

    private void OnExportMenuClick(object sender, RoutedEventArgs args)
    {
        if (BtnExportMenu.ContextMenu is null) return;
        BtnExportMenu.ContextMenu.PlacementTarget = BtnExportMenu;
        BtnExportMenu.ContextMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        BtnExportMenu.ContextMenu.IsOpen = true;
    }

    // =========================================================================
    // HTML & MARKDOWN EXPORT (ReportExporter)
    // =========================================================================

    private void OnExportHtmlClick(object sender, RoutedEventArgs args)
    {
        if (_activeRecord is null) return;
        var dlg = new SaveFileDialog
        {
            Title = UiText.Pick("HTML Raporu Dışa Aktar", "Export HTML Report"),
            Filter = "HTML (*.html)|*.html",
            DefaultExt = ".html",
            FileName = $"fosheptic-report-{_activeRecord.Id}.html"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            ReportExporter.ExportHtmlToFile(_activeRecord, dlg.FileName, UiText.Lang);
            ShowToast(UiText.Pick("HTML raporu dışa aktarıldı.", "HTML report exported."));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("Dışa aktarma hatası", "Export error")}: {ex.Message}");
        }
    }

    private void OnExportMdClick(object sender, RoutedEventArgs args)
    {
        if (_activeRecord is null) return;
        var dlg = new SaveFileDialog
        {
            Title = UiText.Pick("Markdown Raporu Dışa Aktar", "Export Markdown Report"),
            Filter = "Markdown (*.md)|*.md",
            DefaultExt = ".md",
            FileName = $"fosheptic-report-{_activeRecord.Id}.md"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            ReportExporter.ExportMarkdownToFile(_activeRecord, dlg.FileName, UiText.Lang);
            ShowToast(UiText.Pick("Markdown raporu dışa aktarıldı.", "Markdown report exported."));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("Dışa aktarma hatası", "Export error")}: {ex.Message}");
        }
    }

    // =========================================================================
    // TAB 8: COMPARE SCANS (ScanDiffer)
    // =========================================================================

    private void SyncDiffCombos(IReadOnlyList<ScanHistoryItemVm> summaries)
    {
        DiffBaselineCombo.ItemsSource = summaries;
        DiffTargetCombo.ItemsSource = summaries;
        if (summaries.Count >= 2)
        {
            DiffTargetCombo.SelectedIndex = 0;
            DiffBaselineCombo.SelectedIndex = 1;
        }
        else if (summaries.Count == 1)
        {
            DiffTargetCombo.SelectedIndex = 0;
            DiffBaselineCombo.SelectedIndex = 0;
        }
    }

    private void OnCompareScansClick(object sender, RoutedEventArgs args)
    {
        if (DiffBaselineCombo.SelectedItem is not ScanHistoryItemVm baseVm ||
            DiffTargetCombo.SelectedItem is not ScanHistoryItemVm targetVm)
        {
            ShowToast(UiText.Pick("Karşılaştırma için iki tarama seçin.", "Select two scans to compare."));
            return;
        }

        var baseline = _store.Load(baseVm.Id);
        var target = _store.Load(targetVm.Id);
        if (baseline is null || target is null)
        {
            ShowToast(UiText.Pick("Seçili tarama kayıtları yüklenemedi.", "Could not load selected scans."));
            return;
        }

        var diff = ScanDiffer.Compare(baseline, target);
        var sign = diff.RiskScoreDelta > 0 ? "+" : string.Empty;
        DiffRiskDeltaText.Text = $"{sign}{diff.RiskScoreDelta} ({diff.BaselineRiskScore} → {diff.TargetRiskScore})";
        DiffVerdictChangeText.Text = diff.VerdictChanged
            ? $"{diff.BaselineVerdict} → {diff.TargetVerdict}"
            : $"{diff.TargetVerdict} ({UiText.Pick("Değişmedi", "Unchanged")})";
        DiffEvidenceDeltaText.Text = $"+{diff.AddedEvidence.Count} / -{diff.RemovedEvidence.Count}";
        DiffIndicatorDeltaText.Text = $"+{diff.NewIndicators.Count} / -{diff.ResolvedIndicators.Count}";

        var rows = new List<DiffEvidenceVm>();
        foreach (var e in diff.AddedEvidence) rows.Add(DiffEvidenceVm.From(e, added: true));
        foreach (var e in diff.RemovedEvidence) rows.Add(DiffEvidenceVm.From(e, added: false));
        DiffEvidenceGrid.ItemsSource = rows;
        DiffCollectorsGrid.ItemsSource = diff.CollectorChanges.Select(CollectorDeltaVm.From).ToList();

        var topNew = diff.NewIndicators.Take(3).Select(i => i.Title).ToList();
        var topHint = topNew.Count > 0 ? $" ({string.Join(", ", topNew)})" : string.Empty;
        DiffExplanationText.Text = UiText.Pick(
            $"Risk farkı: {sign}{diff.RiskScoreDelta} ({diff.BaselineRiskScore} → {diff.TargetRiskScore}). {diff.NewIndicators.Count} yeni gösterge{topHint}, {diff.ResolvedIndicators.Count} çözülen gösterge; +{diff.AddedEvidence.Count} eklenen / -{diff.RemovedEvidence.Count} kaldırılan kanıt. Aşağıdan öğe seçip izin listesine ekleyebilir, geri dönüşüme taşıyabilir veya izleri temizleyebilirsiniz.",
            $"Risk delta: {sign}{diff.RiskScoreDelta} ({diff.BaselineRiskScore} → {diff.TargetRiskScore}). {diff.NewIndicators.Count} new indicator(s){topHint}, {diff.ResolvedIndicators.Count} resolved; +{diff.AddedEvidence.Count} added / -{diff.RemovedEvidence.Count} removed evidence. Select rows below to allowlist, recycle, or clean traces.");

        ShowToast(UiText.Pick("Tarama karşılaştırması güncellendi.", "Scan comparison updated."));
    }

    private void OnDiffAllowlistSelectedClick(object sender, RoutedEventArgs args)
    {
        var selected = DiffEvidenceGrid.SelectedItems.OfType<DiffEvidenceVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Önce karşılaştırma tablosundan satır seçin.", "Select row(s) in the diff table first."));
            return;
        }
        var added = 0;
        foreach (var row in selected)
        {
            var path = !string.IsNullOrWhiteSpace(row.FullPath) && row.FullPath != "—" ? row.FullPath : null;
            if (!string.IsNullOrWhiteSpace(path))
            {
                _allowlistStore.AddRule(AllowlistRuleKind.PathPrefix, path, $"Diff: {row.Name}");
                added++;
            }
        }
        RefreshAllowlistGrid();
        ShowToast(UiText.Pick($"{added} öğe izin listesine eklendi.", $"Added {added} item(s) to allowlist."));
    }

    private void OnDiffRecycleSelectedClick(object sender, RoutedEventArgs args)
    {
        var selected = DiffEvidenceGrid.SelectedItems.OfType<DiffEvidenceVm>().ToList();
        var paths = selected.Select(r => r.FullPath).Where(p => FindingCleaner.CanSafelyClean(p, out _)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (paths.Count == 0)
        {
            ShowToast(UiText.Pick("Seçili satırlarda geri dönüşüme taşınabilir dosya yok.", "No safely recyclable files in selection."));
            return;
        }
        var moved = paths.Count(p => FindingCleaner.MoveFindingToRecycleBin(p).Success);
        ShowToast(UiText.Pick($"{moved}/{paths.Count} dosya geri dönüşüme taşındı.", $"Moved {moved}/{paths.Count} file(s) to Recycle Bin."));
    }

    private void OnDiffCleanLogsSelectedClick(object sender, RoutedEventArgs args)
    {
        var selected = DiffEvidenceGrid.SelectedItems.OfType<DiffEvidenceVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Önce karşılaştırma tablosundan satır seçin.", "Select row(s) in the diff table first."));
            return;
        }
        var resetUsn = AskResetUsnJournalIfNeeded(selected.Select(r => ((string?)null, (string?)r.SourceLabel)));
        var targets = selected.Select(r => new FindingTraceTarget(
            !string.IsNullOrWhiteSpace(r.FullPath) && r.FullPath != "—" ? r.FullPath : null,
            r.Name,
            r.SourceLabel)).ToList();
        var batchRes = FindingCleaner.CleanFindingTracesBatch(targets, resetUsn);
        if (batchRes.ClearedKeys.Count > 0)
            _store.RemoveItemsFromAllStoredScans(batchRes.ClearedKeys);
        ReloadActiveRecordAfterStoreClean();
        ShowToast(UiText.Pick($"{batchRes.CleanedItemsCount} iz temizlendi.", $"Cleaned {batchRes.CleanedItemsCount} trace(s)."));
    }

    // =========================================================================
    // TAB 9: FILE INSPECTOR (Drag & Drop + 5-Tier Classification)
    // =========================================================================

    private void OnInspectorDragOver(object sender, DragEventArgs args)
    {
        if (args.Data.GetDataPresent(DataFormats.FileDrop))
        {
            args.Effects = DragDropEffects.Copy;
            InspectorDropZone.BorderBrush = (Brush)FindResource("AccentMetallicBrush");
        }
        else
        {
            args.Effects = DragDropEffects.None;
        }
        args.Handled = true;
    }

    private void OnInspectorDrop(object sender, DragEventArgs args)
    {
        InspectorDropZone.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#323236")!);
        if (!args.Data.GetDataPresent(DataFormats.FileDrop)) return;
        if (args.Data.GetData(DataFormats.FileDrop) is not string[] files || files.Length == 0) return;
        _ = InspectFilePathAsync(files[0]);
    }

    private void OnInspectorBrowseClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog
        {
            Title = UiText.Pick("İncelenecek Dosyayı Seçin", "Select File to Inspect"),
            Filter = "All Files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) != true) return;
        _ = InspectFilePathAsync(dlg.FileName);
    }

    private async Task InspectFilePathAsync(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            ShowToast(UiText.Pick("Geçerli bir dosya seçilmedi.", "Please select a valid file."));
            return;
        }

        try
        {
            var result = await Task.Run(() => FileInspector.Inspect(path));
            _lastInspection = result;

            var cls = ShellHelpers.GetClassificationVisual(result.Classification.ToString());
            var guidance = SmartTriage.GetPlainSafetyGuidance(result.Classification, UiText.IsTurkish);
            InspFileName.Text = result.FileName;
            InspClassPill.Background = cls.Bg;
            InspClassPill.BorderBrush = cls.Border;
            InspClassText.Text = guidance.SafetyBadge;
            InspClassText.Foreground = cls.Fg;
            InspClassReason.Text = $"{guidance.PlainExplanation}  ·  {result.ClassificationReason}";
            InspFullPath.Text = result.FullPath;

            InspSizeText.Text = ShellHelpers.FormatBytes(result.SizeBytes);
            InspDatesText.Text = $"{UiText.Pick("Oluşturma", "Created")}: {ShellHelpers.FormatTimestamp(result.CreatedUtc)}\n{UiText.Pick("Değiştirme", "Modified")}: {ShellHelpers.FormatTimestamp(result.ModifiedUtc)}";

            InspTrustText.Text = SmartTriage.SignatureLabel(result.TrustStatus);
            InspSignerText.Text = string.IsNullOrWhiteSpace(result.Signer)
                ? UiText.Pick("Yayıncı imzası yok", "No publisher signature")
                : result.Signer;

            if (result.Heuristics is { } h)
            {
                var entropy = h.MaxSectionEntropy.ToString("0.00", CultureInfo.InvariantCulture);
                var packer = string.IsNullOrWhiteSpace(h.PackerSection) ? UiText.Pick("Yok", "None") : h.PackerSection;
                var rules = string.IsNullOrWhiteSpace(h.SafeRuleSummary) ? string.Empty : $" · {h.SafeRuleSummary}";
                InspHeuristicsText.Text = $"{UiText.Pick("Maks Entropi", "Max Entropy")}: {entropy} · Packer: {packer}{rules}";
            }
            else
            {
                InspHeuristicsText.Text = UiText.Pick("PE ikili dosyası değil veya heuristik bulgu yok.", "Not a PE binary or no heuristic findings.");
            }

            InspTamperText.Text = result.DiskTamper is { } tamper
                ? $"{UiText.Pick("Disk bütünlük notu", "Disk integrity note")}: {tamper.Detail}"
                : UiText.Pick("Disk bütünlük anomalisi saptanmadı.", "No disk tamper anomalies detected.");

            InspSha256Text.Text = $"SHA-256: {result.Sha256}";
            InspMd5Text.Text = $"MD5:     {result.Md5}";

            if (result.IntelMatches.Count > 0)
            {
                InspIntelMatchesText.Text = string.Join(" · ", result.IntelMatches.Select(m => $"{m.Name} [{m.CategoryLabel}]"));
                InspIntelMatchesText.Foreground = (Brush)FindResource("StatusDangerFg");
            }
            else
            {
                InspIntelMatchesText.Text = UiText.Pick("Yerel imza veritabanında eşleşme bulunmadı.", "No matches in the local signature database.");
                InspIntelMatchesText.Foreground = (Brush)FindResource("StatusCleanFg");
            }

            UpdatePeDeepProfileUi(result);
            UpdateRecycleButtonState(BtnInspRecycle, result.FullPath, result.Classification);
            InspectorResultCard.Visibility = Visibility.Visible;
            ShowToast(UiText.Pick("Dosya analizi tamamlandı.", "File inspection completed."));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("İnceleme hatası", "Inspection error")}: {ex.Message}");
        }
    }

    private void OnInspectorCopyShaClick(object sender, RoutedEventArgs args)
    {
        if (ShellHelpers.TryCopyText(_lastInspection?.Sha256))
            ShowToast(UiText.Pick("SHA-256 özeti panoya kopyalandı.", "SHA-256 copied to clipboard."));
    }

    private void OnInspectorOpenFolderClick(object sender, RoutedEventArgs args)
    {
        if (!ShellHelpers.OpenInExplorer(_lastInspection?.FullPath))
            ShowToast(UiText.Pick("Dosya konumu açılamadı.", "Could not open file location."));
    }

    private void OnInspectorVirusTotalClick(object sender, RoutedEventArgs args)
    {
        if (!ShellHelpers.OpenHttpsUrl(_lastInspection?.VirusTotalUrl))
            ShowToast(UiText.Pick("VirusTotal bağlantısı açılamadı.", "Could not open VirusTotal URL."));
    }

    // =========================================================================
    // TAB 10: PERFORMANCE CENTER (PerformanceOptimizer — DE-FIVEMIZED)
    // =========================================================================

    private bool _suppressCacheProtectionEvents;

    private void SyncCacheProtectionUi(AppSettingsData? settings = null)
    {
        var cfg = settings ?? _settings.Load();
        _suppressCacheProtectionEvents = true;
        try
        {
            ChkProtectGameCaches.IsChecked = cfg.ProtectGameShaderCaches;
            ChkDeepProtectGameCaches.IsChecked = cfg.ProtectGameShaderCaches;
        }
        finally
        {
            _suppressCacheProtectionEvents = false;
        }

        CacheExclusionChipsPanel.Children.Clear();
        if (cfg.ExcludedCacheEntries.Count == 0)
        {
            CacheExclusionChipsPanel.Visibility = Visibility.Collapsed;
            return;
        }

        CacheExclusionChipsPanel.Visibility = Visibility.Visible;
        foreach (var entry in cfg.ExcludedCacheEntries)
        {
            var term = entry;
            var btn = new Button
            {
                Content = $"{term}  ×",
                Style = (Style)FindResource("GhostButton"),
                Padding = new Thickness(9, 2, 9, 2),
                MinHeight = 24,
                FontSize = 11,
                Margin = new Thickness(0, 0, 6, 4),
                ToolTip = UiText.Pick("Hariç tutmadan kaldır", "Remove exclusion")
            };
            btn.Click += async (_, _) =>
            {
                var updated = _settings.Update(s => s with
                {
                    ExcludedCacheEntries = s.ExcludedCacheEntries
                        .Where(x => !x.Equals(term, StringComparison.OrdinalIgnoreCase))
                        .ToList()
                });
                SyncCacheProtectionUi(updated);
                await RefreshPerformanceAsync();
                if (DeepCleanTargetsGrid.ItemsSource is not null)
                    OnDeepCleanPreviewClick(this, new RoutedEventArgs());
            };
            CacheExclusionChipsPanel.Children.Add(btn);
        }
    }

    private async void OnCacheProtectionChanged(object sender, RoutedEventArgs args)
    {
        if (_suppressCacheProtectionEvents || !IsLoaded) return;
        var protect = ReferenceEquals(sender, ChkDeepProtectGameCaches)
            ? ChkDeepProtectGameCaches.IsChecked == true
            : ChkProtectGameCaches.IsChecked == true;

        var updated = _settings.Update(s => s with { ProtectGameShaderCaches = protect });
        SyncCacheProtectionUi(updated);
        await RefreshPerformanceAsync();
        if (DeepCleanTargetsGrid.ItemsSource is not null)
            OnDeepCleanPreviewClick(this, new RoutedEventArgs());
        ShowToast(UiText.Pick(
            protect ? "Oyun ve GPU Shader önbellekleri koruma altına alındı." : "Oyun/Shader önbellek koruması kapatıldı.",
            protect ? "Game & GPU Shader caches are now protected." : "Game/Shader cache protection disabled."));
    }

    private async void OnAddCacheExclusionClick(object sender, RoutedEventArgs args)
    {
        var raw = CacheExclusionInput.Text?.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            ShowToast(UiText.Pick("Hariç tutulacak program veya klasör adı yazın.", "Enter an app or folder name to exclude."));
            return;
        }
        var updated = _settings.Update(s => s with
        {
            ExcludedCacheEntries = CacheExclusionPolicy.NormalizeExclusions(s.ExcludedCacheEntries.Append(raw))
        });
        CacheExclusionInput.Clear();
        SyncCacheProtectionUi(updated);
        await RefreshPerformanceAsync();
        if (DeepCleanTargetsGrid.ItemsSource is not null)
            OnDeepCleanPreviewClick(this, new RoutedEventArgs());
        ShowToast(UiText.Pick($"'{raw}' önbellek temizliğinden hariç tutuldu.", $"Excluded '{raw}' from cache cleaning."));
    }

    private async void OnBrowseCacheExclusionClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog
        {
            Title = UiText.Pick("Önbelleği Korunacak Klasörü Seçin", "Select Folder to Exclude from Cache Cleaning")
        };
        if (dlg.ShowDialog(this) != true || string.IsNullOrWhiteSpace(dlg.FolderName))
            return;

        var updated = _settings.Update(s => s with
        {
            ExcludedCacheEntries = CacheExclusionPolicy.NormalizeExclusions(s.ExcludedCacheEntries.Append(dlg.FolderName))
        });
        SyncCacheProtectionUi(updated);
        await RefreshPerformanceAsync();
        if (DeepCleanTargetsGrid.ItemsSource is not null)
            OnDeepCleanPreviewClick(this, new RoutedEventArgs());
        ShowToast(UiText.Pick($"Klasör hariç tutuldu: {dlg.FolderName}", $"Excluded folder: {dlg.FolderName}"));
    }

    private async Task RefreshPerformanceAsync()
    {
        _perfLoaded = true;
        var cfg = _settings.Load();
        SyncCacheProtectionUi(cfg);
        var status = await Task.Run(() => _perf.GetStatus());

        PerfCacheGrid.ItemsSource = status.Caches.Select(c =>
        {
            var isProtected = CacheExclusionPolicy.IsExcluded(c.Id, c.Label, null, c.Path, cfg.ProtectGameShaderCaches, cfg.ExcludedCacheEntries);
            return CacheCategoryVm.From(c, isProtected);
        }).ToList();
        var totalBytes = status.Caches.Sum(c => c.Bytes);
        var totalFiles = status.Caches.Sum(c => c.FileCount);
        PerfCacheTotalText.Text = UiText.Pick(
            $"Temizlenebilir toplam: {ShellHelpers.FormatBytes(totalBytes)} ({totalFiles} dosya)",
            $"Reclaimable total: {ShellHelpers.FormatBytes(totalBytes)} ({totalFiles} files)");

        var activePlan = status.PowerPlans.FirstOrDefault(p => p.IsActive);
        PerfActivePlanText.Text = activePlan is null
            ? UiText.Pick("Bilinmiyor", "Unknown")
            : activePlan.Name;

        PerfGameModeStateText.Text = status.GameModeEnabled switch
        {
            true => UiText.Pick("Açık (Etkin)", "Enabled"),
            false => UiText.Pick("Kapalı", "Disabled"),
            null => UiText.Pick("Varsayılan", "Default")
        };

        PerfHagsStateText.Text = status.HagsEnabled switch
        {
            true => UiText.Pick("Açık (Etkin)", "Enabled"),
            false => UiText.Pick("Kapalı", "Disabled"),
            null => UiText.Pick("Desteklenmiyor / Varsayılan", "Unavailable / Default")
        };

        BtnPerfRestore.IsEnabled = status.HasBackup;
        PerfBackupStatusText.Text = status.HasBackup && status.Backup is not null
            ? UiText.Pick(
                $"Yedek mevcut ({ShellHelpers.FormatTimestamp(status.Backup.SavedAt)}) — 1-Tık Geri Al ile Güç Planı, Game Mode ve HAGS önceki değerlerine döndürülür.",
                $"Backup saved ({ShellHelpers.FormatTimestamp(status.Backup.SavedAt)}) — 1-Click Restore reverts Power Plan, Game Mode, and HAGS to your saved baseline.")
            : UiText.Pick(
                "Güç Planı, Game Mode veya HAGS değiştirilmeden önce mevcut ayarlarınız otomatik olarak yedeklenir.",
                "Before changing Power Plan, Game Mode, or HAGS, Fosheptic automatically saves a backup so you can revert in 1 click.");
    }

    private void OnPerfRefreshClick(object sender, RoutedEventArgs args) => _ = RefreshPerformanceAsync();

    private async void OnPerfCleanCachesClick(object sender, RoutedEventArgs args)
    {
        var selectedIds = (PerfCacheGrid.ItemsSource as IEnumerable<CacheCategoryVm>)?
            .Where(c => c.IsSelected)
            .Select(c => c.Id)
            .ToList();
        if (selectedIds is not null && selectedIds.Count == 0)
        {
            ShowToast(UiText.Pick("Temizlenecek en az bir kategori seçin (korunan oyun önbellekleri atlanır).", "Select at least one cache category to clean (protected game caches stay safe)."));
            return;
        }

        var cfg = _settings.Load();
        BtnCleanCaches.IsEnabled = false;
        try
        {
            var res = await Task.Run(() => _perf.CleanCaches(selectedIds, cfg.ProtectGameShaderCaches, cfg.ExcludedCacheEntries));
            await RefreshPerformanceAsync();
            ShowToast(UiText.Pick(
                $"Önbellek temizlendi: {ShellHelpers.FormatBytes(res.FreedBytes)} ({res.DeletedFiles} dosya).",
                $"Caches cleaned: {ShellHelpers.FormatBytes(res.FreedBytes)} ({res.DeletedFiles} files)."));
        }
        finally
        {
            BtnCleanCaches.IsEnabled = true;
        }
    }

    private async void OnPerfBalancedClick(object sender, RoutedEventArgs args) => await ApplyPowerPlanPresetAsync("balanced");
    private async void OnPerfHighClick(object sender, RoutedEventArgs args) => await ApplyPowerPlanPresetAsync("high");
    private async void OnPerfUltimateClick(object sender, RoutedEventArgs args) => await ApplyPowerPlanPresetAsync("ultimate");

    private async Task ApplyPowerPlanPresetAsync(string preset)
    {
        var outcome = await Task.Run(() => _perf.ActivatePresetPlan(preset));
        await RefreshPerformanceAsync();
        ShowToast(outcome.Message);
    }

    private async void OnPerfToggleGameModeClick(object sender, RoutedEventArgs args)
    {
        var current = await Task.Run(() => PerformanceOptimizer.GetGameModeEnabled()) ?? false;
        var outcome = await Task.Run(() => _perf.SetGameMode(!current));
        await RefreshPerformanceAsync();
        ShowToast(outcome.Message);
    }

    private async void OnPerfToggleHagsClick(object sender, RoutedEventArgs args)
    {
        var current = await Task.Run(() => PerformanceOptimizer.GetHagsEnabled()) ?? false;
        var outcome = await Task.Run(() => _perf.SetHags(!current));
        await RefreshPerformanceAsync();
        ShowToast(outcome.Message);
    }

    private async void OnPerfTrimRamClick(object sender, RoutedEventArgs args)
    {
        var res = await Task.Run(() => PerformanceOptimizer.TrimWorkingSets());
        PerfLiveResultText.Text = UiText.Pick(
            $"RAM temizlendi: {ShellHelpers.FormatBytes(res.FreedWorkingSetBytes)} ({res.ProcessesTrimmed} işlem).",
            $"RAM trimmed: {ShellHelpers.FormatBytes(res.FreedWorkingSetBytes)} ({res.ProcessesTrimmed} processes).");
        ShowToast(PerfLiveResultText.Text);
    }

    private async void OnPerfFlushDnsClick(object sender, RoutedEventArgs args)
    {
        var outcome = await PerformanceOptimizer.FlushDnsCacheAsync();
        PerfLiveResultText.Text = outcome.Message;
        ShowToast(outcome.Message);
    }

    private async void OnPerfRestoreBackupClick(object sender, RoutedEventArgs args)
    {
        var outcome = await Task.Run(() => _perf.RestoreBackup());
        await RefreshPerformanceAsync();
        ShowToast(outcome.Message);
    }

    // =========================================================================
    // TAB 11: STARTUP MANAGER
    // =========================================================================

    private async Task LoadStartupEntriesAsync()
    {
        _startupLoaded = true;
        _allStartupEntries = await Task.Run(() => StartupManager.ListEntries());
        RefreshStartupList();
    }

    private void RefreshStartupList()
    {
        var q = StartupSearchBox.Text;
        IEnumerable<StartupEntry> pool = _allStartupEntries;
        if (!string.IsNullOrWhiteSpace(q))
        {
            pool = pool.Where(e =>
                e.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.Command.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        var vms = pool.Select(StartupEntryVm.From).ToList();
        StartupGrid.ItemsSource = vms;
        StartupCountLabel.Text = UiText.Pick($"{vms.Count} başlangıç girdisi", $"{vms.Count} startup entries");
    }

    private void OnStartupSearchChanged(object sender, TextChangedEventArgs args) => RefreshStartupList();
    private void OnStartupRefreshClick(object sender, RoutedEventArgs args) => _ = LoadStartupEntriesAsync();

    private async void OnStartupToggleClick(object sender, RoutedEventArgs args)
    {
        if (StartupGrid.SelectedItem is not StartupEntryVm vm)
        {
            ShowToast(UiText.Pick("Önce bir başlangıç girdisi seçin.", "Select a startup entry first."));
            return;
        }
        var targetEnabled = !vm.Entry.Enabled;
        var ok = await Task.Run(() => StartupManager.SetEnabled(vm.Entry, targetEnabled));
        if (ok)
        {
            await LoadStartupEntriesAsync();
            ShowToast(targetEnabled
                ? UiText.Pick($"{vm.Name} etkinleştirildi.", $"{vm.Name} enabled.")
                : UiText.Pick($"{vm.Name} devre dışı bırakıldı.", $"{vm.Name} disabled."));
        }
        else
        {
            ShowToast(UiText.Pick("Değişiklik uygulanamadı (HKLM için yönetici izni gerekebilir).", "Could not update entry (HKLM may require Administrator)."));
        }
    }

    private void OnStartupOpenFolderClick(object sender, RoutedEventArgs args)
    {
        if (StartupGrid.SelectedItem is not StartupEntryVm vm || !ShellHelpers.OpenInExplorer(vm.Entry.ExecutablePath))
            ShowToast(UiText.Pick("Çalıştırılabilir dosya konumu bulunamadı.", "Executable path not found."));
    }

    // =========================================================================
    // TAB 12: LIVE SYSTEM HEALTH (AUTO-UPDATING 2S + CPU & GPU TEMPS)
    // =========================================================================

    private bool _subscribedLiveSample;

    private void OnLiveSampleUpdated()
    {
        if (WindowState == WindowState.Minimized || !IsVisible) return;
        if (PanelOverview.Visibility != Visibility.Visible && PanelHealth.Visibility != Visibility.Visible && PanelFanControl.Visibility != Visibility.Visible) return;
        Dispatcher.InvokeAsync(() => _ = RefreshHealthAsync());
    }

    private void StartHealthAutoRefresh()
    {
        if (WindowState == WindowState.Minimized || !IsVisible) return;
        if (!_subscribedLiveSample)
        {
            SystemHealthMonitor.LiveSampleUpdated += OnLiveSampleUpdated;
            _subscribedLiveSample = true;
        }
        if (!_liveSamplingActive)
        {
            SystemHealthMonitor.StartLiveSampling();
            _liveSamplingActive = true;
        }
        const int intervalSec = 1;
        if (_healthTimer is null)
        {
            _healthTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(intervalSec) };
            _healthTimer.Tick += (_, _) => _ = RefreshHealthAsync();
        }
        else
        {
            _healthTimer.Interval = TimeSpan.FromSeconds(intervalSec);
        }
        _healthTimer.Start();
        _ = RefreshHealthAsync();
    }

    private void StopHealthAutoRefresh()
    {
        _healthTimer?.Stop();
        if (_subscribedLiveSample)
        {
            SystemHealthMonitor.LiveSampleUpdated -= OnLiveSampleUpdated;
            _subscribedLiveSample = false;
        }
        if (_liveSamplingActive)
        {
            SystemHealthMonitor.StopLiveSampling();
            _liveSamplingActive = false;
        }
    }

    private async Task RefreshHealthAsync(bool forceSmartRefresh = false)
    {
        if (_healthSampling)
        {
            _healthRefreshPending = true;
            return;
        }
        _healthSampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: forceSmartRefresh);
            HealthOsText.Text = $"{snap.MachineName}  ·  {snap.OsVersion}";
            var procLabel = UiText.Pick("İşlem", "Processes");
            HealthUptimeText.Text = UiText.Pick(
                $"Çalışma Süresi: {(int)snap.Uptime.TotalHours} sa {snap.Uptime.Minutes} dk  ·  {procLabel}: {snap.ProcessCount}  ·  Ölçüm: {ShellHelpers.FormatTimestamp(snap.CapturedAt)}",
                $"Uptime: {(int)snap.Uptime.TotalHours}h {snap.Uptime.Minutes}m  ·  {procLabel}: {snap.ProcessCount}  ·  Sampled: {ShellHelpers.FormatTimestamp(snap.CapturedAt)}");

            HealthCpuPct.Text = SystemHealthMonitor.FormatPercentInt(snap.CpuUsagePercent);
            HealthCpuFreqText.Text = snap.CpuFrequencyGhz.HasValue
                ? $"{snap.CpuFrequencyGhz.Value.ToString("0.00", CultureInfo.InvariantCulture)} GHz"
                : string.Empty;
            HealthCpuModel.Text = $"{snap.CpuName} ({snap.LogicalCores} {UiText.Pick("çekirdek", "cores")})";

            HealthRamPct.Text = SystemHealthMonitor.FormatPercentInt(snap.RamUsedPercent);
            HealthRamDetail.Text = $"{snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} / {snap.RamTotalGb.ToString("0.0", CultureInfo.InvariantCulture)} GB";

            HealthGpuPct.Text = snap.GpuUsagePercent.HasValue
                ? $"{SystemHealthMonitor.FormatPercentInt(snap.GpuUsagePercent.Value)} {UiText.Pick("Yük", "Load")}"
                : string.Empty;
            HealthGpuTemp.Text = snap.GpuTempC.HasValue
                ? $"{snap.GpuTempC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C"
                : (snap.GpuUsagePercent.HasValue ? SystemHealthMonitor.FormatPercentInt(snap.GpuUsagePercent.Value) : "—");
            HealthGpuTemp.Foreground = snap.GpuTempC switch
            {
                >= 85 => (Brush)FindResource("StatusDangerFg"),
                >= 72 => (Brush)FindResource("StatusWarnFg"),
                not null => (Brush)FindResource("StatusCleanFg"),
                null => (Brush)FindResource("TextPrimaryBrush")
            };
            HealthGpuText.Text = snap.GpuNames.Count > 0 ? string.Join("\n", snap.GpuNames) : "—";
            var fanLabel = snap.GpuFanPercent.HasValue ? $"Fan {snap.GpuFanPercent.Value}%" : string.Empty;
            HealthGpuTempNote.Text = !string.IsNullOrWhiteSpace(fanLabel) && !string.IsNullOrWhiteSpace(snap.GpuTempNote)
                ? $"{fanLabel} · {snap.GpuTempNote}"
                : (!string.IsNullOrWhiteSpace(fanLabel) ? fanLabel : (snap.GpuTempNote ?? string.Empty));

            var diskPct = snap.DiskActivePercent ?? 0.0;
            HealthCpuTemp.Text = SystemHealthMonitor.FormatPercentInt(diskPct);
            HealthDiskTempBadge.Text = snap.PrimaryDiskTempC.HasValue
                ? $"NVMe {snap.PrimaryDiskTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C"
                : (snap.CpuTempC.HasValue ? $"CPU {snap.CpuTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C" : string.Empty);

            var maxThermal = Math.Max(snap.PrimaryDiskTempC ?? 0.0, snap.CpuTempC ?? 0.0);
            HealthCpuTemp.Foreground = maxThermal switch
            {
                >= 85 => (Brush)FindResource("StatusDangerFg"),
                >= 70 => (Brush)FindResource("StatusWarnFg"),
                _ when diskPct >= 85 => (Brush)FindResource("StatusWarnFg"),
                _ => (Brush)FindResource("StatusCleanFg")
            };

            HealthCpuTempNote.Text = !string.IsNullOrWhiteSpace(snap.DiskAndThermalSummary)
                ? snap.DiskAndThermalSummary
                : (!string.IsNullOrWhiteSpace(snap.CpuTempNote)
                    ? snap.CpuTempNote
                    : UiText.Pick(
                        $"Disk Etkinliği: {diskPct.ToString("0.0", CultureInfo.InvariantCulture)}% · {snap.ProcessCount} işlem",
                        $"Disk Active: {diskPct.ToString("0.0", CultureInfo.InvariantCulture)}% · {snap.ProcessCount} processes"));

            if (snap.SampleSequence != _lastSparklineSeq || _cpuHistory.Count == 0)
            {
                _lastSparklineSeq = snap.SampleSequence;
                PushSparklineSample(_cpuHistory, SparkCpu, AreaCpu, snap.CpuUsagePercent);
                PushSparklineSample(_ramHistory, SparkRam, AreaRam, snap.RamUsedPercent);
                PushSparklineSample(_gpuHistory, SparkGpu, AreaGpu, snap.GpuUsagePercent ?? (snap.GpuTempC ?? 0));
                PushSparklineSample(_diskHistory, SparkDisk, AreaDisk, snap.DiskActivePercent ?? 0);
            }

            var freqTag = snap.CpuFrequencyGhz.HasValue
                ? $" ({snap.CpuFrequencyGhz.Value.ToString("0.00", CultureInfo.InvariantCulture)} GHz)"
                : string.Empty;
            OverviewHealthQuickText.Text =
                $"CPU {SystemHealthMonitor.FormatPercentInt(snap.CpuUsagePercent)}{freqTag} · RAM {SystemHealthMonitor.FormatPercentInt(snap.RamUsedPercent)} ({snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} GB)";

            PulseCpuText.Text = $"{SystemHealthMonitor.FormatPercentInt(snap.CpuUsagePercent)}{freqTag}";
            TxtPcMgrCpuBig.Text = SystemHealthMonitor.FormatPercentInt(snap.CpuUsagePercent);
            WindowAnimations.AnimateProgressBar(PulseCpuBar, snap.CpuUsagePercent);
            PulseRamText.Text = $"{SystemHealthMonitor.FormatPercentInt(snap.RamUsedPercent)} ({snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} GB)";
            TxtPcMgrRamBig.Text = SystemHealthMonitor.FormatPercentInt(snap.RamUsedPercent);
            WindowAnimations.AnimateProgressBar(PulseRamBar, snap.RamUsedPercent);
            var gpuVal = snap.GpuUsagePercent ?? snap.GpuTempC ?? 0.0;
            var gpuTempPart = snap.GpuTempC.HasValue ? $"{snap.GpuTempC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C" : null;
            var gpuLoadPart = snap.GpuUsagePercent.HasValue ? SystemHealthMonitor.FormatPercentInt(snap.GpuUsagePercent.Value) : null;
            var gpuFanPart = snap.GpuFanPercent.HasValue ? $"Fan {snap.GpuFanPercent.Value}%" : null;
            var gpuParts = new[] { gpuTempPart, gpuLoadPart, gpuFanPart }.Where(p => p is not null).ToArray();
            PulseGpuText.Text = gpuParts.Length > 0 ? string.Join(" · ", gpuParts) : "—";
            WindowAnimations.AnimateProgressBar(PulseGpuBar, gpuVal);

            if (PanelFanControl.Visibility == Visibility.Visible)
                RefreshFanControlTelemetryOnly();

            _trayIcon?.UpdateLiveTooltip(snap.CpuUsagePercent, snap.RamUsedPercent, snap.GpuTempC);

            ApplyBoolPosture(SecSecureBootText, snap.Security.SecureBootEnabled);
            SecTpmText.Text = snap.Security.TpmPresent == true
                ? (string.IsNullOrWhiteSpace(snap.Security.TpmVersion) ? UiText.Pick("Etkin", "Present") : $"v{snap.Security.TpmVersion}")
                : snap.Security.TpmPresent == false
                    ? UiText.Pick("Yok", "Absent")
                    : UiText.Pick("Bilinmiyor", "Unknown");
            SecTpmText.Foreground = snap.Security.TpmPresent == true
                ? (Brush)FindResource("StatusCleanFg")
                : snap.Security.TpmPresent == false
                    ? (Brush)FindResource("StatusWarnFg")
                    : (Brush)FindResource("TextSecondaryBrush");

            ApplyBoolPosture(SecHvciText, snap.Security.HvciEnabled);
            ApplyBoolPosture(SecDefenderText, snap.Security.DefenderRealTimeEnabled);
            CheckThermalAlert(snap.CpuTempC, snap.GpuTempC);

            if (forceSmartRefresh || !ReferenceEquals(_lastDisksRef, snap.Disks))
            {
                _lastDisksRef = snap.Disks;
                HealthDisksGrid.ItemsSource = snap.Disks.Select(DiskHealthVm.From).ToList();
            }
            if (forceSmartRefresh || !ReferenceEquals(_lastSmartRef, snap.SmartDisks))
            {
                _lastSmartRef = snap.SmartDisks;
                HealthSmartGrid.ItemsSource = snap.SmartDisks.Select(SmartDiskVm.From).ToList();
            }
        }
        finally
        {
            _healthSampling = false;
            if (_healthRefreshPending && IsVisible && WindowState != WindowState.Minimized)
            {
                _healthRefreshPending = false;
                _ = RefreshHealthAsync();
            }
            else
            {
                _healthRefreshPending = false;
            }
        }
    }

    private static void PushSparklineSample(Queue<double> history, System.Windows.Shapes.Polyline line, System.Windows.Shapes.Polygon area, double value)
    {
        const int maxSamples = 30;
        var width = (line.Parent as FrameworkElement)?.ActualWidth is > 20 and var aw ? aw : 220.0;
        var height = (line.Parent as FrameworkElement)?.ActualHeight is > 10 and var ah ? ah : 32.0;
        if (history.Count >= maxSamples) history.Dequeue();
        history.Enqueue(Math.Clamp(value, 0.0, 100.0));

        var pts = new PointCollection(Math.Max(2, history.Count));
        var areaPts = new PointCollection(Math.Max(4, history.Count + 2));
        var arr = history.ToArray();
        if (arr.Length == 1)
        {
            var y = height - (arr[0] / 100.0) * height;
            pts.Add(new Point(0, y));
            pts.Add(new Point(width, y));
            areaPts.Add(new Point(0, height));
            areaPts.Add(new Point(0, y));
            areaPts.Add(new Point(width, y));
            areaPts.Add(new Point(width, height));
        }
        else
        {
            var step = width / (maxSamples - 1);
            var offsetX = (maxSamples - arr.Length) * step;
            areaPts.Add(new Point(offsetX, height));
            for (var i = 0; i < arr.Length; i++)
            {
                var x = offsetX + i * step;
                var y = height - (arr[i] / 100.0) * height;
                pts.Add(new Point(x, y));
                areaPts.Add(new Point(x, y));
            }
            areaPts.Add(new Point(width, height));
        }
        line.Points = pts;
        area.Points = areaPts;
    }

    private void ApplyBoolPosture(TextBlock target, bool? value)
    {
        if (value == true)
        {
            target.Text = UiText.Pick("Açık", "Enabled");
            target.Foreground = (Brush)FindResource("StatusCleanFg");
        }
        else if (value == false)
        {
            target.Text = UiText.Pick("Kapalı", "Disabled");
            target.Foreground = (Brush)FindResource("StatusWarnFg");
        }
        else
        {
            target.Text = UiText.Pick("Bilinmiyor", "Unknown");
            target.Foreground = (Brush)FindResource("TextSecondaryBrush");
        }
    }

    private void OnHealthRefreshClick(object sender, RoutedEventArgs args)
    {
        if (_healthTimer is not null)
        {
            _healthTimer.Stop();
            _healthTimer.Start();
        }
        _ = RefreshHealthAsync(forceSmartRefresh: true);
    }

    // =========================================================================
    // GPU FAN CONTROL (MSI AFTERBURNER-STYLE CURVE & MANUAL SPEED)
    // =========================================================================

    private void RefreshFanControlUi()
    {
        var tel = _gpuFanControl.ReadTelemetry();
        _suppressFanUiEvents = true;
        try
        {
            FanGpuNameText.Text = string.IsNullOrWhiteSpace(tel.GpuName)
                ? UiText.Pick("GPU Fan Kontrolü", "GPU Fan Control")
                : tel.GpuName;
            FanSafetyNoteText.Text = string.IsNullOrWhiteSpace(tel.StatusNote)
                ? UiText.Pick(
                    "İmzalı NVML kullanıcı modu kontrolü (çıkışta VBIOS Otomatik moda döner, 88°C acil durum %100).",
                    "Signed NVML user-mode control (restores VBIOS Auto on exit, 88°C emergency 100% override).")
                : tel.StatusNote;

            FanManualSlider.Minimum = tel.MinSpeedPercent;
            FanManualSlider.Maximum = tel.MaxSpeedPercent;
            _fanMinSpeed = tel.MinSpeedPercent;
            var targetPct = Math.Clamp(tel.TargetSpeedPercent > 0 ? tel.TargetSpeedPercent : (tel.CurrentSpeedPercent ?? 55), tel.MinSpeedPercent, tel.MaxSpeedPercent);
            FanManualSlider.Value = targetPct;
            FanManualPctReadout.Text = $"{targetPct}%";

            RadFanModeAuto.IsChecked = tel.ActiveMode == FanControlMode.Auto;
            RadFanModeManual.IsChecked = tel.ActiveMode == FanControlMode.Manual;
            RadFanModeCurve.IsChecked = tel.ActiveMode == FanControlMode.CustomCurve;
            ChkFanApplyOnStartup.IsChecked = _gpuFanControl.CurrentProfile.ApplyOnStartup;

            ApplyCurvePointsToTextBoxes(_gpuFanControl.CurrentCurve);
            UpdateFanModePillAndCards(tel);
        }
        finally
        {
            _suppressFanUiEvents = false;
        }
        UpdateFanTelemetryReadouts(tel);
        RedrawFanCurveCanvas(tel);
    }

    private void RefreshFanControlTelemetryOnly()
    {
        var tel = _gpuFanControl.ReadTelemetry();
        UpdateFanTelemetryReadouts(tel);
        UpdateFanModePillAndCards(tel);
        RedrawFanCurveCanvas(tel);
    }

    private void UpdateFanTelemetryReadouts(GpuFanTelemetry tel)
    {
        FanTempReadout.Text = tel.GpuTempC.HasValue ? $"{tel.GpuTempC.Value} °C" : "—";
        var pctPart = tel.CurrentSpeedPercent.HasValue ? $"{tel.CurrentSpeedPercent.Value}%" : "—";
        var rpmPart = tel.CurrentRpm.HasValue ? $" · {tel.CurrentRpm.Value} RPM" : string.Empty;
        FanSpeedReadout.Text = $"{pctPart}{rpmPart}";
    }

    private void UpdateFanModePillAndCards(GpuFanTelemetry tel)
    {
        FanModePillText.Text = tel.ActiveMode switch
        {
            FanControlMode.Manual => UiText.Pick($"MANUEL ({tel.TargetSpeedPercent}%)", $"MANUAL ({tel.TargetSpeedPercent}%)"),
            FanControlMode.CustomCurve => UiText.Pick("ÖZEL EĞRİ", "CUSTOM CURVE"),
            _ => UiText.Pick("OTOMATİK (VBIOS)", "AUTO (VBIOS)")
        };

        var controlsEnabled = tel.Supported;
        BtnApplyManualFan.IsEnabled = controlsEnabled;
        BtnApplyFanCurve.IsEnabled = controlsEnabled;
    }

    private void OnFanRefreshClick(object sender, RoutedEventArgs args) => RefreshFanControlUi();

    private void OnFanModeSelectClick(object sender, RoutedEventArgs args)
    {
        if (_suppressFanUiEvents || sender is not RadioButton rb || rb.Tag is not string mode) return;
        if (mode == "auto")
        {
            OnReturnAutoFanClick(sender, args);
        }
        else if (mode == "manual")
        {
            var pct = (int)Math.Round(FanManualSlider.Value);
            var res = _gpuFanControl.ApplyManualSpeed(pct);
            ShowToast(res.Message);
            RefreshFanControlUi();
        }
        else if (mode == "curve")
        {
            var pts = ReadCurvePointsFromTextBoxes();
            var res = _gpuFanControl.ApplyCustomCurve(pts);
            ShowToast(res.Message);
            RefreshFanControlUi();
        }
    }

    private void OnFanManualSliderChanged(object sender, RoutedPropertyChangedEventArgs<double> args)
    {
        if (FanManualPctReadout is null) return;
        FanManualPctReadout.Text = $"{(int)Math.Round(args.NewValue)}%";
    }

    private void OnFanManualPresetClick(object sender, RoutedEventArgs args)
    {
        if (sender is not Button btn || btn.Tag is not string raw || !int.TryParse(raw, out var pct)) return;
        FanManualSlider.Value = Math.Clamp(pct, FanManualSlider.Minimum, FanManualSlider.Maximum);
        FanManualPctReadout.Text = $"{(int)Math.Round(FanManualSlider.Value)}%";
    }

    private void OnApplyManualFanClick(object sender, RoutedEventArgs args)
    {
        var pct = (int)Math.Round(FanManualSlider.Value);
        var res = _gpuFanControl.ApplyManualSpeed(pct);
        ShowToast(res.Message);
        RefreshFanControlUi();
    }

    private void OnFanCurvePresetClick(object sender, RoutedEventArgs args)
    {
        if (sender is not Button btn || btn.Tag is not string preset) return;
        var pts = GpuFanControlService.GetPresetCurve(preset);
        _suppressFanUiEvents = true;
        try { ApplyCurvePointsToTextBoxes(pts); }
        finally { _suppressFanUiEvents = false; }
        RedrawFanCurveCanvas();
    }

    private void OnFanCurvePointInputChanged(object sender, TextChangedEventArgs args)
    {
        if (_suppressFanUiEvents || !IsLoaded) return;
        RedrawFanCurveCanvas();
    }

    private void OnFanCurveCanvasSizeChanged(object sender, SizeChangedEventArgs args) => RedrawFanCurveCanvas();

    private void OnApplyFanCurveClick(object sender, RoutedEventArgs args)
    {
        var pts = ReadCurvePointsFromTextBoxes();
        var res = _gpuFanControl.ApplyCustomCurve(pts);
        ShowToast(res.Message);
        RefreshFanControlUi();
    }

    private void OnReturnAutoFanClick(object sender, RoutedEventArgs args)
    {
        var res = _gpuFanControl.ApplyAuto();
        ShowToast(res.Message);
        RefreshFanControlUi();
    }

    private void OnFanApplyOnStartupChanged(object sender, RoutedEventArgs args)
    {
        if (_suppressFanUiEvents || !IsLoaded) return;
        var current = _gpuFanControl.CurrentProfile;
        var applyOnStartup = ChkFanApplyOnStartup.IsChecked == true;
        _gpuFanControl.SaveProfile(current with { ApplyOnStartup = applyOnStartup });
        ShowToast(UiText.Pick(
            applyOnStartup ? "Fan profili açılışta uygulanacak." : "Fan profili açılışta uygulanmayacak.",
            applyOnStartup ? "Saved fan profile will apply on startup." : "Saved fan profile will not apply on startup."));
    }

    private void ApplyCurvePointsToTextBoxes(IReadOnlyList<FanCurvePoint> points)
    {
        var tBoxes = new[] { FanCurveT1, FanCurveT2, FanCurveT3, FanCurveT4, FanCurveT5 };
        var sBoxes = new[] { FanCurveS1, FanCurveS2, FanCurveS3, FanCurveS4, FanCurveS5 };
        for (int i = 0; i < 5 && i < points.Count; i++)
        {
            tBoxes[i].Text = points[i].TempC.ToString(CultureInfo.InvariantCulture);
            sBoxes[i].Text = points[i].SpeedPercent.ToString(CultureInfo.InvariantCulture);
        }
    }

    private List<FanCurvePoint> ReadCurvePointsFromTextBoxes()
    {
        var tBoxes = new[] { FanCurveT1, FanCurveT2, FanCurveT3, FanCurveT4, FanCurveT5 };
        var sBoxes = new[] { FanCurveS1, FanCurveS2, FanCurveS3, FanCurveS4, FanCurveS5 };
        var list = new List<FanCurvePoint>(5);
        for (int i = 0; i < 5; i++)
        {
            var t = int.TryParse(tBoxes[i].Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var tv) ? Math.Clamp(tv, 30, 95) : 40 + i * 12;
            var s = int.TryParse(sBoxes[i].Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sv) ? Math.Clamp(sv, 0, 100) : 30 + i * 17;
            list.Add(new FanCurvePoint(t, s));
        }
        return list.OrderBy(p => p.TempC).ToList();
    }

    private void RedrawFanCurveCanvas(GpuFanTelemetry? telemetry = null)
    {
        if (FanCurveCanvas is null) return;
        FanCurveCanvas.Children.Clear();

        var w = FanCurveCanvas.ActualWidth;
        var h = FanCurveCanvas.ActualHeight;
        if (w <= 40 || h <= 40) return;

        const double padL = 34;
        const double padR = 14;
        const double padT = 12;
        const double padB = 24;
        var plotW = w - padL - padR;
        var plotH = h - padT - padB;
        if (plotW <= 10 || plotH <= 10) return;

        double MapX(double tempC) => padL + Math.Clamp((tempC - 30.0) / 65.0, 0.0, 1.0) * plotW;
        double MapY(double pct) => padT + (1.0 - Math.Clamp(pct / 100.0, 0.0, 1.0)) * plotH;

        var gridBrush = new SolidColorBrush(Color.FromRgb(0x1C, 0x1C, 0x20));
        var labelBrush = new SolidColorBrush(Color.FromRgb(0x73, 0x73, 0x73));

        foreach (var pct in new[] { 0, 25, 50, 75, 100 })
        {
            var y = MapY(pct);
            FanCurveCanvas.Children.Add(new Line { X1 = padL, Y1 = y, X2 = padL + plotW, Y2 = y, Stroke = gridBrush, StrokeThickness = 1 });
            var lbl = new TextBlock { Text = $"{pct}%", FontSize = 9.5, FontFamily = new FontFamily("Consolas"), Foreground = labelBrush };
            Canvas.SetLeft(lbl, 2);
            Canvas.SetTop(lbl, y - 7);
            FanCurveCanvas.Children.Add(lbl);
        }

        foreach (var temp in new[] { 30, 45, 60, 75, 90 })
        {
            var x = MapX(temp);
            FanCurveCanvas.Children.Add(new Line { X1 = x, Y1 = padT, X2 = x, Y2 = padT + plotH, Stroke = gridBrush, StrokeThickness = 1 });
            var lbl = new TextBlock { Text = $"{temp}°C", FontSize = 9.5, FontFamily = new FontFamily("Consolas"), Foreground = labelBrush };
            Canvas.SetLeft(lbl, x - 12);
            Canvas.SetTop(lbl, padT + plotH + 4);
            FanCurveCanvas.Children.Add(lbl);
        }

        // 88°C Emergency override vertical marker
        var emergX = MapX(88);
        FanCurveCanvas.Children.Add(new Line
        {
            X1 = emergX, Y1 = padT, X2 = emergX, Y2 = padT + plotH,
            Stroke = new SolidColorBrush(Color.FromRgb(0xFC, 0xA5, 0xA5)),
            StrokeThickness = 1.2,
            StrokeDashArray = new DoubleCollection { 4, 3 },
            Opacity = 0.65
        });
        var emergLbl = new TextBlock
        {
            Text = "88°C MAX",
            FontSize = 9,
            FontFamily = new FontFamily("Consolas"),
            Foreground = new SolidColorBrush(Color.FromRgb(0xFC, 0xA5, 0xA5))
        };
        Canvas.SetLeft(emergLbl, emergX - 44);
        Canvas.SetTop(emergLbl, padT + 2);
        FanCurveCanvas.Children.Add(emergLbl);

        var pts = ReadCurvePointsFromTextBoxes();
        var poly = new Polyline
        {
            Stroke = new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF5)),
            StrokeThickness = 2.2,
            StrokeLineJoin = PenLineJoin.Round
        };
        poly.Points.Add(new Point(MapX(30), MapY(pts[0].SpeedPercent)));
        foreach (var pt in pts)
            poly.Points.Add(new Point(MapX(pt.TempC), MapY(pt.SpeedPercent)));
        poly.Points.Add(new Point(MapX(95), MapY(100)));
        FanCurveCanvas.Children.Add(poly);

        for (int i = 0; i < pts.Count; i++)
        {
            var pt = pts[i];
            var isDragged = i == _draggedCurvePointIndex;
            var size = isDragged ? 12.0 : 9.0;
            var dot = new Ellipse
            {
                Width = size,
                Height = size,
                Fill = new SolidColorBrush(isDragged ? Color.FromRgb(0xFC, 0xD3, 0x4D) : Color.FromRgb(0xFF, 0xFF, 0xFF)),
                Stroke = new SolidColorBrush(Color.FromRgb(0x09, 0x09, 0x0B)),
                StrokeThickness = 1.5
            };
            var px = MapX(pt.TempC);
            var py = MapY(pt.SpeedPercent);
            Canvas.SetLeft(dot, px - size / 2);
            Canvas.SetTop(dot, py - size / 2);
            FanCurveCanvas.Children.Add(dot);

            if (isDragged)
            {
                var badge = new Border
                {
                    Background = new SolidColorBrush(Color.FromRgb(0x16, 0x16, 0x18)),
                    BorderBrush = new SolidColorBrush(Color.FromRgb(0x52, 0x52, 0x5B)),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(6, 2, 6, 2),
                    Child = new TextBlock
                    {
                        Text = $"{pt.TempC}°C · {pt.SpeedPercent}%",
                        FontSize = 10,
                        FontFamily = new FontFamily("Consolas"),
                        FontWeight = FontWeights.SemiBold,
                        Foreground = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF))
                    }
                };
                Canvas.SetLeft(badge, Math.Min(px + 8, w - 82));
                Canvas.SetTop(badge, Math.Max(py - 24, 2));
                FanCurveCanvas.Children.Add(badge);
            }
        }

        // Live GPU operating point
        var tel = telemetry ?? _gpuFanControl.ReadTelemetry();
        if (tel.GpuTempC.HasValue && tel.CurrentSpeedPercent.HasValue)
        {
            var liveDot = new Ellipse
            {
                Width = 10,
                Height = 10,
                Fill = new SolidColorBrush(Color.FromRgb(0x6E, 0xE7, 0x87)),
                Stroke = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF)),
                StrokeThickness = 1.5
            };
            Canvas.SetLeft(liveDot, MapX(tel.GpuTempC.Value) - 5);
            Canvas.SetTop(liveDot, MapY(tel.CurrentSpeedPercent.Value) - 5);
            FanCurveCanvas.Children.Add(liveDot);
        }
    }

    private void OnFanCurveCanvasMouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        var w = FanCurveCanvas.ActualWidth;
        var h = FanCurveCanvas.ActualHeight;
        if (w <= 40 || h <= 40) return;

        const double padL = 34, padR = 14, padT = 12, padB = 24;
        var plotW = w - padL - padR;
        var plotH = h - padT - padB;
        if (plotW <= 10 || plotH <= 10) return;

        var pos = e.GetPosition(FanCurveCanvas);
        var pts = ReadCurvePointsFromTextBoxes();
        var bestIdx = -1;
        var bestDist = 18.0;
        for (int i = 0; i < pts.Count; i++)
        {
            var px = padL + Math.Clamp((pts[i].TempC - 30.0) / 65.0, 0.0, 1.0) * plotW;
            var py = padT + (1.0 - Math.Clamp(pts[i].SpeedPercent / 100.0, 0.0, 1.0)) * plotH;
            var dist = double.Hypot(pos.X - px, pos.Y - py);
            if (dist < bestDist)
            {
                bestDist = dist;
                bestIdx = i;
            }
        }

        if (bestIdx >= 0)
        {
            _draggedCurvePointIndex = bestIdx;
            FanCurveCanvas.CaptureMouse();
            RedrawFanCurveCanvas();
            e.Handled = true;
        }
    }

    private void OnFanCurveCanvasMouseMove(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (_draggedCurvePointIndex < 0 || e.LeftButton != System.Windows.Input.MouseButtonState.Pressed) return;
        var w = FanCurveCanvas.ActualWidth;
        var h = FanCurveCanvas.ActualHeight;
        const double padL = 34, padR = 14, padT = 12, padB = 24;
        var plotW = w - padL - padR;
        var plotH = h - padT - padB;
        if (plotW <= 10 || plotH <= 10) return;

        var pos = e.GetPosition(FanCurveCanvas);
        var rawTemp = (int)Math.Round(30.0 + Math.Clamp((pos.X - padL) / plotW, 0.0, 1.0) * 65.0);
        var rawPct = (int)Math.Round((1.0 - Math.Clamp((pos.Y - padT) / plotH, 0.0, 1.0)) * 100.0);

        var pts = ReadCurvePointsFromTextBoxes();
        var idx = _draggedCurvePointIndex;
        var minTemp = idx > 0 ? pts[idx - 1].TempC + 1 : 30;
        var maxTemp = idx < pts.Count - 1 ? pts[idx + 1].TempC - 1 : 90;
        var clampedTemp = Math.Clamp(rawTemp, minTemp, Math.Max(minTemp, maxTemp));
        var clampedPct = Math.Clamp(rawPct, _fanMinSpeed, 100);

        var tBoxes = new[] { FanCurveT1, FanCurveT2, FanCurveT3, FanCurveT4, FanCurveT5 };
        var sBoxes = new[] { FanCurveS1, FanCurveS2, FanCurveS3, FanCurveS4, FanCurveS5 };
        _suppressFanUiEvents = true;
        try
        {
            tBoxes[idx].Text = clampedTemp.ToString(CultureInfo.InvariantCulture);
            sBoxes[idx].Text = clampedPct.ToString(CultureInfo.InvariantCulture);
        }
        finally
        {
            _suppressFanUiEvents = false;
        }
        RedrawFanCurveCanvas();
    }

    private void OnFanCurveCanvasMouseUp(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_draggedCurvePointIndex < 0) return;
        _draggedCurvePointIndex = -1;
        FanCurveCanvas.ReleaseMouseCapture();
        RedrawFanCurveCanvas();
    }
}
