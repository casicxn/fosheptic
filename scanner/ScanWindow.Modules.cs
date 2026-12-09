using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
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

    private FileInspectionResult? _lastInspection;
    private IReadOnlyList<StartupEntry> _allStartupEntries = [];
    private DispatcherTimer? _healthTimer;
    private bool _perfLoaded;
    private bool _startupLoaded;
    private bool _healthSampling;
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
        BtnHideToTray.Content = UiText.Pick("Tepsi", "Tray");
        RescanButton.Content = UiText.Pick("Tarama Yap", "Run Scan");

        SidebarFooterTitle.Text = "FOSHEPTIC SUITE";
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

    private async Task RefreshPerformanceAsync()
    {
        _perfLoaded = true;
        var status = await Task.Run(() => _perf.GetStatus());

        PerfCacheGrid.ItemsSource = status.Caches.Select(CacheCategoryVm.From).ToList();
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
        BtnCleanCaches.IsEnabled = false;
        try
        {
            var res = await Task.Run(() => _perf.CleanCaches());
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

    private void StartHealthAutoRefresh()
    {
        if (WindowState == WindowState.Minimized || !IsVisible) return;
        var intervalSec = PanelHealth.Visibility == Visibility.Visible ? 1 : 2;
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
    }

    private async Task RefreshHealthAsync(bool forceSmartRefresh = false)
    {
        if (_healthSampling) return;
        _healthSampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: forceSmartRefresh);
            HealthOsText.Text = $"{snap.MachineName}  ·  {snap.OsVersion}";
            var procLabel = UiText.Pick("İşlem", "Processes");
            HealthUptimeText.Text = UiText.Pick(
                $"Çalışma Süresi: {(int)snap.Uptime.TotalHours} sa {snap.Uptime.Minutes} dk  ·  {procLabel}: {snap.ProcessCount}  ·  Ölçüm: {ShellHelpers.FormatTimestamp(snap.CapturedAt)}",
                $"Uptime: {(int)snap.Uptime.TotalHours}h {snap.Uptime.Minutes}m  ·  {procLabel}: {snap.ProcessCount}  ·  Sampled: {ShellHelpers.FormatTimestamp(snap.CapturedAt)}");

            HealthCpuPct.Text = $"{snap.CpuUsagePercent.ToString("0.0", CultureInfo.InvariantCulture)}%";
            HealthCpuFreqText.Text = snap.CpuFrequencyGhz.HasValue
                ? $"{snap.CpuFrequencyGhz.Value.ToString("0.00", CultureInfo.InvariantCulture)} GHz"
                : string.Empty;
            HealthCpuModel.Text = $"{snap.CpuName} ({snap.LogicalCores} {UiText.Pick("çekirdek", "cores")})";

            HealthRamPct.Text = $"{snap.RamUsedPercent.ToString("0.0", CultureInfo.InvariantCulture)}%";
            HealthRamDetail.Text = $"{snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} / {snap.RamTotalGb.ToString("0.0", CultureInfo.InvariantCulture)} GB";

            HealthGpuPct.Text = snap.GpuUsagePercent.HasValue
                ? $"{snap.GpuUsagePercent.Value.ToString("0", CultureInfo.InvariantCulture)}% {UiText.Pick("Yük", "Load")}"
                : string.Empty;
            HealthGpuTemp.Text = snap.GpuTempC.HasValue
                ? $"{snap.GpuTempC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C"
                : (snap.GpuUsagePercent.HasValue ? $"{snap.GpuUsagePercent.Value.ToString("0.0", CultureInfo.InvariantCulture)}%" : "—");
            HealthGpuTemp.Foreground = snap.GpuTempC switch
            {
                >= 85 => (Brush)FindResource("StatusDangerFg"),
                >= 72 => (Brush)FindResource("StatusWarnFg"),
                not null => (Brush)FindResource("StatusCleanFg"),
                null => (Brush)FindResource("TextPrimaryBrush")
            };
            HealthGpuText.Text = snap.GpuNames.Count > 0 ? string.Join("\n", snap.GpuNames) : "—";
            HealthGpuTempNote.Text = string.IsNullOrWhiteSpace(snap.GpuTempNote) ? string.Empty : snap.GpuTempNote;

            var diskPct = snap.DiskActivePercent ?? 0.0;
            if (snap.PrimaryDiskTempC.HasValue)
            {
                HealthCpuTemp.Text = $"{diskPct.ToString("0", CultureInfo.InvariantCulture)}% · {snap.PrimaryDiskTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C";
            }
            else if (snap.CpuTempC.HasValue)
            {
                HealthCpuTemp.Text = $"{snap.CpuTempC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C";
            }
            else
            {
                HealthCpuTemp.Text = $"{diskPct.ToString("0.0", CultureInfo.InvariantCulture)}%";
            }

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

            if ((snap.CapturedAt - _lastSparklineSampleUtc).TotalMilliseconds >= 850 || _cpuHistory.Count == 0)
            {
                _lastSparklineSampleUtc = snap.CapturedAt;
                PushSparklineSample(_cpuHistory, SparkCpu, AreaCpu, snap.CpuUsagePercent);
                PushSparklineSample(_ramHistory, SparkRam, AreaRam, snap.RamUsedPercent);
                PushSparklineSample(_gpuHistory, SparkGpu, AreaGpu, snap.GpuUsagePercent ?? (snap.GpuTempC ?? 0));
                PushSparklineSample(_diskHistory, SparkDisk, AreaDisk, snap.DiskActivePercent ?? 0);
            }

            var freqTag = snap.CpuFrequencyGhz.HasValue
                ? $" ({snap.CpuFrequencyGhz.Value.ToString("0.00", CultureInfo.InvariantCulture)} GHz)"
                : string.Empty;
            OverviewHealthQuickText.Text =
                $"CPU {snap.CpuUsagePercent.ToString("0", CultureInfo.InvariantCulture)}%{freqTag} · RAM {snap.RamUsedPercent.ToString("0", CultureInfo.InvariantCulture)}% ({snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} GB)";

            PulseCpuText.Text = $"{snap.CpuUsagePercent.ToString("0.0", CultureInfo.InvariantCulture)}%{freqTag}";
            WindowAnimations.AnimateProgressBar(PulseCpuBar, snap.CpuUsagePercent);
            PulseRamText.Text = $"{snap.RamUsedPercent.ToString("0.0", CultureInfo.InvariantCulture)}% ({snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} GB)";
            WindowAnimations.AnimateProgressBar(PulseRamBar, snap.RamUsedPercent);
            var gpuVal = snap.GpuUsagePercent ?? snap.GpuTempC ?? 0.0;
            PulseGpuText.Text = snap.GpuTempC.HasValue
                ? $"{snap.GpuTempC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C" + (snap.GpuUsagePercent.HasValue ? $" · {snap.GpuUsagePercent.Value:0}%" : "")
                : (snap.GpuUsagePercent.HasValue ? $"{snap.GpuUsagePercent.Value:0}%" : "—");
            WindowAnimations.AnimateProgressBar(PulseGpuBar, gpuVal);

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
        }
    }

    private static void PushSparklineSample(Queue<double> history, System.Windows.Shapes.Polyline line, System.Windows.Shapes.Polygon area, double value)
    {
        const int maxSamples = 30;
        const double width = 220.0;
        const double height = 32.0;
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
}
