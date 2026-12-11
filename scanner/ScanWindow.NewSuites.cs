using System.IO;
using System.Windows;
using System.Windows.Controls;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.SystemTools;
using Fosheptic.Scanner.UI;
using Microsoft.Win32;

namespace Fosheptic.Scanner;

public partial class ScanWindow
{
    private readonly DefenderAndQuarantineService _defender = new();
    private readonly PersistenceAndHijackCleaner _persistence = new();
    private readonly DiskAndDuplicateAnalyzer _diskAnalyzer = new();
    private readonly DeepSystemCleanerAndRepair _deepRepair = new();
    private readonly BloatwareAndTasksManager _bloatManager = new();
    private readonly GameModeAndPowerService _gameMode = new();
    private readonly NetworkAndDnsTool _netDns = new();
    private readonly BsodAndHardwareDiagnostics _bsodHw = new();

    private bool _securityLoaded;
    private bool _antiCheatLoaded;
    private bool _storageLoaded;
    private bool _netGameLoaded;

    private CancellationTokenSource? _storageCts;
    private IReadOnlyList<DuplicateGroup> _lastDuplicateGroups = [];
    private IReadOnlyList<DeepCleanTarget> _lastDeepCleanTargets = [];

    private static string FormatSize(long bytes) => ShellHelpers.FormatBytes(bytes);

    // =========================================================================
    // TAB 15: SECURITY & VIRUS CENTER
    // =========================================================================

    private void OnSecurityCenterOpened()
    {
        if (_securityLoaded) return;
        _securityLoaded = true;
        RefreshDefenderExclusionsList();
        RefreshQuarantineVaultList();
    }

    private async void OnDefenderUpdateClick(object sender, RoutedEventArgs args)
    {
        DefenderStatusText.Text = UiText.Pick("Windows Defender imzaları güncelleniyor...", "Updating Windows Defender signatures...");
        var res = await Task.Run(() => _defender.RunSignatureUpdateAsync());
        DefenderStatusText.Text = $"{res.Message} (Exit: {res.ExitCode})";
        ShowToast(res.Success
            ? UiText.Pick("Defender imzaları güncellendi.", "Defender signatures updated.")
            : UiText.Pick("Defender imza güncellemesi başarısız.", "Defender signature update failed."));
    }

    private async void OnDefenderQuickScanClick(object sender, RoutedEventArgs args)
        => await RunDefenderScanUiAsync(DefenderScanKind.Quick, null);

    private async void OnDefenderFullScanClick(object sender, RoutedEventArgs args)
        => await RunDefenderScanUiAsync(DefenderScanKind.Full, null);

    private async void OnDefenderCustomScanClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog { Title = UiText.Pick("Defender ile Taranacak Klasörü Seçin", "Select Folder for Defender Scan") };
        if (dlg.ShowDialog(this) != true) return;
        await RunDefenderScanUiAsync(DefenderScanKind.Custom, dlg.FolderName);
    }

    private async Task RunDefenderScanUiAsync(DefenderScanKind kind, string? folder)
    {
        DefenderStatusText.Text = UiText.Pick($"Windows Defender {kind} taraması çalışıyor...", $"Running Windows Defender {kind} scan...");
        var res = await Task.Run(() => _defender.RunScanAsync(kind, folder));
        DefenderStatusText.Text = $"{res.Message} (Exit: {res.ExitCode})";
        ShowToast(res.Success
            ? UiText.Pick("Defender taraması tamamlandı.", "Defender scan completed.")
            : UiText.Pick("Defender taraması tamamlanamadı.", "Defender scan failed."));
    }

    private void OnDefenderRefreshExclusionsClick(object sender, RoutedEventArgs args) => RefreshDefenderExclusionsList();

    private void RefreshDefenderExclusionsList()
    {
        var exclusions = _defender.ReadDefenderExclusions();
        DefenderExclusionsGrid.ItemsSource = exclusions;
        DefenderStatusText.Text = UiText.Pick(
            $"{exclusions.Count} Defender dışlama kaydı listelendi ({exclusions.Count(e => e.IsSuspicious)} şüpheli).",
            $"Loaded {exclusions.Count} Defender exclusions ({exclusions.Count(e => e.IsSuspicious)} suspicious).");
    }

    private void OnDefenderRemoveExclusionClick(object sender, RoutedEventArgs args)
    {
        var selected = DefenderExclusionsGrid.SelectedItems.OfType<DefenderExclusionEntry>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Önce kaldırılacak bir dışlama seçin.", "Select at least one exclusion to remove."));
            return;
        }
        var res = _defender.RemoveDefenderExclusions(selected);
        DefenderStatusText.Text = res.Message;
        ShowToast(res.Message);
        RefreshDefenderExclusionsList();
    }

    private async void OnPersistenceAuditClick(object sender, RoutedEventArgs args)
    {
        PersistenceStatusText.Text = UiText.Pick("Kalıcılık ve ele geçirme noktaları taranıyor...", "Auditing persistence & hijack entries...");
        try
        {
            var report = await Task.Run(() => _persistence.ScanAll());
            var rows = new List<PersistenceFindingRowVm>();
            foreach (var x in report.IfeoHijacks)
                rows.Add(new PersistenceFindingRowVm("IFEO", x.ExecutableName, $"{x.RegistryHive}\\{x.SubKeyPath} -> {x.ValueName}={x.ValueData}", x.HijackType, Ifeo: x));
            foreach (var x in report.WmiSubscriptions)
                rows.Add(new PersistenceFindingRowVm("WMI", x.Name, $"{x.ClassName}: {x.Detail}", x.Reason, Wmi: x));
            foreach (var x in report.WinlogonHijacks)
                rows.Add(new PersistenceFindingRowVm("Winlogon", x.ValueName, x.CurrentValue, x.Reason));
            foreach (var x in report.AppInitDlls)
                rows.Add(new PersistenceFindingRowVm("AppInit", x.SubKeyPath, x.DllList, x.Reason));
            foreach (var x in report.BrowserShortcutHijacks)
                rows.Add(new PersistenceFindingRowVm("Shortcut", x.BrowserName, $"{x.ShortcutPath} ({x.Arguments})", string.Join(", ", x.DetectedFlags)));
            foreach (var x in report.BrowserPolicyHijacks)
                rows.Add(new PersistenceFindingRowVm("BrowserPolicy", x.BrowserName, $"{x.Hive}\\{x.SubKeyPath}\\{x.ValueName}={x.ValueData}", x.Reason));

            PersistenceGrid.ItemsSource = rows;
            PersistenceStatusText.Text = UiText.Pick(
                $"Denetim tamamlandı: {report.TotalFindings} bulgu ({rows.Count} toplam satır).",
                $"Audit complete: {report.TotalFindings} findings ({rows.Count} total rows).");
        }
        catch (Exception ex)
        {
            var msg = UiText.Pick($"Kalıcılık denetimi hatası: {ex.Message}", $"Persistence audit error: {ex.Message}");
            PersistenceStatusText.Text = msg;
            ShowToast(msg);
        }
    }

    private void OnPersistenceRestoreDefaultsClick(object sender, RoutedEventArgs args)
    {
        var res = _persistence.RestoreWinlogonAndAppInitDefaults();
        PersistenceStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnPersistenceCleanIfeoClick(object sender, RoutedEventArgs args)
    {
        var selected = PersistenceGrid.SelectedItems.OfType<PersistenceFindingRowVm>()
            .Where(r => r.Ifeo is not null).Select(r => r.Ifeo!).ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Temizlemek için IFEO satırı seçin.", "Select IFEO row(s) to clean."));
            return;
        }
        var res = _persistence.CleanIfeoHijacks(selected);
        PersistenceStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnPersistenceCleanWmiClick(object sender, RoutedEventArgs args)
    {
        var selected = PersistenceGrid.SelectedItems.OfType<PersistenceFindingRowVm>()
            .Where(r => r.Wmi is not null).Select(r => r.Wmi!).ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Temizlemek için WMI satırı seçin.", "Select WMI row(s) to clean."));
            return;
        }
        var res = _persistence.CleanWmiSubscriptions(selected);
        PersistenceStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private async void OnIocScanFileClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog { Title = UiText.Pick("IOC Taraması İçin Dosya Seçin", "Select File for Offline IOC Scan"), CheckFileExists = true };
        if (dlg.ShowDialog(this) != true) return;
        await RunIocScanAsync([dlg.FileName]);
    }

    private async void OnIocScanFolderClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog { Title = UiText.Pick("IOC Taraması İçin Klasör Seçin", "Select Folder for Offline IOC Scan") };
        if (dlg.ShowDialog(this) != true) return;
        IocStatusText.Text = UiText.Pick("Klasördeki dosyalar taranıyor...", "Scanning files in folder...");
        var files = await Task.Run(() =>
        {
            try { return Directory.EnumerateFiles(dlg.FolderName, "*", SearchOption.AllDirectories).Take(400).ToList(); }
            catch { return new List<string>(); }
        });
        await RunIocScanAsync(files);
    }

    private async Task RunIocScanAsync(IReadOnlyList<string> paths)
    {
        IocStatusText.Text = UiText.Pick($"{paths.Count} dosya çevrimdışı IOC kurallarıyla taranıyor...", $"Scanning {paths.Count} file(s) with offline IOC rules...");
        var rows = await Task.Run(() =>
        {
            var list = new List<IocScanRowVm>();
            foreach (var p in paths)
            {
                try
                {
                    var res = OfflineIocScanner.ScanFile(p);
                    if (res.HasDetections)
                    {
                        foreach (var m in res.Matches)
                        {
                            list.Add(new IocScanRowVm(
                                res.TargetPath,
                                Path.GetFileName(res.TargetPath),
                                m.RuleName,
                                m.Severity.ToString(),
                                string.Join(", ", m.MatchedIndicators),
                                res.TrustStatus ?? "—"));
                        }
                    }
                }
                catch { /* skip inaccessible files */ }
            }
            return list;
        });
        IocResultsGrid.ItemsSource = rows;
        IocStatusText.Text = UiText.Pick(
            $"IOC taraması tamamlandı: {paths.Count} dosya incelendi, {rows.Count} eşleşme bulundu.",
            $"IOC scan finished: {paths.Count} file(s) scanned, {rows.Count} match(es) found.");
    }

    private void OnIocQuarantineSelectedClick(object sender, RoutedEventArgs args)
    {
        var selected = IocResultsGrid.SelectedItems.OfType<IocScanRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Karantinaya alınacak bir IOC satırı seçin.", "Select an IOC row to quarantine."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = _defender.QuarantineFile(row.FilePath, $"IOC: {row.RuleName}");
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        IocStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} dosya karantinaya alındı.", $"Quarantined {okCount}/{selected.Count} file(s).");
        ShowToast(IocStatusText.Text);
        RefreshQuarantineVaultList();
    }

    private void OnVaultRefreshClick(object sender, RoutedEventArgs args) => RefreshQuarantineVaultList();

    private void RefreshQuarantineVaultList()
    {
        var items = _defender.ListQuarantined()
            .Select(q => new QuarantineRowVm(q.Id, q.FileName, q.OriginalPath, q.Reason, q.QuarantinedAtUtc.LocalDateTime.ToString("g"), q.Sha256))
            .ToList();
        QuarantineVaultGrid.ItemsSource = items;
    }

    private void OnVaultRestoreClick(object sender, RoutedEventArgs args)
    {
        var selected = QuarantineVaultGrid.SelectedItems.OfType<QuarantineRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Geri yüklenecek bir karantina kaydı seçin.", "Select a quarantine item to restore."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = _defender.RestoreFile(row.Id);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        IocStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} dosya geri yüklendi.", $"Restored {okCount}/{selected.Count} file(s).");
        ShowToast(IocStatusText.Text);
        RefreshQuarantineVaultList();
    }

    private void OnVaultDeleteClick(object sender, RoutedEventArgs args)
    {
        var selected = QuarantineVaultGrid.SelectedItems.OfType<QuarantineRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Silinecek bir karantina kaydı seçin.", "Select a quarantine item to delete."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = _defender.DeleteQuarantined(row.Id);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        IocStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} karantina kaydı silindi.", $"Deleted {okCount}/{selected.Count} quarantine item(s).");
        ShowToast(IocStatusText.Text);
        RefreshQuarantineVaultList();
    }

    // =========================================================================
    // TAB 16: ANTI-CHEAT & REMNANTS
    // =========================================================================

    private void OnAntiCheatOpened()
    {
        if (_antiCheatLoaded) return;
        _antiCheatLoaded = true;
        RefreshRollbackLogList();
    }

    private async void OnAcRunAuditClick(object sender, RoutedEventArgs args)
    {
        AcPostureSummaryText.Text = UiText.Pick("Anti-Cheat uyumluluk denetimi çalışıyor...", "Running Anti-Cheat readiness audit...");
        var report = await Task.Run(() => AntiCheatReadinessAuditor.RunFullAudit());
        var s = report.Snapshot;
        AcPostureSummaryText.Text = UiText.Pick(
            $"Genel Skor: {report.OverallScore}/100 | Secure Boot: {s.SecureBootEnabled} | TPM 2.0: {s.Tpm20Ready} | HVCI: {s.HvciRunning} | VBS: {s.VbsRunning} | DMA: {s.KernelDmaProtectionEnabled} | BCD TestSigning: {s.BcdEdit.TestSigningEnabled}, Debug: {s.BcdEdit.DebugEnabled} | Şüpheli Kök Sertifika: {s.SuspiciousRootCertificates.Count}/{s.TotalRootCertificatesAudited}",
            $"Overall Score: {report.OverallScore}/100 | Secure Boot: {s.SecureBootEnabled} | TPM 2.0: {s.Tpm20Ready} | HVCI: {s.HvciRunning} | VBS: {s.VbsRunning} | DMA: {s.KernelDmaProtectionEnabled} | BCD TestSigning: {s.BcdEdit.TestSigningEnabled}, Debug: {s.BcdEdit.DebugEnabled} | Suspicious Root Certs: {s.SuspiciousRootCertificates.Count}/{s.TotalRootCertificatesAudited}");

        var rows = report.Checklists.Select(c =>
        {
            var vis = c.IsReady
                ? ShellHelpers.GetCollectorStatusVisual("ok") with { Label = UiText.Pick("HAZIR", "READY") }
                : ShellHelpers.GetCollectorStatusVisual("warn") with { Label = UiText.Pick("EKSİK", "NOT READY") };
            var checksStr = string.Join(" · ", c.Checks.Select(ch => $"{ch.Title}: {ch.Status}"));
            return new AntiCheatTargetRowVm(c.TargetName, vis.Label, c.Score, c.Summary, vis.Bg, vis.Border, vis.Fg, checksStr);
        }).ToList();

        AcChecklistsGrid.ItemsSource = rows;
    }

    private void OnAcSafeRestoreBcdClick(object sender, RoutedEventArgs args)
    {
        var res = AntiCheatReadinessAuditor.RestoreSafeBootConfig();
        AcPostureSummaryText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnAcRestoreBcdBackupClick(object sender, RoutedEventArgs args)
    {
        var res = AntiCheatReadinessAuditor.RestoreBcdEditFromBackup();
        AcPostureSummaryText.Text = res.Message;
        ShowToast(res.Message);
    }

    private async void OnAcScanServicesClick(object sender, RoutedEventArgs args)
    {
        AcServicesStatusText.Text = UiText.Pick("Çekirdek sürücü servisleri ve Olay 7045 taranıyor...", "Scanning kernel driver services & Event 7045...");
        var entries = await Task.Run(() => CheatRemnantCleaner.ScanKernelDriverServices(includeEvent7045: true));
        var rows = entries.Select(e =>
        {
            var flags = new List<string>();
            if (e.IsKnownByovd) flags.Add("BYOVD");
            if (e.IsOrphaned) flags.Add("ORPHANED");
            if (e.IsTempOrAppDataStaged) flags.Add("TEMP/APPDATA");
            if (e.Event7045Matched) flags.Add("7045");
            return new KernelServiceRowVm(e.ServiceName, e.NormalizedPath, e.SignatureStatus, string.Join(", ", flags), e.FindingReason, e);
        }).ToList();
        AcServicesGrid.ItemsSource = rows;
        AcServicesStatusText.Text = UiText.Pick($"{rows.Count} çekirdek servisi bulgusu listelendi.", $"Found {rows.Count} kernel service findings.");
    }

    private void OnAcRemoveServiceClick(object sender, RoutedEventArgs args)
    {
        var selected = AcServicesGrid.SelectedItems.OfType<KernelServiceRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Kaldırılacak bir servis seçin.", "Select a service to remove."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = CheatRemnantCleaner.RemoveOrphanedService(row.ServiceName, row.FindingReason);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        AcServicesStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} servis kaldırıldı.", $"Removed {okCount}/{selected.Count} service(s).");
        ShowToast(AcServicesStatusText.Text);
    }

    private async void OnAcScanGameFoldersClick(object sender, RoutedEventArgs args)
    {
        AcRemnantsStatusText.Text = UiText.Pick("Oyun klasörleri proxy DLL ve yükleyici kalıntıları için taranıyor...", "Scanning game folders for proxy DLLs & loader remnants...");
        var findings = await Task.Run(() => CheatRemnantCleaner.ScanGameFoldersForRemnants());
        BindGameRemnants(findings);
    }

    private async void OnAcScanCustomGameFolderClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog { Title = UiText.Pick("Taranacak Oyun Klasörünü Seçin", "Select Game Folder to Scan") };
        if (dlg.ShowDialog(this) != true) return;
        AcRemnantsStatusText.Text = UiText.Pick("Özel oyun klasörü taranıyor...", "Scanning custom game folder...");
        var findings = await Task.Run(() => CheatRemnantCleaner.ScanGameFoldersForRemnants([("Custom", dlg.FolderName)]));
        BindGameRemnants(findings);
    }

    private void BindGameRemnants(IReadOnlyList<GameRemnantFinding> findings)
    {
        AcRemnantsGrid.ItemsSource = findings.Select(f =>
            new GameRemnantRowVm(f.FileName, f.Platform, f.Kind, f.SignatureStatus, f.FilePath, f.Reason, f)).ToList();
        AcRemnantsStatusText.Text = UiText.Pick($"{findings.Count} oyun klasörü kalıntısı bulundu.", $"Found {findings.Count} game folder remnant(s).");
    }

    private void OnAcQuarantineRemnantClick(object sender, RoutedEventArgs args)
        => RemoveSelectedRemnant(RemnantRemovalMode.Quarantine);

    private void OnAcRecycleRemnantClick(object sender, RoutedEventArgs args)
        => RemoveSelectedRemnant(RemnantRemovalMode.RecycleBin);

    private void RemoveSelectedRemnant(RemnantRemovalMode mode)
    {
        var selected = AcRemnantsGrid.SelectedItems.OfType<GameRemnantRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Önce bir oyun kalıntısı seçin.", "Select a game remnant first."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = CheatRemnantCleaner.RemoveGameRemnant(row.FilePath, mode, row.Reason);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        AcRemnantsStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} kalıntı işlendi.", $"Processed {okCount}/{selected.Count} remnant(s).");
        ShowToast(AcRemnantsStatusText.Text);
        RefreshRollbackLogList();
    }

    private void OnAcRefreshRollbackClick(object sender, RoutedEventArgs args) => RefreshRollbackLogList();

    private void RefreshRollbackLogList()
    {
        var entries = CheatRemnantCleaner.LoadRollbackLog()
            .Select(r => new RemnantRollbackRowVm(r.RollbackId, r.Mode.ToString(), r.OriginalPath, r.RemovedAt.LocalDateTime.ToString("g"), r.Restored ? UiText.Pick("Evet", "Yes") : UiText.Pick("Hayır", "No")))
            .ToList();
        AcRollbackGrid.ItemsSource = entries;
    }

    private void OnAcRestoreRollbackClick(object sender, RoutedEventArgs args)
    {
        if (AcRollbackGrid.SelectedItem is not RemnantRollbackRowVm row)
        {
            ShowToast(UiText.Pick("Geri alınacak bir kayıt seçin.", "Select a rollback entry to restore."));
            return;
        }
        var res = CheatRemnantCleaner.RestoreQuarantinedRemnant(row.RollbackId);
        AcRemnantsStatusText.Text = res.Message;
        ShowToast(res.Message);
        RefreshRollbackLogList();
    }

    // =========================================================================
    // TAB 17: STORAGE & REPAIR
    // =========================================================================

    private void OnStorageRepairOpened()
    {
        if (_storageLoaded) return;
        _storageLoaded = true;
        StorageCategoryCombo.ItemsSource = Enum.GetValues<LargeFileCategory>();
        StorageCategoryCombo.SelectedItem = LargeFileCategory.All;
        StorageRootPathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        RefreshRestorePointsList();
    }

    private void OnStorageBrowseClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog { Title = UiText.Pick("Analiz Edilecek Klasörü Seçin", "Select Folder to Analyze") };
        if (dlg.ShowDialog(this) == true)
            StorageRootPathBox.Text = dlg.FolderName;
    }

    private async void OnStorageAnalyzeClick(object sender, RoutedEventArgs args)
    {
        var root = StorageRootPathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            ShowToast(UiText.Pick("Geçerli bir klasör yolu girin.", "Enter a valid folder path."));
            return;
        }
        _storageCts?.Cancel();
        _storageCts = new CancellationTokenSource();
        var cat = StorageCategoryCombo.SelectedItem is LargeFileCategory c ? c : LargeFileCategory.All;
        var progress = new Progress<DiskAnalysisProgress>(p =>
            StorageAnalysisStatusText.Text = UiText.Pick($"Taranıyor: {p.ScannedFiles} dosya ({FormatSize(p.ScannedBytes)})...", $"Scanning: {p.ScannedFiles} files ({FormatSize(p.ScannedBytes)})..."));

        var res = await _diskAnalyzer.AnalyzeAsync(root, categoryFilter: cat, progress: progress, cancellationToken: _storageCts.Token);
        StorageFoldersGrid.ItemsSource = res.LargestFolders.Select(f => new DiskFolderRowVm(f.Name, FormatSize(f.SizeBytes), f.FileCount, f.Path)).ToList();
        StorageLargeFilesGrid.ItemsSource = res.LargeFiles.Select(f => new DiskLargeFileRowVm(f.Name, f.Category.ToString(), FormatSize(f.SizeBytes), f.LastModifiedUtc.ToLocalTime().ToString("g"), f.Path)).ToList();
        StorageAnalysisStatusText.Text = UiText.Pick(
            $"Tamamlandı: {res.TotalScannedFiles} dosya ({FormatSize(res.TotalScannedBytes)}), {res.LargeFiles.Count} büyük dosya.",
            $"Done: {res.TotalScannedFiles} files ({FormatSize(res.TotalScannedBytes)}), {res.LargeFiles.Count} large file(s).");
    }

    private async void OnStorageFindDuplicatesClick(object sender, RoutedEventArgs args)
    {
        var root = StorageRootPathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            ShowToast(UiText.Pick("Geçerli bir klasör yolu girin.", "Enter a valid folder path."));
            return;
        }
        _storageCts?.Cancel();
        _storageCts = new CancellationTokenSource();
        var progress = new Progress<DuplicateScanProgress>(p =>
        {
            StorageAnalysisStatusText.Text = p.Stage switch
            {
                "Scanning" => UiText.Pick("Aşama 1/3 — Dosyalar boyuta göre taranıyor...", "Stage 1/3 — Indexing files by size..."),
                "PartialHash" => UiText.Pick($"Aşama 2/3 — Hızlı 32 KB ön karşılaştırma: {p.ProcessedFiles}/{p.CandidateFiles}", $"Stage 2/3 — Fast 32 KB pre-check: {p.ProcessedFiles}/{p.CandidateFiles}"),
                "FullHash" => UiText.Pick($"Aşama 3/3 — Tam SHA-256 doğrulama: {p.ProcessedFiles}/{p.CandidateFiles}", $"Stage 3/3 — Full SHA-256 verification: {p.ProcessedFiles}/{p.CandidateFiles}"),
                _ => $"{p.Stage}: {p.ProcessedFiles}/{p.CandidateFiles}"
            };
        });

        var res = await _diskAnalyzer.FindDuplicatesAsync(root, minFileSizeBytes: 1024 * 1024, progress: progress, cancellationToken: _storageCts.Token);
        _lastDuplicateGroups = res.Groups;
        var rows = new List<DuplicateFileRowVm>();
        foreach (var g in res.Groups)
        {
            foreach (var f in g.Files)
            {
                rows.Add(new DuplicateFileRowVm
                {
                    IsSelected = !f.IsRecommendedKeep,
                    FileName = Path.GetFileName(f.Path),
                    Directory = f.Directory,
                    SizeText = FormatSize(f.SizeBytes),
                    Sha256Short = g.Sha256[..Math.Min(12, g.Sha256.Length)],
                    KeepBadge = f.IsRecommendedKeep ? UiText.Pick("KORU", "KEEP") : UiText.Pick("ÇİFT", "DUPE"),
                    FullPath = f.Path
                });
            }
        }
        StorageDuplicatesGrid.ItemsSource = rows;
        StorageAnalysisStatusText.Text = UiText.Pick(
            $"{res.Groups.Count} çift grup bulundu, kazanılabilir alan: {FormatSize(res.TotalReclaimableBytes)}.",
            $"Found {res.Groups.Count} duplicate group(s), reclaimable: {FormatSize(res.TotalReclaimableBytes)}.");
    }

    private void OnStorageCancelClick(object sender, RoutedEventArgs args) => _storageCts?.Cancel();

    private void OnStorageTrashDuplicatesClick(object sender, RoutedEventArgs args)
    {
        if (StorageDuplicatesGrid.ItemsSource is not IEnumerable<DuplicateFileRowVm> rows) return;
        var selected = rows.Where(r => r.IsSelected).Select(r => r.FullPath).ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Geri dönüşüme taşınacak çift dosya seçin.", "Select duplicate files to move to Recycle Bin."));
            return;
        }
        var res = _diskAnalyzer.MoveSelectedDuplicatesToRecycleBin(_lastDuplicateGroups, selected);
        StorageAnalysisStatusText.Text = UiText.Pick(
            $"{res.MovedCount} dosya geri dönüşüme taşındı ({FormatSize(res.FreedBytes)}). Hata: {res.FailedCount}.",
            $"Moved {res.MovedCount} duplicate(s) to Recycle Bin ({FormatSize(res.FreedBytes)}). Failed: {res.FailedCount}.");
        ShowToast(StorageAnalysisStatusText.Text);
    }

    private void OnDeepCleanPreviewClick(object sender, RoutedEventArgs args)
    {
        var cfg = _settings.Load();
        _lastDeepCleanTargets = _deepRepair.PreviewTargets(includeMissing: false);
        DeepCleanTargetsGrid.ItemsSource = _lastDeepCleanTargets.Select(t =>
        {
            var isProtected = CacheExclusionPolicy.IsExcluded(t.Id, t.Name, t.Category, t.Path, cfg.ProtectGameShaderCaches, cfg.ExcludedCacheEntries);
            return new DeepCleanTargetRowVm
            {
                IsSelected = !isProtected,
                Id = t.Id,
                Name = isProtected ? $"{t.Name} ({UiText.Pick("Korunuyor", "Protected")})" : t.Name,
                Category = t.Category,
                SizeText = FormatSize(t.SizeBytes),
                FileCount = t.FileCount,
                Path = t.Path
            };
        }).ToList();
        RepairStatusText.Text = UiText.Pick(
            $"{_lastDeepCleanTargets.Count} temizlenebilir hedef bulundu ({FormatSize(_lastDeepCleanTargets.Sum(t => t.SizeBytes))}). Korunan oyun önbellekleri işaretsiz bırakıldı.",
            $"Previewed {_lastDeepCleanTargets.Count} cleanable target(s) ({FormatSize(_lastDeepCleanTargets.Sum(t => t.SizeBytes))}). Protected game caches are unchecked.");
    }

    private void OnDeepCleanRunClick(object sender, RoutedEventArgs args)
    {
        if (DeepCleanTargetsGrid.ItemsSource is not IEnumerable<DeepCleanTargetRowVm> rows) return;
        var ids = rows.Where(r => r.IsSelected).Select(r => r.Id).ToList();
        if (ids.Count == 0)
        {
            ShowToast(UiText.Pick("Temizlenecek hedef seçin (korunan oyun önbellekleri atlanır).", "Select clean targets first (protected game caches are skipped)."));
            return;
        }
        var cfg = _settings.Load();
        var res = _deepRepair.CleanTargets(ids, cfg.ProtectGameShaderCaches, cfg.ExcludedCacheEntries);
        RepairStatusText.Text = UiText.Pick(
            $"Temizlendi: {res.DeletedFiles} dosya ({FormatSize(res.FreedBytes)}), kilitli atlanan: {res.SkippedLockedFiles}.",
            $"Cleaned {res.DeletedFiles} file(s) ({FormatSize(res.FreedBytes)}), skipped locked: {res.SkippedLockedFiles}.");
        ShowToast(RepairStatusText.Text);
    }

    private async void OnRepairSfcClick(object sender, RoutedEventArgs args) => await RunRepairKindAsync(RepairCommandKind.SfcScanNow);
    private async void OnRepairDismRestoreClick(object sender, RoutedEventArgs args) => await RunRepairKindAsync(RepairCommandKind.DismRestoreHealth);
    private async void OnRepairDismAnalyzeClick(object sender, RoutedEventArgs args) => await RunRepairKindAsync(RepairCommandKind.DismAnalyzeComponentStore);
    private async void OnRepairIconCacheClick(object sender, RoutedEventArgs args) => await RunRepairKindAsync(RepairCommandKind.RebuildIconAndFontCache);

    private async Task RunRepairKindAsync(RepairCommandKind kind)
    {
        RepairOutputBox.Clear();
        RepairStatusText.Text = UiText.Pick($"{kind} çalıştırılıyor...", $"Running {kind}...");
        var progress = new Progress<RepairStreamLine>(line =>
        {
            RepairOutputBox.AppendText(line.Text + Environment.NewLine);
            RepairOutputBox.ScrollToEnd();
        });
        var res = await _deepRepair.RunRepairAsync(kind, progress);
        RepairStatusText.Text = $"{res.Summary} (Exit: {res.ExitCode})";
        ShowToast(res.Summary);
    }

    private void OnRefreshRestorePointsClick(object sender, RoutedEventArgs args) => RefreshRestorePointsList();

    private void RefreshRestorePointsList()
    {
        RestorePointsGrid.ItemsSource = DeepSystemCleanerAndRepair.ListRestorePoints();
    }

    private void OnCreateRestorePointClick(object sender, RoutedEventArgs args)
    {
        var desc = string.IsNullOrWhiteSpace(RestorePointDescBox.Text) ? "Fosheptic Manual Restore Point" : RestorePointDescBox.Text.Trim();
        var res = DeepSystemCleanerAndRepair.CreateRestorePoint(desc);
        RepairStatusText.Text = res.Message;
        ShowToast(res.Message);
        RefreshRestorePointsList();
    }

    private IReadOnlyList<AppxPackageRowVm> _allAppxRows = [];

    private async void OnLoadAppxClick(object sender, RoutedEventArgs args)
    {
        BloatwareStatusText.Text = UiText.Pick("Yüklü UWP/Appx paketleri listeleniyor...", "Loading installed UWP/Appx packages...");
        var pkgs = await _bloatManager.GetInstalledAppxPackagesAsync();
        _allAppxRows = pkgs.Select(p => new AppxPackageRowVm(
            p.Name, p.Publisher, p.Version,
            p.IsProtectedSystem ? UiText.Pick("Korumalı", "Protected") : UiText.Pick("Kaldırılabilir", "Removable"),
            p.IsProtectedSystem, p.PackageFullName)).ToList();
        ApplyAppxFilter();
        BloatwareStatusText.Text = UiText.Pick($"{pkgs.Count} Appx paketi yüklendi.", $"Loaded {pkgs.Count} Appx package(s).");
    }

    private void OnShowProtectedAppxChanged(object sender, RoutedEventArgs args)
    {
        if (!IsLoaded) return;
        ApplyAppxFilter();
    }

    private void ApplyAppxFilter()
    {
        var showProtected = ChkShowProtectedAppx.IsChecked == true;
        AppxGrid.ItemsSource = showProtected
            ? _allAppxRows
            : _allAppxRows.Where(p => !p.IsProtectedSystem).ToList();
    }

    private void OnAppxSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        var selected = AppxGrid.SelectedItems.OfType<AppxPackageRowVm>().ToList();
        BtnRemoveAppx.IsEnabled = selected.Count > 0 && selected.All(p => !p.IsProtectedSystem);
    }

    private void OnContextMenuSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        var selected = ContextMenuGrid.SelectedItems.OfType<ContextMenuRowVm>().ToList();
        BtnToggleContextMenu.IsEnabled = selected.Count > 0 && selected.All(c => !BloatwareAndTasksManager.IsProtectedContextMenuExtension(c.Raw, out _));
    }

    private async void OnRemoveAppxClick(object sender, RoutedEventArgs args)
    {
        var selected = AppxGrid.SelectedItems.OfType<AppxPackageRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Kaldırılacak bir Appx paketi seçin.", "Select an Appx package to remove."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = await _bloatManager.RemoveAppxPackageAsync(row.PackageFullName, row.Name);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        BloatwareStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} Appx paketi kaldırıldı.", $"Removed {okCount}/{selected.Count} Appx package(s).");
        ShowToast(BloatwareStatusText.Text);
        if (okCount > 0) OnLoadAppxClick(sender, args);
    }

    private async void OnLoadScheduledTasksClick(object sender, RoutedEventArgs args)
    {
        BloatwareStatusText.Text = UiText.Pick("Zamanlanmış görevler yükleniyor...", "Loading scheduled tasks...");
        var tasks = await _bloatManager.ListScheduledTasksAsync();
        ScheduledTasksGrid.ItemsSource = tasks.Select(t => new ScheduledTaskRowVm(
            t.TaskName, t.TaskPath, t.IsEnabled ? UiText.Pick("Etkin", "Enabled") : UiText.Pick("Devre Dışı", "Disabled"),
            t.Author ?? "—", t.ActionCommand ?? "—", t)).ToList();
        BloatwareStatusText.Text = UiText.Pick($"{tasks.Count} zamanlanmış görev yüklendi.", $"Loaded {tasks.Count} scheduled task(s).");
    }

    private async void OnToggleScheduledTaskClick(object sender, RoutedEventArgs args)
    {
        var selected = ScheduledTasksGrid.SelectedItems.OfType<ScheduledTaskRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Değiştirilecek bir görev seçin.", "Select a scheduled task to toggle."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = await _bloatManager.SetScheduledTaskEnabledAsync(row.Raw, !row.Raw.IsEnabled);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        BloatwareStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} görev güncellendi.", $"Toggled {okCount}/{selected.Count} scheduled task(s).");
        ShowToast(BloatwareStatusText.Text);
        if (okCount > 0) OnLoadScheduledTasksClick(sender, args);
    }

    private void OnLoadContextMenuClick(object sender, RoutedEventArgs args)
    {
        var exts = _bloatManager.ListContextMenuExtensions();
        ContextMenuGrid.ItemsSource = exts.Select(e => new ContextMenuRowVm(
            e.Name, e.RegistryRoot, e.Clsid,
            e.IsEnabled ? UiText.Pick("Etkin", "Enabled") : UiText.Pick("Devre Dışı", "Disabled"),
            e.DllPath ?? e.SubKeyPath, e)).ToList();
        BloatwareStatusText.Text = UiText.Pick($"{exts.Count} sağ tık eklentisi listelendi.", $"Loaded {exts.Count} context menu extension(s).");
    }

    private void OnToggleContextMenuClick(object sender, RoutedEventArgs args)
    {
        var selected = ContextMenuGrid.SelectedItems.OfType<ContextMenuRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Değiştirilecek bir sağ tık eklentisi seçin.", "Select a context menu extension to toggle."));
            return;
        }
        var okCount = 0;
        string? lastMsg = null;
        foreach (var row in selected)
        {
            var res = _bloatManager.SetContextMenuExtensionEnabled(row.Raw, !row.Raw.IsEnabled);
            lastMsg = res.Message;
            if (res.Success) okCount++;
        }
        BloatwareStatusText.Text = selected.Count == 1
            ? (lastMsg ?? string.Empty)
            : UiText.Pick($"{okCount}/{selected.Count} sağ tık eklentisi güncellendi.", $"Toggled {okCount}/{selected.Count} context menu extension(s).");
        ShowToast(BloatwareStatusText.Text);
        if (okCount > 0) OnLoadContextMenuClick(sender, args);
    }

    // =========================================================================
    // TAB 18: NETWORK, GAME MODE & CRASH ANALYZER
    // =========================================================================

    private void OnNetGameDiagOpened()
    {
        if (_netGameLoaded) return;
        _netGameLoaded = true;
        GamePowerPlanCombo.ItemsSource = Enum.GetValues<PowerPlanPreset>();
        var cfg = _gameMode.LoadConfig();
        GamePowerPlanCombo.SelectedItem = cfg.TargetPowerPlan;
        ChkGameThrottleBg.IsChecked = cfg.ThrottleBackgroundApps;
        GameWatchExesBox.Text = string.Join(", ", cfg.WatchExecutables);

        var adapters = _netDns.GetActiveAdapters();
        NetAdapterCombo.ItemsSource = adapters.Select(a => a.InterfaceName).ToList();
        if (NetAdapterCombo.Items.Count > 0) NetAdapterCombo.SelectedIndex = 0;

        RefreshPowerAndBatteryInfo();
    }

    private void OnGameWatcherToggled(object sender, RoutedEventArgs args)
    {
        if (ChkGameWatcherEnabled.IsChecked == true)
        {
            _gameMode.StartWatcher();
            PowerBatteryStatusText.Text = UiText.Pick("Oto Oyun/Odak Modu izleyicisi başlatıldı.", "Auto Game/Focus Mode watcher started.");
        }
        else
        {
            _gameMode.StopWatcher();
            PowerBatteryStatusText.Text = UiText.Pick("Oto Oyun/Odak Modu izleyicisi durduruldu.", "Auto Game/Focus Mode watcher stopped.");
        }
    }

    private void OnSaveGameConfigClick(object sender, RoutedEventArgs args)
    {
        var exes = GameWatchExesBox.Text
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        var plan = GamePowerPlanCombo.SelectedItem is PowerPlanPreset p ? p : PowerPlanPreset.HighPerformance;
        var existing = _gameMode.LoadConfig();
        _gameMode.SaveConfig(new GameModeConfig(exes, plan, ChkGameThrottleBg.IsChecked == true, existing.ProcessRules));
        ShowToast(UiText.Pick("Oyun Modu yapılandırması kaydedildi.", "Game Mode config saved."));
    }

    private void OnRestoreGameStateClick(object sender, RoutedEventArgs args)
    {
        var res = _gameMode.RestorePreviousPowerState();
        PowerBatteryStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnRefreshPowerBatteryClick(object sender, RoutedEventArgs args) => RefreshPowerAndBatteryInfo();

    private void RefreshPowerAndBatteryInfo()
    {
        var bat = _gameMode.GetBatteryHealth();
        var hib = _gameMode.GetHibernationInfo();
        var batText = bat.HasBattery
            ? $"{bat.DeviceName} ({bat.HealthPercent?.ToString("0.0") ?? "—"}%, {bat.EstimatedChargeRemainingPercent?.ToString() ?? "—"}%)"
            : UiText.Pick("Pil yok (Masaüstü)", "No battery (Desktop)");
        PowerBatteryStatusText.Text = UiText.Pick(
            $"Pil: {batText} | Hazırda Beklet: {(hib.IsEnabled ? "Açık" : "Kapalı")} ({FormatSize(hib.FileSizeBytes)})",
            $"Battery: {batText} | Hibernation: {(hib.IsEnabled ? "Enabled" : "Disabled")} ({FormatSize(hib.FileSizeBytes)})");
    }

    private void OnToggleHibernationClick(object sender, RoutedEventArgs args)
    {
        var hib = _gameMode.GetHibernationInfo();
        var res = _gameMode.SetHibernationEnabled(!hib.IsEnabled);
        ShowToast(res.Message);
        RefreshPowerAndBatteryInfo();
    }

    private async void OnRunDnsBenchmarkClick(object sender, RoutedEventArgs args)
    {
        NetDnsStatusText.Text = UiText.Pick("DNS gecikme testi çalıştırılıyor...", "Running DNS latency benchmark...");
        var results = await _netDns.RunDnsBenchmarkAsync();
        DnsBenchmarkGrid.ItemsSource = results.Select(r => new DnsBenchmarkRowVm(
            r.Provider.Name,
            r.Provider.PrimaryIpv4,
            r.Provider.SecondaryIpv4,
            r.AverageLatencyMs.HasValue ? $"{r.AverageLatencyMs:0.1} ms" : "—",
            r.JitterMs.HasValue ? $"{r.JitterMs:0.1} ms" : "—",
            $"{r.PacketLossPercent:0}%",
            r.IsReachable ? UiText.Pick("Evet", "Yes") : UiText.Pick("Hayır", "No"),
            r.Provider)).ToList();
        NetDnsStatusText.Text = UiText.Pick($"{results.Count} DNS sağlayıcı test edildi.", $"Benchmarked {results.Count} DNS provider(s).");
    }

    private void OnApplySelectedDnsClick(object sender, RoutedEventArgs args)
    {
        if (NetAdapterCombo.SelectedItem is not string iface || DnsBenchmarkGrid.SelectedItem is not DnsBenchmarkRowVm row)
        {
            ShowToast(UiText.Pick("Bir ağ bağdaştırıcısı ve DNS sağlayıcısı seçin.", "Select a network adapter and a DNS provider."));
            return;
        }
        _netDns.CaptureAndSaveDnsBackup();
        var res = _netDns.ApplyDnsPreset(iface, row.Provider);
        NetDnsStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnRestoreDhcpDnsClick(object sender, RoutedEventArgs args)
    {
        if (NetAdapterCombo.SelectedItem is not string iface)
        {
            ShowToast(UiText.Pick("Bir ağ bağdaştırıcısı seçin.", "Select a network adapter."));
            return;
        }
        var res = _netDns.RestoreDhcpDns(iface);
        NetDnsStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private async void OnRunNetworkRepairClick(object sender, RoutedEventArgs args)
    {
        NetDnsStatusText.Text = UiText.Pick("Ağ onarım adımları çalıştırılıyor...", "Running network repair steps...");
        var res = await Task.Run(() => _netDns.RunNetworkRepair());
        NetDnsStatusText.Text = res.Summary;
        ShowToast(res.Summary);
    }

    private async void OnAnalyzeBsodClick(object sender, RoutedEventArgs args)
    {
        BsodHwStatusText.Text = UiText.Pick("BSOD ve çökme günlükleri analiz ediliyor...", "Analyzing BSOD minidumps & crash events...");
        var report = await Task.Run(() => _bsodHw.AnalyzeBsodAndCrashes());
        MinidumpsGrid.ItemsSource = report.Minidumps.Select(d => new MinidumpRowVm(
            d.FileName,
            d.DumpTimestampUtc?.LocalDateTime.ToString("g") ?? "—",
            FormatSize(d.SizeBytes),
            d.Format,
            UiText.IsTurkish ? (d.SummaryTr ?? "—") : (d.SummaryEn ?? "—"),
            d.FilePath)).ToList();
        CrashEventsGrid.ItemsSource = report.CrashEvents.Select(c => new CrashEventRowVm(
            c.Source, c.EventId, c.TimeCreatedUtc.LocalDateTime.ToString("g"),
            c.BugCheckCode.HasValue ? $"0x{c.BugCheckCode.Value:X8}" : "—",
            UiText.IsTurkish ? c.SummaryTr : c.SummaryEn)).ToList();
        BsodHwStatusText.Text = UiText.IsTurkish ? report.OverallSummaryTr : report.OverallSummaryEn;
    }

    private async void OnLoadHardwareDriversClick(object sender, RoutedEventArgs args)
    {
        BsodHwStatusText.Text = UiText.Pick("Donanım kimliği ve 3. parti sürücüler yükleniyor...", "Loading hardware identity & 3rd-party drivers...");
        var (hw, drivers) = await Task.Run(() => (_bsodHw.GetHardwareIdentity(), _bsodHw.GetThirdPartyDrivers()));
        ThirdPartyDriversGrid.ItemsSource = drivers.Select(d => new ThirdPartyDriverRowVm(
            d.PublishedName, d.OriginalName, d.ProviderName, d.ClassName, d.DriverVersion, d.SignerName)).ToList();
        BsodHwStatusText.Text = $"CPU: {hw.CpuName} ({hw.CpuCores}C/{hw.CpuLogicalProcessors}T) | GPU: {hw.GpuName} | RAM: {FormatSize(hw.TotalRamBytes)} | BIOS: {hw.BiosVendor} {hw.BiosVersion} | {drivers.Count} 3rd-party drivers";
    }

    private async void OnExportDriversClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog { Title = UiText.Pick("Sürücülerin Dışa Aktarılacağı Klasörü Seçin", "Select Folder to Export 3rd-Party Drivers") };
        if (dlg.ShowDialog(this) != true) return;
        BsodHwStatusText.Text = UiText.Pick("3. parti sürücüler dışa aktarılıyor...", "Exporting 3rd-party drivers...");
        var res = await Task.Run(() => _bsodHw.ExportThirdPartyDrivers(dlg.FolderName));
        BsodHwStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnFileToolBrowseClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog { Title = UiText.Pick("Dosya Seçin", "Select File"), CheckFileExists = true };
        if (dlg.ShowDialog(this) == true)
            FileToolPathBox.Text = dlg.FileName;
    }

    private void OnFileToolVerifyClick(object sender, RoutedEventArgs args)
    {
        var path = FileToolPathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(path))
        {
            ShowToast(UiText.Pick("Önce bir dosya seçin.", "Select a file first."));
            return;
        }
        var res = BsodAndHardwareDiagnostics.VerifyFileHashAndSignature(path);
        FileToolResultText.Text = $"SHA-256: {res.Sha256Hex}\nSize: {FormatSize(res.FileSizeBytes)}\nSigned: {res.HasAuthenticodeSignature} | Signer: {res.SignerSubject ?? "—"}\n{res.Summary}";
    }

    private void OnFileToolShredClick(object sender, RoutedEventArgs args)
    {
        var path = FileToolPathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            ShowToast(UiText.Pick("Geçerli bir dosya seçin.", "Select an existing file."));
            return;
        }
        var confirm = MessageBox.Show(
            this,
            UiText.Pick(
                $"'{path}' dosyası 3 geçişli üzerine yazma ile KALICI olarak silinecek. SSD sürücülerde wear-leveling nedeniyle tüm blokların silinmesi garanti edilemez. Devam edilsin mi?",
                $"'{path}' will be PERMANENTLY shredded (3-pass overwrite). Note: On SSDs, wear-leveling may retain old blocks. Continue?"),
            UiText.Pick("Dosya Parçalama Onayı", "Confirm File Shred"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var res = BsodAndHardwareDiagnostics.ShredFile(path, confirmSsdOverride: true);
        FileToolResultText.Text = UiText.IsTurkish ? res.MessageTr : res.MessageEn;
        ShowToast(FileToolResultText.Text);
    }

    // =========================================================================
    // IN-APP UPDATER (GITHUB RELEASES + SHA-256 VERIFIED INSTALLER)
    // =========================================================================

    private readonly AppUpdateService _updater = new();
    private UpdateReleaseInfo? _latestRelease;
    private string? _verifiedInstallerPath;
    private string? _verifiedInstallerSha256;

    private void InitializeUpdaterOnStartup()
    {
        var data = _settings.Load();
        ChkCheckUpdatesOnStartup.IsChecked = data.CheckUpdatesOnStartup;
        if (!data.CheckUpdatesOnStartup) return;

        _ = CheckForUpdatesQuietAsync();
    }

    private async Task CheckForUpdatesQuietAsync()
    {
        try
        {
            var res = await _updater.CheckForUpdatesAsync();
            if (res.Success && res.UpdateAvailable && res.LatestRelease is not null)
            {
                _latestRelease = res.LatestRelease;
                ApplyUpdateAvailableIndicators(_latestRelease.TagName);
            }
        }
        catch
        {
            // Quiet startup check should never disrupt startup
        }
    }

    private void ApplyUpdateAvailableIndicators(string? tagName)
    {
        if (!string.IsNullOrWhiteSpace(tagName))
        {
            BtnCheckUpdates.Content = UiText.Pick("Güncelleme Mevcut!", "Update Available!");
            BtnTopUpdates.Content = UiText.Pick($"Yeni Güncelleme · {tagName}", $"New Update · {tagName}");
            BtnTopUpdates.Style = (Style)FindResource("PrimaryButton");
            LblNavUpdatesHub.Text = UiText.Pick("Güncellemeler · Yeni", "Updates · New");
            _commandDock?.SetUpdateAvailable(tagName);
        }
        else
        {
            BtnTopUpdates.Content = UiText.Pick("Güncellemeler", "Updates");
            BtnTopUpdates.Style = (Style)FindResource("GhostButton");
            LblNavUpdatesHub.Text = UiText.Pick("Güncellemeler", "Updates");
            _commandDock?.SetUpdateAvailable(null);
        }
    }

    private void OnOpenUpdateModalClick(object sender, RoutedEventArgs args)
    {
        ChkCheckUpdatesOnStartup.IsChecked = _settings.Load().CheckUpdatesOnStartup;
        var current = AppUpdateService.GetCurrentVersion();
        UpdateVersionSummaryText.Text = UiText.Pick(
            $"Mevcut sürüm: v{current.ToString(3)}",
            $"Current version: v{current.ToString(3)}");
        UpdateOverlay.Visibility = Visibility.Visible;
        WindowAnimations.AnimatePanelEntranceAsync(UpdateOverlay);
        if (_latestRelease is not null)
        {
            UpdateVersionSummaryText.Text = UiText.Pick(
                $"Mevcut: v{current.ToString(3)}  ->  Yeni: {_latestRelease.TagName}",
                $"Current: v{current.ToString(3)}  ->  Latest: {_latestRelease.TagName}");
            UpdateReleaseNotesBox.Text = _latestRelease.Body ?? string.Empty;
            BtnUpdateDownload.IsEnabled = true;
        }
        else
        {
            _ = RunUpdateCheckInModalAsync();
        }
    }

    private void OnCloseUpdateModalClick(object sender, RoutedEventArgs args)
    {
        UpdateOverlay.Visibility = Visibility.Collapsed;
    }

    private void OnCheckUpdatesStartupChanged(object sender, RoutedEventArgs args)
    {
        if (!IsLoaded) return;
        var enabled = ChkCheckUpdatesOnStartup.IsChecked == true;
        _settings.Update(s => s with { CheckUpdatesOnStartup = enabled });
    }

    private async void OnCheckUpdatesNowClick(object sender, RoutedEventArgs args)
    {
        await RunUpdateCheckInModalAsync();
    }

    private async Task RunUpdateCheckInModalAsync()
    {
        BtnUpdateCheckNow.IsEnabled = false;
        BtnUpdateDownload.IsEnabled = false;
        BtnUpdateInstall.IsEnabled = false;
        _verifiedInstallerPath = null;
        _verifiedInstallerSha256 = null;
        UpdateStatusText.Text = UiText.Pick("GitHub Releases üzerinden güncellemeler denetleniyor...", "Checking GitHub Releases for updates...");

        try
        {
            var res = await _updater.CheckForUpdatesAsync();
            if (!res.Success)
            {
                UpdateStatusText.Text = res.ErrorMessage ?? UiText.Pick("Güncelleme denetimi başarısız.", "Update check failed.");
                return;
            }

            if (!res.UpdateAvailable || res.LatestRelease is null)
            {
                _latestRelease = null;
                ApplyUpdateAvailableIndicators(null);
                UpdateVersionSummaryText.Text = UiText.Pick(
                    $"Mevcut sürüm: v{res.CurrentVersion} (En güncel)",
                    $"Current version: v{res.CurrentVersion} (Up to date)");
                UpdateReleaseNotesBox.Text = string.Empty;
                UpdateStatusText.Text = UiText.Pick("En güncel sürümü kullanıyorsunuz.", "You are running the latest version.");
                return;
            }

            _latestRelease = res.LatestRelease;
            ApplyUpdateAvailableIndicators(_latestRelease.TagName);
            UpdateVersionSummaryText.Text = UiText.Pick(
                $"Mevcut: v{res.CurrentVersion}  ->  Yeni: {_latestRelease.TagName}",
                $"Current: v{res.CurrentVersion}  ->  Latest: {_latestRelease.TagName}");
            UpdateReleaseNotesBox.Text = _latestRelease.Body ?? string.Empty;
            UpdateStatusText.Text = UiText.Pick(
                $"Yeni sürüm bulundu: {_latestRelease.TagName}. İndirmek için 'İndir ve Doğrula' düğmesine basın.",
                $"Update available: {_latestRelease.TagName}. Click 'Download & Verify' to fetch and verify SHA-256.");
            BtnUpdateDownload.IsEnabled = true;
        }
        finally
        {
            BtnUpdateCheckNow.IsEnabled = true;
        }
    }

    private async void OnDownloadVerifyUpdateClick(object sender, RoutedEventArgs args)
    {
        if (_latestRelease is null) return;
        BtnUpdateDownload.IsEnabled = false;
        BtnUpdateInstall.IsEnabled = false;
        UpdateDownloadProgress.Value = 0;
        UpdateDownloadProgress.Visibility = Visibility.Visible;
        UpdateStatusText.Text = UiText.Pick("Kurulum dosyası indiriliyor ve SHA-256 doğrulanıyor...", "Downloading installer and verifying SHA-256...");

        var progress = new Progress<double>(pct => UpdateDownloadProgress.Value = pct * 100.0);
        var res = await _updater.DownloadAndVerifyAsync(_latestRelease, progress);

        if (!res.Success || string.IsNullOrWhiteSpace(res.FilePath) || string.IsNullOrWhiteSpace(res.ActualSha256))
        {
            UpdateDownloadProgress.Visibility = Visibility.Collapsed;
            UpdateStatusText.Text = res.ErrorMessage ?? UiText.Pick("İndirme veya SHA-256 doğrulaması başarısız.", "Download or SHA-256 verification failed.");
            BtnUpdateDownload.IsEnabled = true;
            return;
        }

        UpdateDownloadProgress.Value = 100;
        _verifiedInstallerPath = res.FilePath;
        _verifiedInstallerSha256 = res.ActualSha256;
        UpdateStatusText.Text = UiText.Pick(
            $"SHA-256 doğrulandı ({res.ActualSha256[..16]}...). Kuruluma hazır.",
            $"SHA-256 verified ({res.ActualSha256[..16]}...). Ready to install.");
        BtnUpdateInstall.IsEnabled = true;
    }

    private void OnInstallAndRestartClick(object sender, RoutedEventArgs args)
    {
        if (string.IsNullOrWhiteSpace(_verifiedInstallerPath) || string.IsNullOrWhiteSpace(_verifiedInstallerSha256))
            return;

        if (!AppUpdateService.LaunchVerifiedInstaller(_verifiedInstallerPath, _verifiedInstallerSha256, out var error))
        {
            UpdateStatusText.Text = error ?? UiText.Pick("Kurulum başlatılamadı.", "Failed to launch installer.");
            return;
        }

        Application.Current.Shutdown();
    }
}

public sealed class PercentStringToDoubleConverter : System.Windows.Data.IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
    {
        if (value is string s)
        {
            var cleaned = s.Replace("%", string.Empty, StringComparison.Ordinal).Trim();
            if (double.TryParse(cleaned, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var num))
                return Math.Clamp(num, 0.0, 100.0);
        }
        return 0.0;
    }

    public object ConvertBack(object value, Type targetType, object parameter, System.Globalization.CultureInfo culture)
        => System.Windows.Data.Binding.DoNothing;
}
