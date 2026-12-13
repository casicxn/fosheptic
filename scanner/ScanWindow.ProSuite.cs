using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;
using Fosheptic.Scanner.UI;
using Microsoft.Win32;

namespace Fosheptic.Scanner;

public partial class ScanWindow
{
    private readonly StartupAndHostsGuardService _guardService = new();
    private readonly FirewallAndNetworkGuardService _firewallNetService = new();
    private readonly PrivacyAndBrowserAuditService _privacyAuditService = new();
    private readonly WindowsUpdateAndHealthRepairService _wuRepairService = new();
    private readonly AppUninstallerAndLeftoverService _uninstallerService = new();
    private readonly FileUnlockerAndWingetService _unlockerWingetService = new();
    private readonly BootAndDiskBenchmarkService _bootDiskService = new();
    private readonly SmartCareAndThermalService _smartCareService = new();
    private readonly DriverAndWindowsUpdateService _driverWinUpdService = new();
    private readonly ThermalMonitor _thermalMonitor = new(85.0, 5);

    private MiniHudWindow? _miniHud;
    private CommandDockWindow? _commandDock;
    private bool _isAttachedToDock;
    private string? _attachedDockTab;
    private bool _proSuiteLoaded;
    private IReadOnlyList<CommandPaletteItem> _allCommands = [];

    private sealed record CommandPaletteItem(string Title, Action Execute);
    private sealed record UpdateRemnantRowVm(string Name, string SizeText, int FileCount, string Path, UpdateRemnantTarget Raw);
    private sealed record GuardResultRowVm(string Kind, string Target, string Detail, StartupGuardItem? StartupItem = null);
    private sealed record CamMicRowVm(
        string DeviceType,
        string AppIdentifier,
        string ActiveText,
        string LastUsedText,
        bool IsActive,
        Brush ActiveBg,
        Brush ActiveBorder,
        Brush ActiveFg);
    private sealed record BrowserExtRowVm(string Browser, string Name, string Version, string RiskText, string RiskReason, BrowserExtensionEntry Raw);
    private sealed record LeftoverRowVm(string Name, string Scope, string SizeText, string Path);
    private sealed record GamePingRowVm(string TargetName, string Host, string AvgMsText, string JitterMsText, string LossText);
    private sealed record SlowBootAppRowVm(string Name, string DegradationMsText, string TotalMsText);

    private void OnProSuiteOpened()
    {
        if (_proSuiteLoaded) return;
        _proSuiteLoaded = true;
        LoadPrivacyShieldState();
    }

    private void CheckThermalAlert(double? cpuTempC, double? gpuTempC)
    {
        if (ChkThermalAlert.IsChecked != true) return;
        var alert = _thermalMonitor.RecordReading(cpuTempC, gpuTempC);
        if (alert is null) return;
        if (IsVisible)
            ShowToast(alert.Message);
        else
            _trayIcon?.ShowBalloon("Fosheptic Thermal Alert", alert.Message);
    }

    // =========================================================================
    // 1-CLICK SMART CARE (OVERVIEW)
    // =========================================================================

    private async void OnSmartCareAuditClick(object sender, RoutedEventArgs args)
    {
        BtnSmartCareAudit.IsEnabled = false;
        SmartCareSummaryText.Text = UiText.Pick("Akıllı Bakım denetimi çalıştırılıyor...", "Running Smart Care audit...");
        try
        {
            var report = await _smartCareService.RunSmartCareAuditAsync();
            SmartCareScoreText.Text = $"{report.HealthScore}/100";
            SmartCareSummaryText.Text = report.Summary;
            ShowToast(UiText.Pick($"Akıllı Bakım Skoru: {report.HealthScore}/100", $"Smart Care Score: {report.HealthScore}/100"));
        }
        finally
        {
            BtnSmartCareAudit.IsEnabled = true;
        }
    }

    private async void OnSmartCareFixClick(object sender, RoutedEventArgs args)
    {
        BtnSmartCareFix.IsEnabled = false;
        SmartCareSummaryText.Text = UiText.Pick("Akıllı Bakım temizliği uygulanıyor...", "Applying 1-Click Smart Care fix...");
        try
        {
            var fix = await _smartCareService.RunSmartCareFixAsync();
            SmartCareSummaryText.Text = fix.Summary;
            ShowToast(fix.Summary);
        }
        finally
        {
            BtnSmartCareFix.IsEnabled = true;
        }
    }

    // =========================================================================
    // WINDOWS UPDATE REMNANTS & FULL SYSTEM HEALTH REPAIR (STORAGE TAB)
    // =========================================================================

    private async void OnScanUpdateRemnantsClick(object sender, RoutedEventArgs args)
    {
        BtnScanUpdateRemnants.IsEnabled = false;
        HealthRepairLogText.Text = UiText.Pick("Windows Update kalıntıları taranıyor...", "Scanning Windows Update remnants...");
        try
        {
            var targets = await _wuRepairService.ScanUpdateRemnantsAsync();
            UpdateRemnantsGrid.ItemsSource = targets
                .Select(t => new UpdateRemnantRowVm(t.Name, ShellHelpers.FormatBytes(t.SizeBytes), t.FileCount, t.Path, t))
                .ToList();
            var total = targets.Sum(t => t.SizeBytes);
            HealthRepairLogText.Text = UiText.Pick(
                $"{targets.Count} hedef bulundu · Kazanılabilir alan: {ShellHelpers.FormatBytes(total)}",
                $"Found {targets.Count} target(s) · Reclaimable: {ShellHelpers.FormatBytes(total)}");
        }
        finally
        {
            BtnScanUpdateRemnants.IsEnabled = true;
        }
    }

    private async void OnCleanUpdateRemnantsClick(object sender, RoutedEventArgs args)
    {
        var selected = UpdateRemnantsGrid.SelectedItems.OfType<UpdateRemnantRowVm>().Select(r => r.Raw).ToList();
        if (selected.Count == 0 && UpdateRemnantsGrid.ItemsSource is IEnumerable<UpdateRemnantRowVm> allRows)
            selected = allRows.Where(r => r.Raw.IsSafeToClean).Select(r => r.Raw).ToList();

        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Temizlenecek güncelleme kalıntısı seçin.", "Select update remnants to clean."));
            return;
        }

        BtnCleanUpdateRemnants.IsEnabled = false;
        try
        {
            var res = await _wuRepairService.CleanUpdateRemnantsAsync(selected);
            var msg = UiText.Pick(
                $"{res.DeletedFiles} dosya silindi ({ShellHelpers.FormatBytes(res.FreedBytes)} açıldı), {res.SkippedLockedFiles} kilitli atlandı.",
                $"Deleted {res.DeletedFiles} file(s) (freed {ShellHelpers.FormatBytes(res.FreedBytes)}), skipped {res.SkippedLockedFiles} locked.");
            HealthRepairLogText.Text = msg;
            ShowToast(msg);
            OnScanUpdateRemnantsClick(sender, args);
        }
        finally
        {
            BtnCleanUpdateRemnants.IsEnabled = true;
        }
    }

    private async void OnRunFullHealthRepairClick(object sender, RoutedEventArgs args)
    {
        BtnRunFullHealthRepair.IsEnabled = false;
        HealthRepairLogText.Clear();
        var progress = new Progress<string>(line =>
        {
            HealthRepairLogText.AppendText(line + Environment.NewLine);
            HealthRepairLogText.ScrollToEnd();
        });
        try
        {
            var res = await _wuRepairService.RunFullHealthRepairAsync(progress);
            HealthRepairLogText.AppendText(res.SummaryMessage + Environment.NewLine);
            ShowToast(res.SummaryMessage);
        }
        finally
        {
            BtnRunFullHealthRepair.IsEnabled = true;
        }
    }

    // =========================================================================
    // PRO GUARD & TOOLS TAB
    // =========================================================================

    private void OnGuardCaptureClick(object sender, RoutedEventArgs args)
    {
        var snap = _guardService.CaptureBaseline();
        GuardStatusText.Text = UiText.Pick(
            $"Baz alındı: {snap.StartupEntries.Count} başlangıç öğesi, {snap.HostsLines.Count} HOSTS satırı.",
            $"Baseline captured: {snap.StartupEntries.Count} startup entry(s), {snap.HostsLines.Count} HOSTS line(s).");
        ShowToast(GuardStatusText.Text);
    }

    private void OnGuardCheckClick(object sender, RoutedEventArgs args)
    {
        var report = _guardService.CheckForChanges();
        if (!report.HasBaseline)
        {
            GuardStatusText.Text = UiText.Pick("Henüz baz alınmadı. Önce 'Baz Al' butonuna tıklayın.", "No baseline captured yet. Click 'Capture Baseline' first.");
            return;
        }
        var rows = new List<GuardResultRowVm>();
        foreach (var s in report.NewStartupEntries)
            rows.Add(new GuardResultRowVm("Startup", $"{s.Hive}\\{s.ValueName}", s.Command, s));
        foreach (var h in report.AddedHostsLines)
            rows.Add(new GuardResultRowVm("HOSTS +", "hosts", h));
        GuardResultsGrid.ItemsSource = rows;
        GuardStatusText.Text = UiText.Pick(
            $"{report.NewStartupEntries.Count} yeni başlangıç öğesi, HOSTS değişti: {report.HostsModified}.",
            $"{report.NewStartupEntries.Count} new startup item(s), HOSTS modified: {report.HostsModified}.");
    }

    private void OnGuardBlockSelectedClick(object sender, RoutedEventArgs args)
    {
        var selected = GuardResultsGrid.SelectedItems.OfType<GuardResultRowVm>().Where(r => r.StartupItem is not null).ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Engellenecek başlangıç satırı seçin.", "Select startup row(s) to block."));
            return;
        }
        var ok = 0;
        foreach (var row in selected)
        {
            if (_guardService.BlockStartupEntry(row.StartupItem!).Success) ok++;
        }
        ShowToast(UiText.Pick($"{ok}/{selected.Count} başlangıç öğesi engellendi.", $"Blocked {ok}/{selected.Count} startup item(s)."));
        OnGuardCheckClick(sender, args);
    }

    private void OnGuardRestoreHostsClick(object sender, RoutedEventArgs args)
    {
        var res = _guardService.RestoreHostsBackup();
        GuardStatusText.Text = res.Message;
        ShowToast(res.Message);
    }

    private void OnFirewallBrowseClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog { Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*", CheckFileExists = true };
        if (dlg.ShowDialog(this) == true)
            TxtFirewallExePath.Text = dlg.FileName;
    }

    private async void OnFirewallBlockClick(object sender, RoutedEventArgs args)
    {
        var res = await _firewallNetService.BlockExecutableInternetAsync(TxtFirewallExePath.Text.Trim());
        ShowToast(res.Message);
        if (res.Success) await RefreshFirewallRulesAsync();
    }

    private async void OnFirewallUnblockClick(object sender, RoutedEventArgs args)
    {
        if (FirewallRulesGrid.SelectedItem is not FirewallRuleEntry rule)
        {
            ShowToast(UiText.Pick("Kaldırılacak güvenlik duvarı kuralı seçin.", "Select a firewall rule to unblock."));
            return;
        }
        var res = await _firewallNetService.UnblockExecutableInternetAsync(rule.RuleName);
        ShowToast(res.Message);
        if (res.Success) await RefreshFirewallRulesAsync();
    }

    private async void OnFirewallRefreshClick(object sender, RoutedEventArgs args) => await RefreshFirewallRulesAsync();

    private async Task RefreshFirewallRulesAsync()
    {
        FirewallRulesGrid.ItemsSource = await _firewallNetService.ListFoshepticFirewallRulesAsync();
    }

    private void OnRefreshCamMicClick(object sender, RoutedEventArgs args)
    {
        var entries = _privacyAuditService.GetCameraAndMicUsage()
            .OrderByDescending(e => e.IsActiveNow)
            .ThenByDescending(e => e.LastUsedStartUtc ?? DateTimeOffset.MinValue)
            .ToList();

        var activeBg = new SolidColorBrush(Color.FromRgb(0x12, 0x2B, 0x1A));
        var activeBorder = new SolidColorBrush(Color.FromRgb(0x28, 0x6B, 0x3A));
        var activeFg = new SolidColorBrush(Color.FromRgb(0x6E, 0xE7, 0x87));
        var idleBg = (Brush)FindResource("StatusInfoBg");
        var idleBorder = (Brush)FindResource("StatusInfoBorder");
        var idleFg = (Brush)FindResource("TextMutedBrush");

        CamMicGrid.ItemsSource = entries.Select(e => new CamMicRowVm(
            e.DeviceType,
            e.AppIdentifier,
            e.IsActiveNow ? UiText.Pick("AKTİF", "ACTIVE") : UiText.Pick("Pasif", "Idle"),
            e.LastUsedStartUtc?.LocalDateTime.ToString("g") ?? "—",
            e.IsActiveNow,
            e.IsActiveNow ? activeBg : idleBg,
            e.IsActiveNow ? activeBorder : idleBorder,
            e.IsActiveNow ? activeFg : idleFg)).ToList();
    }

    private void OnScanExtensionsClick(object sender, RoutedEventArgs args)
    {
        var exts = _privacyAuditService.ScanBrowserExtensions();
        ExtensionsGrid.ItemsSource = exts.Select(e => new BrowserExtRowVm(
            e.Browser,
            e.Name,
            e.Version,
            e.IsHighRisk ? UiText.Pick("Yüksek Risk", "High Risk") : UiText.Pick("Normal", "Normal"),
            e.RiskReason,
            e)).ToList();
    }

    private void OnRemoveExtensionClick(object sender, RoutedEventArgs args)
    {
        var selected = ExtensionsGrid.SelectedItems.OfType<BrowserExtRowVm>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Kaldırılacak eklenti seçin.", "Select browser extension(s) to remove."));
            return;
        }
        var ok = 0;
        foreach (var row in selected)
        {
            if (PrivacyAndBrowserAuditService.RemoveExtensionToRecycleBin(row.Raw.FolderPath).Success) ok++;
        }
        ShowToast(UiText.Pick($"{ok}/{selected.Count} eklenti geri dönüşüme taşındı.", $"Moved {ok}/{selected.Count} extension(s) to Recycle Bin."));
        OnScanExtensionsClick(sender, args);
    }

    private void LoadPrivacyShieldState()
    {
        var st = _privacyAuditService.GetPrivacyToggles();
        ChkPrivTelemetry.IsChecked = st.TelemetryDisabled;
        ChkPrivAdId.IsChecked = st.AdvertisingIdDisabled;
        ChkPrivActivity.IsChecked = st.ActivityHistoryDisabled;
        ChkPrivTailored.IsChecked = st.TailoredExperiencesDisabled;
        ChkPrivBing.IsChecked = st.BingWebSearchDisabled;
    }

    private void OnApplyPrivacyClick(object sender, RoutedEventArgs args)
    {
        var st = new PrivacyToggleState(
            ChkPrivTelemetry.IsChecked == true,
            ChkPrivAdId.IsChecked == true,
            ChkPrivActivity.IsChecked == true,
            ChkPrivTailored.IsChecked == true,
            ChkPrivBing.IsChecked == true);
        var res = _privacyAuditService.ApplyPrivacyToggles(st);
        ShowToast(res.Message);
    }

    private void OnRestorePrivacyShieldClick(object sender, RoutedEventArgs args)
    {
        var res = _privacyAuditService.RestorePrivacyDefaults();
        LoadPrivacyShieldState();
        ShowToast(res.Message);
    }

    private void OnScanUsbShieldClick(object sender, RoutedEventArgs args)
    {
        var drive = TxtUsbDrive.Text.Trim();
        var findings = PrivacyAndBrowserAuditService.ScanRemovableDrive(drive);
        UsbFindingsGrid.ItemsSource = findings;
        ShowToast(UiText.Pick($"{findings.Count} şüpheli USB öğesi bulundu.", $"Found {findings.Count} suspicious USB item(s)."));
    }

    private void OnLoadInstalledAppsClick(object sender, RoutedEventArgs args)
    {
        InstalledAppsGrid.ItemsSource = _uninstallerService.ListInstalledPrograms();
    }

    private void OnLaunchUninstallerClick(object sender, RoutedEventArgs args)
    {
        if (InstalledAppsGrid.SelectedItem is not InstalledProgramEntry app)
        {
            ShowToast(UiText.Pick("Kaldırılacak uygulamayı seçin.", "Select an installed app first."));
            return;
        }
        var res = AppUninstallerAndLeftoverService.LaunchUninstaller(app);
        ShowToast(res.Message);
    }

    private void OnScanAppLeftoversClick(object sender, RoutedEventArgs args)
    {
        if (InstalledAppsGrid.SelectedItem is not InstalledProgramEntry app)
        {
            ShowToast(UiText.Pick("Artıkları taranacak uygulamayı seçin.", "Select an app to scan leftovers."));
            return;
        }
        var leftovers = _uninstallerService.ScanProgramLeftovers(app.DisplayName, app.InstallLocation);
        LeftoversGrid.ItemsSource = leftovers.Select(l => new LeftoverRowVm(l.Name, l.Scope, ShellHelpers.FormatBytes(l.SizeBytes), l.Path)).ToList();
    }

    private void OnCleanAppLeftoversClick(object sender, RoutedEventArgs args)
    {
        var selected = LeftoversGrid.SelectedItems.OfType<LeftoverRowVm>().Select(l => l.Path).ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Temizlenecek artık öğe seçin.", "Select leftover item(s) to clean."));
            return;
        }
        var res = _uninstallerService.CleanLeftoversToRecycleBin(selected);
        ShowToast(UiText.Pick(
            $"{res.MovedCount} artık geri dönüşüme taşındı ({ShellHelpers.FormatBytes(res.FreedBytes)}).",
            $"Moved {res.MovedCount} leftover(s) to Recycle Bin ({ShellHelpers.FormatBytes(res.FreedBytes)})."));
    }

    private void OnUnlockBrowseClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog { CheckFileExists = true };
        if (dlg.ShowDialog(this) == true)
            TxtUnlockFilePath.Text = dlg.FileName;
    }

    private void OnFindLocksClick(object sender, RoutedEventArgs args)
    {
        var path = TxtUnlockFilePath.Text.Trim();
        if (string.IsNullOrWhiteSpace(path)) return;
        LockingProcessesGrid.ItemsSource = _unlockerWingetService.FindLockingProcesses(path);
    }

    private void OnTerminateLockClick(object sender, RoutedEventArgs args)
    {
        if (LockingProcessesGrid.SelectedItem is not LockingProcessEntry proc)
        {
            ShowToast(UiText.Pick("Sonlandırılacak işlemi seçin.", "Select a locking process."));
            return;
        }
        var res = _unlockerWingetService.TerminateLockingProcess(proc.Pid);
        ShowToast(res.Message);
        if (res.Success) OnFindLocksClick(sender, args);
    }

    private sealed record WinUpdateRowVm(string Title, string KbArticle, string SizeText);

    private void OnUpdatesSubChecked(object sender, RoutedEventArgs args)
    {
        if (!IsLoaded || sender is not RadioButton rb || rb.Tag is not string sub) return;
        UpdatesDriversCard.Visibility = sub == "drivers" ? Visibility.Visible : Visibility.Collapsed;
        UpdatesWindowsCard.Visibility = sub == "windows" ? Visibility.Visible : Visibility.Collapsed;
        UpdatesWingetCard.Visibility = sub == "winget" ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void OnScanDriverUpdatesClick(object sender, RoutedEventArgs args)
    {
        BtnScanDriversUpd.IsEnabled = false;
        DriverUpdatesStatusText.Text = UiText.Pick("Yüklü sürücüler taranıyor...", "Scanning installed drivers...");
        try
        {
            var list = await _driverWinUpdService.ScanInstalledDriversAsync();
            DriverUpdatesGrid.ItemsSource = list;
            var outdated = list.Count(d => d.IsOutdated);
            DriverUpdatesStatusText.Text = UiText.Pick(
                $"{list.Count} sürücü incelendi · {outdated} eski (>180 gün).",
                $"Scanned {list.Count} driver(s) · {outdated} outdated (>180 days).");
        }
        finally
        {
            BtnScanDriversUpd.IsEnabled = true;
        }
    }

    private void OnOpenDriverVendorUrlClick(object sender, RoutedEventArgs args)
    {
        if (DriverUpdatesGrid.SelectedItem is not InstalledDriverUpdateEntry entry)
        {
            ShowToast(UiText.Pick("Önce listeden bir sürücü seçin.", "Select a driver from the list first."));
            return;
        }
        if (!DriverAndWindowsUpdateService.OpenOfficialUrl(entry.OfficialDownloadUrl))
            ShowToast(UiText.Pick("Resmi üretici bağlantısı açılamadı.", "Could not open official vendor page."));
    }

    private async void OnCheckWindowsUpdatesClick(object sender, RoutedEventArgs args)
    {
        BtnCheckWinUpdates.IsEnabled = false;
        WinUpdatesStatusText.Text = UiText.Pick("Windows Güncellemeleri denetleniyor...", "Checking Windows Updates...");
        try
        {
            var res = await _driverWinUpdService.CheckWindowsUpdatesAsync();
            WinUpdatesGrid.ItemsSource = res.Updates
                .Select(u => new WinUpdateRowVm(u.Title, u.KbArticle, $"{u.SizeMb:0.1} MB"))
                .ToList();
            WinUpdatesStatusText.Text = res.Summary;
            ShowToast(res.Summary);
        }
        finally
        {
            BtnCheckWinUpdates.IsEnabled = true;
        }
    }

    private void OnStartWindowsUpdateClick(object sender, RoutedEventArgs args)
    {
        DriverAndWindowsUpdateService.StartWindowsUpdate(out var msg);
        WinUpdatesStatusText.Text = msg;
        ShowToast(msg);
    }

    private void OnSelectAllWingetClick(object sender, RoutedEventArgs args)
    {
        if (PanelUpdatesHub.Visibility == Visibility.Visible)
            HubWingetUpgradesGrid.SelectAll();
        else
            WingetUpgradesGrid.SelectAll();
    }

    private void OnSelectAllLeftoversClick(object sender, RoutedEventArgs args) => LeftoversGrid.SelectAll();
    private void OnSelectAllUpdateRemnantsClick(object sender, RoutedEventArgs args) => UpdateRemnantsGrid.SelectAll();
    private void OnSelectAllExtensionsClick(object sender, RoutedEventArgs args) => ExtensionsGrid.SelectAll();
    private void OnSelectAllPersistenceClick(object sender, RoutedEventArgs args) => PersistenceGrid.SelectAll();
    private void OnSelectAllDiffClick(object sender, RoutedEventArgs args) => DiffEvidenceGrid.SelectAll();
    private void OnSelectAllEvidenceClick(object sender, RoutedEventArgs args) => EvidenceGrid.SelectAll();

    private async void OnCheckWingetClick(object sender, RoutedEventArgs args)
    {
        BtnCheckWinget.IsEnabled = false;
        BtnHubCheckWinget.IsEnabled = false;
        HubWingetStatusText.Text = UiText.Pick("Winget güncellemeleri denetleniyor...", "Checking Winget updates...");
        try
        {
            var list = await _unlockerWingetService.CheckOutdatedAppsAsync();
            WingetUpgradesGrid.ItemsSource = list;
            HubWingetUpgradesGrid.ItemsSource = list;
            HubWingetStatusText.Text = UiText.Pick($"{list.Count} güncellenebilir uygulama bulundu.", $"Found {list.Count} outdated app(s).");
        }
        finally
        {
            BtnCheckWinget.IsEnabled = true;
            BtnHubCheckWinget.IsEnabled = true;
        }
    }

    private async void OnUpgradeWingetClick(object sender, RoutedEventArgs args)
    {
        var grid = PanelUpdatesHub.Visibility == Visibility.Visible ? HubWingetUpgradesGrid : WingetUpgradesGrid;
        var selected = grid.SelectedItems.OfType<WingetUpgradeEntry>().ToList();
        if (selected.Count == 0)
        {
            ShowToast(UiText.Pick("Güncellenecek uygulamaları seçin.", "Select app(s) to upgrade."));
            return;
        }
        BtnUpgradeWinget.IsEnabled = false;
        BtnHubUpgradeWinget.IsEnabled = false;
        try
        {
            var ok = 0;
            string? lastMsg = null;
            foreach (var entry in selected)
            {
                var res = await _unlockerWingetService.UpgradeAppAsync(entry.Id);
                lastMsg = res.Message;
                if (res.Success) ok++;
            }
            var summary = selected.Count == 1
                ? (lastMsg ?? string.Empty)
                : UiText.Pick($"{ok}/{selected.Count} uygulama güncellendi.", $"Upgraded {ok}/{selected.Count} app(s).");
            HubWingetStatusText.Text = summary;
            ShowToast(summary);
            if (ok > 0) OnCheckWingetClick(sender, args);
        }
        finally
        {
            BtnUpgradeWinget.IsEnabled = true;
            BtnHubUpgradeWinget.IsEnabled = true;
        }
    }

    private async void OnRunGamePingClick(object sender, RoutedEventArgs args)
    {
        BtnRunGamePing.IsEnabled = false;
        try
        {
            var res = await _firewallNetService.RunGamePingBenchmarkAsync();
            GamePingGrid.ItemsSource = res.Select(p => new GamePingRowVm(
                p.TargetName,
                p.Host,
                p.AvgMs.HasValue ? $"{p.AvgMs:0.1} ms" : "—",
                p.JitterMs.HasValue ? $"{p.JitterMs:0.1} ms" : "—",
                $"{p.PacketLossPercent:0}%")).ToList();
        }
        finally
        {
            BtnRunGamePing.IsEnabled = true;
        }
    }

    private async void OnScanLanClick(object sender, RoutedEventArgs args)
    {
        BtnScanLan.IsEnabled = false;
        try
        {
            LanDevicesGrid.ItemsSource = await _firewallNetService.ScanLanDevicesAsync(resolveHostnames: true);
        }
        finally
        {
            BtnScanLan.IsEnabled = true;
        }
    }

    private void OnAnalyzeBootClick(object sender, RoutedEventArgs args)
    {
        var report = _bootDiskService.AnalyzeBootPerformance();
        BootSummaryText.Text = report.Summary;
        SlowBootAppsGrid.ItemsSource = report.SlowStartupApps
            .Select(a => new SlowBootAppRowVm(a.FriendlyName ?? a.Name, $"{a.DegradationTimeMs} ms", $"{a.TotalTimeMs} ms"))
            .ToList();
    }

    private async void OnRunDiskBenchClick(object sender, RoutedEventArgs args)
    {
        BtnRunDiskBench.IsEnabled = false;
        var root = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        var progress = new Progress<string>(msg => DiskBenchResultText.Text = msg);
        try
        {
            var res = await _bootDiskService.RunDiskSpeedBenchmarkAsync(root, 64, progress);
            DiskBenchResultText.Text = string.IsNullOrWhiteSpace(res.Error)
                ? string.Create(CultureInfo.InvariantCulture, $"{res.DriveRoot} · Write: {res.WriteMBps:0.0} MB/s · Read: {res.ReadMBps:0.0} MB/s ({res.SizeMb} MB in {res.ElapsedSeconds:0.2}s)")
                : res.Error;
        }
        finally
        {
            BtnRunDiskBench.IsEnabled = true;
        }
    }

    private async void OnExportPreFormatClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFolderDialog { Title = UiText.Pick("Format Öncesi Yedek Klasörünü Seçin", "Select Pre-Format Backup Folder") };
        if (dlg.ShowDialog(this) != true) return;
        BtnExportPreFormat.IsEnabled = false;
        try
        {
            var res = await _bootDiskService.ExportPreFormatBackupAsync(dlg.FolderName);
            ShowToast(res.Summary);
        }
        finally
        {
            BtnExportPreFormat.IsEnabled = true;
        }
    }

    // =========================================================================
    // MINI FLOATING DESKTOP HUD & CTRL+K COMMAND PALETTE
    // =========================================================================

    private void OnToggleMiniHudClick(object sender, RoutedEventArgs args) => ToggleMiniHud();

    private void ToggleMiniHud()
    {
        _miniHud ??= new MiniHudWindow();
        if (_miniHud.IsVisible)
            _miniHud.Hide();
        else
            _miniHud.Show();
    }

    private void OnToggleCommandDockClick(object sender, RoutedEventArgs args) => ToggleCommandDock();

    private void InitializeCommandDock(AppSettingsData data)
    {
        if (data.EnableCommandDock)
            EnsureCommandDockCreated().SetDockEnabled(true);
        SyncCommandDockToggleUi();
    }

    private CommandDockWindow EnsureCommandDockCreated()
    {
        if (_commandDock is not null)
            return _commandDock;

        _commandDock = new CommandDockWindow(new CommandDockCallbacks(
            ToggleAttachedSection: (tabTag, dockRect, edge) =>
                Dispatcher.InvokeAsync(() => ToggleAttachedSectionFromDock(tabTag, dockRect, edge)),
            CleanRam: () => Dispatcher.InvokeAsync(() => _ = RunCleanRamNowAsync(fromTray: true)),
            ToggleFanMode: () =>
            {
                var nextCurve = _gpuFanControl.CurrentProfile.PreferredMode != FanControlMode.CustomCurve;
                var res = nextCurve
                    ? _gpuFanControl.ApplyCustomCurve(_gpuFanControl.CurrentCurve)
                    : _gpuFanControl.ApplyAuto();
                if (IsVisible && PanelFanControl.Visibility == Visibility.Visible) RefreshFanControlUi();
                ShowToast(res.Message);
                return nextCurve ? UiText.Pick("Eğri", "Curve") : UiText.Pick("Oto", "Auto");
            },
            ToggleMiniHud: () => Dispatcher.InvokeAsync(ToggleMiniHud),
            DisableDock: () => Dispatcher.InvokeAsync(HideCommandDockFromUser)));

        var fanLabel = _gpuFanControl.CurrentProfile.PreferredMode == FanControlMode.CustomCurve
            ? UiText.Pick("Eğri", "Curve")
            : UiText.Pick("Oto", "Auto");
        _commandDock.SetFanBadge(fanLabel);
        _commandDock.SetUpdateAvailable(_latestRelease?.TagName);
        return _commandDock;
    }

    private void ToggleAttachedSectionFromDock(string tabTag, Rect dockVisibleDip, DockEdge dockEdge)
    {
        if (_isAttachedToDock && IsVisible && string.Equals(_attachedDockTab, tabTag, StringComparison.Ordinal))
        {
            CloseAttachedDrawer();
            return;
        }

        EnterAttachedDockMode(tabTag, dockVisibleDip, dockEdge);
    }

    private void EnterAttachedDockMode(string tabTag, Rect dockVisibleDip, DockEdge dockEdge)
    {
        _isAttachedToDock = true;
        _attachedDockTab = tabTag;

        SystemTools.AppFootprintOptimizer.ExitTrayLowFootprintMode();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;

        TopBarRowDef.Height = new GridLength(0);
        TopCommandBarBorder.Visibility = Visibility.Collapsed;
        SidebarColDef.Width = new GridLength(0);
        SidebarNavBorder.Visibility = Visibility.Collapsed;
        AttachedDockHeaderBar.Visibility = Visibility.Visible;

        AttachedDockSectionTitle.Text = tabTag switch
        {
            "overview" => UiText.Pick("Ana Sayfa", "Home"),
            "sechub" => UiText.Pick("Güvenlik", "Security"),
            "cleanhub" => UiText.Pick("Temizlik & Onarım", "Clean & Repair"),
            "updateshub" => UiText.Pick("Güncellemeler", "Updates"),
            "syshub" => UiText.Pick("Sistem & Performans", "System & Performance"),
            "themestudio" => UiText.Pick("Tema Stüdyosu", "Theme Studio"),
            _ => "FOSHEPTIC"
        };
        BtnAttachedRescan.Content = UiText.Pick("Hızlı Tara", "Quick Scan");
        BtnAttachedStandalone.Content = UiText.Pick("Tam Pencere Modu ↗", "Full Window ↗");

        var targetNav = tabTag switch
        {
            "overview" => NavOverview,
            "sechub" => NavSecurityHub,
            "cleanhub" => NavCleanHub,
            "updateshub" => NavUpdatesHub,
            "syshub" => NavSystemHub,
            "themestudio" => NavThemeStudio,
            _ => NavOverview
        };
        targetNav.IsChecked = true;
        SwitchTab(tabTag);

        var work = SystemParameters.WorkArea;
        var drawerW = Math.Min(1080.0, Math.Max(820.0, work.Width - 32.0));
        var drawerH = Math.Min(640.0, Math.Max(480.0, work.Height - 72.0));
        Width = drawerW;
        Height = drawerH;

        switch (dockEdge)
        {
            case DockEdge.Bottom:
                Left = Math.Clamp(dockVisibleDip.Left + (dockVisibleDip.Width - drawerW) / 2.0, work.Left + 8, work.Right - drawerW - 8);
                Top = Math.Max(work.Top + 8, dockVisibleDip.Top - drawerH - 4);
                break;
            case DockEdge.Left:
                Left = Math.Min(work.Right - drawerW - 8, dockVisibleDip.Right + 4);
                Top = Math.Clamp(dockVisibleDip.Top + (dockVisibleDip.Height - drawerH) / 2.0, work.Top + 8, work.Bottom - drawerH - 8);
                break;
            case DockEdge.Right:
                Left = Math.Max(work.Left + 8, dockVisibleDip.Left - drawerW - 4);
                Top = Math.Clamp(dockVisibleDip.Top + (dockVisibleDip.Height - drawerH) / 2.0, work.Top + 8, work.Bottom - drawerH - 8);
                break;
            default:
                Left = Math.Clamp(dockVisibleDip.Left + (dockVisibleDip.Width - drawerW) / 2.0, work.Left + 8, work.Right - drawerW - 8);
                Top = Math.Min(work.Bottom - drawerH - 8, dockVisibleDip.Bottom + 4);
                break;
        }

        Topmost = true;
        ShowInTaskbar = false;
        Opacity = 1;
        Show();
        Activate();
        WindowAnimations.AnimatePanelEntranceAsync(MainContentColumnGrid);
        _commandDock?.SetActiveAttachedTab(tabTag);
    }

    private void ExitAttachedDockMode()
    {
        if (!_isAttachedToDock) return;
        _isAttachedToDock = false;
        _attachedDockTab = null;

        TopBarRowDef.Height = new GridLength(66);
        TopCommandBarBorder.Visibility = Visibility.Visible;
        SidebarColDef.Width = new GridLength(256);
        SidebarNavBorder.Visibility = Visibility.Visible;
        AttachedDockHeaderBar.Visibility = Visibility.Collapsed;

        Topmost = false;
        ShowInTaskbar = true;

        var studio = WindowAnimations.GetStudioBounds();
        Left = studio.Left;
        Top = studio.Top;
        Width = studio.Width;
        Height = studio.Height;

        _commandDock?.SetActiveAttachedTab(null);
    }

    private void CloseAttachedDrawer()
    {
        _isAttachedToDock = false;
        _attachedDockTab = null;
        TopBarRowDef.Height = new GridLength(66);
        TopCommandBarBorder.Visibility = Visibility.Visible;
        SidebarColDef.Width = new GridLength(256);
        SidebarNavBorder.Visibility = Visibility.Visible;
        AttachedDockHeaderBar.Visibility = Visibility.Collapsed;
        Topmost = false;
        ShowInTaskbar = true;
        _commandDock?.SetActiveAttachedTab(null);
        HideToTray(showBalloon: false);
    }

    private void OnCloseAttachedDrawerClick(object sender, RoutedEventArgs args) => CloseAttachedDrawer();

    private void OnSwitchToStandaloneWindowClick(object sender, RoutedEventArgs args)
    {
        ExitAttachedDockMode();
        RestoreFromTray();
    }

    private void SyncCommandDockToggleUi()
    {
        var enabled = _commandDock?.IsDockEnabled ?? _settings.Load().EnableCommandDock;
        BtnToggleCommandDock.Content = enabled
            ? UiText.Pick("Üst Çubuk: Açık", "Top Bar: On")
            : UiText.Pick("Üst Çubuk: Kapalı", "Top Bar: Off");
        BtnToggleCommandDock.Style = (Style)FindResource(enabled ? "PrimaryButton" : "GhostButton");

        BtnOverviewToggleTopDock.Content = enabled
            ? UiText.Pick("Üst Masaüstü Çubuğu: Açık", "Top Desktop Bar: On")
            : UiText.Pick("Üst Masaüstü Çubuğu: Kapalı", "Top Desktop Bar: Off");
        BtnOverviewToggleTopDock.Style = (Style)FindResource(enabled ? "PrimaryButton" : "GhostButton");

        _trayIcon?.SetCommandDockChecked(enabled);
    }

    private void ToggleCommandDock()
    {
        var dock = EnsureCommandDockCreated();
        var nextEnabled = !dock.IsDockEnabled;
        dock.SetDockEnabled(nextEnabled);

        var updated = _settings.Load() with { EnableCommandDock = nextEnabled };
        _settings.Save(updated);
        SyncCommandDockToggleUi();

        ShowToast(nextEnabled
            ? UiText.Pick("Üst masaüstü çubuğu açıldı (fareyi ekranın en üstüne götürün).", "Top desktop bar enabled (move mouse to the top edge).")
            : UiText.Pick("Üst masaüstü çubuğu kapatıldı.", "Top desktop bar disabled."));
    }

    private void HideCommandDockFromUser()
    {
        if (_isAttachedToDock)
            CloseAttachedDrawer();
        _commandDock?.SetDockEnabled(false);
        var updated = _settings.Load() with { EnableCommandDock = false };
        _settings.Save(updated);
        SyncCommandDockToggleUi();
        ShowToast(UiText.Pick(
            "Üst masaüstü çubuğu kapatıldı. Ana ekrandan veya sistem tepsisinden tekrar açabilirsiniz.",
            "Top desktop bar disabled. Re-open anytime from Home or the system tray."));
    }

    private async void OnPcManagerBoostClick(object sender, RoutedEventArgs args)
    {
        BtnPcMgrBoost.IsEnabled = false;
        try
        {
            var ramMsg = await CleanRamFromDockAsync();
            var cfg = _settings.Load();
            var cacheRes = await Task.Run(() => _perf.CleanCaches(null, cfg.ProtectGameShaderCaches, cfg.ExcludedCacheEntries));
            var msg = UiText.Pick(
                $"{ramMsg} · Önbellek: {ShellHelpers.FormatBytes(cacheRes.FreedBytes)} temizlendi.",
                $"{ramMsg} · Cache: {ShellHelpers.FormatBytes(cacheRes.FreedBytes)} cleaned.");
            ShowToast(msg);
        }
        finally
        {
            BtnPcMgrBoost.IsEnabled = true;
        }
    }

    private void OnOverviewJumpCardClick(object sender, RoutedEventArgs args)
    {
        if (sender is not FrameworkElement { Tag: string tag }) return;
        var nav = tag switch
        {
            "sechub" => NavSecurityHub,
            "cleanhub" => NavCleanHub,
            "syshub" => NavSystemHub,
            "updateshub" => NavUpdatesHub,
            "themestudio" => NavThemeStudio,
            _ => NavOverview
        };
        nav.IsChecked = true;
        SwitchTab(tag);
    }

    private async Task<string> CleanRamFromDockAsync()
    {
        if (_autoOptimizer is null)
            return UiText.Pick("RAM temizlendi", "RAM trimmed");
        var res = await _autoOptimizer.CleanRamNowAsync();
        return UiText.Pick(
            $"RAM temizlendi: {ShellHelpers.FormatBytes(res.FreedBytes)} ({res.RamPercentBefore:0}% → {res.RamPercentAfter:0}%)",
            $"RAM cleaned: {ShellHelpers.FormatBytes(res.FreedBytes)} ({res.RamPercentBefore:0}% → {res.RamPercentAfter:0}%)");
    }

    private void OnWindowPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.K && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            e.Handled = true;
            if (CommandPaletteOverlay.Visibility == Visibility.Visible)
                CloseCommandPalette();
            else
                OpenCommandPalette();
        }
        else if (e.Key == Key.H && (Keyboard.Modifiers & (ModifierKeys.Control | ModifierKeys.Shift)) == (ModifierKeys.Control | ModifierKeys.Shift))
        {
            e.Handled = true;
            ToggleMiniHud();
        }
        else if (e.Key == Key.Escape && CommandPaletteOverlay.Visibility == Visibility.Visible)
        {
            e.Handled = true;
            CloseCommandPalette();
        }
        else if (e.Key == Key.Escape && _isAttachedToDock && UpdateOverlay.Visibility != Visibility.Visible)
        {
            e.Handled = true;
            CloseAttachedDrawer();
        }
    }

    private void OnOpenCommandPaletteClick(object sender, RoutedEventArgs args) => OpenCommandPalette();
    private void OnCloseCommandPaletteClick(object sender, RoutedEventArgs args) => CloseCommandPalette();

    private void OpenCommandPalette()
    {
        _allCommands =
        [
            new(UiText.Pick("Hızlı Tarama Başlat", "Quick Scan"), () => OnRequestRescanClick(this, new RoutedEventArgs())),
            new(UiText.Pick("Akıllı Bakım Denetimi", "Smart Care Audit"), () => { NavOverview.IsChecked = true; SwitchTab("overview"); OnSmartCareAuditClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("1-Tık Akıllı Bakım Uygula", "1-Click Smart Care Fix"), () => { NavOverview.IsChecked = true; SwitchTab("overview"); OnSmartCareFixClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("RAM Temizle", "Clean RAM"), () => OnCleanRamNowClick(this, new RoutedEventArgs())),
            new(UiText.Pick("Windows Update Kalıntıları & Onarım", "Windows Update Remnants & Repair"), () => { NavCleanHub.IsChecked = true; SwitchTab("clean-repair"); }),
            new(UiText.Pick("Disk & Çift Dosya Analizi", "Disk & Duplicates"), () => { NavCleanHub.IsChecked = true; SwitchTab("clean-disk"); }),
            new(UiText.Pick("Başlangıç & Güvenlik Duvarı", "Startup & Firewall"), () => { NavSecurityHub.IsChecked = true; SwitchTab("pro-guard"); }),
            new(UiText.Pick("Güvenlik Duvarı Engelleyici", "Firewall Blocker"), () => { NavSecurityHub.IsChecked = true; SwitchTab("pro-guard"); }),
            new(UiText.Pick("Kamera & Mikrofon İzleyici", "Camera & Mic Monitor"), () => { NavSecurityHub.IsChecked = true; SwitchTab("pro-privacy"); OnRefreshCamMicClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Tarayıcı Eklenti Denetimi", "Browser Extensions"), () => { NavSecurityHub.IsChecked = true; SwitchTab("pro-privacy"); OnScanExtensionsClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Windows Gizlilik Kalkanı", "Privacy Shield"), () => { NavSecurityHub.IsChecked = true; SwitchTab("pro-privacy"); }),
            new(UiText.Pick("Revo Tipi Kaldırıcı", "Revo Uninstaller"), () => { NavCleanHub.IsChecked = true; SwitchTab("clean-apps"); OnLoadInstalledAppsClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Dosya Kilit Açıcı", "File Unlocker"), () => { NavCleanHub.IsChecked = true; SwitchTab("clean-unlock"); }),
            new(UiText.Pick("Winget Güncellemeleri", "Winget Updates"), () => { NavUpdatesHub.IsChecked = true; SwitchTab("updateshub"); SubUpdWinget.IsChecked = true; OnCheckWingetClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Oyun Sunucusu Ping Testi", "Game Server Ping"), () => { NavSystemHub.IsChecked = true; SwitchTab("pro-net"); OnRunGamePingClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("LAN Cihaz Tarayıcı", "LAN Scanner"), () => { NavSystemHub.IsChecked = true; SwitchTab("pro-net"); OnScanLanClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Disk Hız Testi", "Disk Benchmark"), () => { NavSystemHub.IsChecked = true; SwitchTab("pro-boot"); OnRunDiskBenchClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Açılış Süresi Analizi", "Boot Analyzer"), () => { NavSystemHub.IsChecked = true; SwitchTab("pro-boot"); OnAnalyzeBootClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Format Öncesi Yedek", "Pre-Format Backup"), () => { NavSystemHub.IsChecked = true; SwitchTab("pro-boot"); OnExportPreFormatClick(this, new RoutedEventArgs()); }),
            new(UiText.Pick("Mini HUD Aç / Kapat", "Toggle Mini HUD"), ToggleMiniHud),
            new(UiText.Pick("Güncellemeleri Denetle", "Check Updates"), () => OnOpenUpdateModalClick(this, new RoutedEventArgs()))
        ];
        TxtCommandSearch.Text = string.Empty;
        CommandPaletteList.ItemsSource = _allCommands;
        if (_allCommands.Count > 0) CommandPaletteList.SelectedIndex = 0;
        CommandPaletteOverlay.Visibility = Visibility.Visible;
        WindowAnimations.AnimatePanelEntranceAsync(CommandPaletteOverlay);
        TxtCommandSearch.Focus();
    }

    private void CloseCommandPalette() => CommandPaletteOverlay.Visibility = Visibility.Collapsed;

    private void OnCommandSearchTextChanged(object sender, TextChangedEventArgs args)
    {
        var q = TxtCommandSearch.Text.Trim();
        var filtered = string.IsNullOrEmpty(q)
            ? _allCommands
            : _allCommands.Where(c => c.Title.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        CommandPaletteList.ItemsSource = filtered;
        if (filtered.Count > 0) CommandPaletteList.SelectedIndex = 0;
    }

    private void OnCommandSearchPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Down && CommandPaletteList.Items.Count > 0)
        {
            CommandPaletteList.SelectedIndex = Math.Min(CommandPaletteList.Items.Count - 1, CommandPaletteList.SelectedIndex + 1);
            e.Handled = true;
        }
        else if (e.Key == Key.Up && CommandPaletteList.Items.Count > 0)
        {
            CommandPaletteList.SelectedIndex = Math.Max(0, CommandPaletteList.SelectedIndex - 1);
            e.Handled = true;
        }
        else if (e.Key == Key.Enter && CommandPaletteList.SelectedItem is CommandPaletteItem item)
        {
            e.Handled = true;
            CloseCommandPalette();
            item.Execute();
        }
    }

    private void OnCommandPaletteDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (CommandPaletteList.SelectedItem is CommandPaletteItem item)
        {
            CloseCommandPalette();
            item.Execute();
        }
    }
}
