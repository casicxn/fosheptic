using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.UI;
using Microsoft.Win32;

namespace Fosheptic.Scanner;

public partial class ScanWindow : Window
{
    private readonly LocalScanStore _store = new();
    private CancellationTokenSource? _scanCts;
    private CancellationTokenSource? _toastCts;

    private bool _running;
    private bool _isStudioMode = true;
    private bool _suppressSelectionEvents;

    private StoredScanRecord? _activeRecord;
    private SmartTriageResult? _activeTriage;
    private UsbAnalysisResult? _activeUsb;

    private string _findingsExtFilter = "ALL";
    private string _evidenceExtFilter = "ALL";
    private FindingRowVm? _selectedFinding;
    private IntelSignatureVm? _selectedIntel;

    public ScanWindow()
    {
        WindowAnimations.EnableHighRefreshRate();
        InitializeComponent();
        InitializeCustomThemeOnStartup();
        AttachSmartMouseWheelForwarding();

        if (Entry.StartInTray)
        {
            ShowInTaskbar = false;
            WindowState = WindowState.Minimized;
            Opacity = 0;
        }
    }

    private void AttachSmartMouseWheelForwarding()
    {
        AddHandler(PreviewMouseWheelEvent, new MouseWheelEventHandler(OnWindowPreviewMouseWheel), handledEventsToo: false);
    }

    private static DependencyObject? GetParentObject(DependencyObject child)
    {
        if (child is ContentElement ce)
        {
            var parent = ContentOperations.GetParent(ce);
            if (parent is not null) return parent;
            return ce is FrameworkContentElement fce ? fce.Parent : null;
        }
        if (child is Visual or System.Windows.Media.Media3D.Visual3D)
            return VisualTreeHelper.GetParent(child);
        return LogicalTreeHelper.GetParent(child);
    }

    private void OnWindowPreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || e.Delta == 0) return;
        if (e.OriginalSource is not DependencyObject start) return;
        DependencyObject? current = start;

        ScrollViewer? inner = null;
        ScrollViewer? outer = null;

        while (current is not null)
        {
            if (current is ScrollViewer sv)
            {
                if (inner is null)
                {
                    inner = sv;
                }
                else
                {
                    outer = sv;
                    break;
                }
            }
            current = GetParentObject(current);
        }

        if (inner is null || outer is null) return;

        var cannotScrollInner =
            inner.ScrollableHeight <= 0.5 ||
            (e.Delta > 0 && inner.VerticalOffset <= 0.5) ||
            (e.Delta < 0 && inner.VerticalOffset >= inner.ScrollableHeight - 0.5);

        if (!cannotScrollInner) return;

        e.Handled = true;
        var nextOffset = Math.Clamp(outer.VerticalOffset - (e.Delta / 2.5), 0.0, outer.ScrollableHeight);
        outer.ScrollToVerticalOffset(nextOffset);
    }

    private const int HotkeyIdMiniHud = 0x4653;
    private const uint ModControlShift = 0x0002 | 0x0004;
    private const uint VkH = 0x48;
    private const int WmHotkey = 0x0312;

    protected override void OnSourceInitialized(EventArgs args)
    {
        base.OnSourceInitialized(args);
        var handle = new WindowInteropHelper(this).Handle;
        if (handle != 0)
        {
            HwndSource.FromHwnd(handle)?.AddHook(OnWindowMessageHook);
            _ = RegisterHotKey(handle, HotkeyIdMiniHud, ModControlShift, VkH);
        }

        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)) return;
        var darkFrame = 1;
        var roundedCorners = 2;
        _ = DwmSetWindowAttribute(handle, 20, ref darkFrame, sizeof(int));
        _ = DwmSetWindowAttribute(handle, 33, ref roundedCorners, sizeof(int));
    }

    private nint OnWindowMessageHook(nint hwnd, int msg, nint wParam, nint lParam, ref bool handled)
    {
        if (msg == WmHotkey && wParam == HotkeyIdMiniHud)
        {
            ToggleMiniHud();
            handled = true;
        }
        return 0;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint window, int attribute, ref int value, int size);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")]
    private static extern bool RegisterHotKey(nint hWnd, int id, uint fsModifiers, uint vk);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")]
    private static extern bool UnregisterHotKey(nint hWnd, int id);

    private void InitializeStaticStudioData()
    {
        HistoryStoragePathText.Text = _store.StorageDirectory;
        ManualGuideList.ItemsSource = ForensicIntelDb.ManualGuideSteps;

        var categories = new List<CategoryOptionVm> { new("ALL", UiText.Pick("Tüm Kategoriler", "All Categories")) };
        foreach (var kv in ForensicIntelDb.CategoryLabels)
            categories.Add(new CategoryOptionVm(kv.Key, kv.Value));
        IntelCategoryCombo.ItemsSource = categories;
        IntelCategoryCombo.SelectedIndex = 0;
        RefreshIntelGrid();
        StartHealthAutoRefresh();
        SystemTools.AppFootprintOptimizer.TrimWorkingSet(fullGc: false);
    }

    // =========================================================================
    // WINDOW CHROME & POINTER EFFECTS
    // =========================================================================

    private void OnMinimize(object sender, RoutedEventArgs args) => WindowState = WindowState.Minimized;

    private void OnMaximizeRestore(object sender, RoutedEventArgs args)
    {
        if (!_isStudioMode) return;
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void OnClose(object sender, RoutedEventArgs args) => Close();

    private void OnWindowStateChanged(object? sender, EventArgs args)
    {
        if (WindowState == WindowState.Maximized)
        {
            ScannerSurface.Margin = new Thickness(7);
            RootBorder.CornerRadius = new CornerRadius(0);
            InnerHighlightBorder.CornerRadius = new CornerRadius(0);
            MaximizeGlyph.Data = Geometry.Parse("M 0,2 L 7,2 L 7,9 L 0,9 Z M 2,2 L 2,0 L 9,0 L 9,7 L 7,7");
        }
        else
        {
            ScannerSurface.Margin = new Thickness(0);
            RootBorder.CornerRadius = new CornerRadius(13);
            InnerHighlightBorder.CornerRadius = new CornerRadius(12);
            MaximizeGlyph.Data = Geometry.Parse("M 0,0 L 9,0 L 9,9 L 0,9 Z");
        }

        if (WindowState == WindowState.Minimized)
            StopHealthAutoRefresh();
        else if (IsVisible && (PanelOverview.Visibility == Visibility.Visible || PanelHealth.Visibility == Visibility.Visible))
            StartHealthAutoRefresh();
    }

    private void OnSurfaceMouseMove(object sender, MouseEventArgs args)
    {
        if (!SystemParameters.ClientAreaAnimation || ScannerSurface.ActualWidth <= 0 || ScannerSurface.ActualHeight <= 0) return;
        var position = args.GetPosition(ScannerSurface);
        var relativePosition = new Point(position.X / ScannerSurface.ActualWidth, position.Y / ScannerSurface.ActualHeight);
        PointerHighlight.Center = relativePosition;
        PointerHighlight.GradientOrigin = relativePosition;
        PointerRim.Opacity = _isStudioMode ? 0.35 : 0.7;
    }

    private void OnSurfaceMouseLeave(object sender, MouseEventArgs args) => PointerRim.Opacity = 0;

    private void OnKeyDown(object sender, KeyEventArgs args)
    {
        if (args.Key != Key.Escape) return;
        if (RescanConfirmOverlay.Visibility == Visibility.Visible)
        {
            args.Handled = true;
            _ = HideRescanConfirmAsync();
            return;
        }
        if (!_isStudioMode && _running)
        {
            args.Handled = true;
            Close();
        }
    }

    private void OnClosing(object? sender, CancelEventArgs args)
    {
        StopHealthAutoRefresh();
        if (_running)
        {
            args.Cancel = true;
            Message.Text = UiText.Pick("Tarama iptal ediliyor...", "Cancelling scan...");
            _scanCts?.Cancel();
            return;
        }
        if (!_forceExit && _trayIcon is not null && _settings.Load().MinimizeToTray)
        {
            args.Cancel = true;
            HideToTray(showBalloon: true);
            return;
        }
        _gpuFanControl.Dispose();
    }

    protected override void OnClosed(EventArgs args)
    {
        var handle = new WindowInteropHelper(this).Handle;
        if (handle != 0)
            _ = UnregisterHotKey(handle, HotkeyIdMiniHud);
        _miniHud?.Close();
        _commandDock?.Close();
        _gpuFanControl.Dispose();
        DisposeTrayAndAutoOptimizer();
        base.OnClosed(args);
    }

    // =========================================================================
    // DIRECT STUDIO STARTUP + ~850MS WELCOME SPLASH + MANUAL SCAN MORPH
    // =========================================================================

    private async void OnLoaded(object sender, RoutedEventArgs args)
    {
        Loaded -= OnLoaded;

        var studio = WindowAnimations.GetStudioBounds();
        Left = studio.Left;
        Top = studio.Top;
        Width = studio.Width;
        Height = studio.Height;
        MinWidth = Math.Min(WindowAnimations.StudioMinWidth, studio.Width);
        MinHeight = Math.Min(WindowAnimations.StudioMinHeight, studio.Height);
        ResizeMode = ResizeMode.CanResize;
        Chrome.ResizeBorderThickness = new Thickness(6);
        _isStudioMode = true;

        if (!Entry.StartInTray)
            Activate();

        try
        {
            Entry.ActiveSingleInstance?.StartListeningForActivation(() => Dispatcher.InvokeAsync(RestoreFromTray));
            _ = _gpuFanControl.ApplySavedProfileIfEnabled();
            InitializeLanguage();
            InitializeStaticStudioData();
            InitializeTrayAndAutoOptimizer();

            if (Entry.StartInTray)
            {
                WelcomeSplashOverlay.Visibility = Visibility.Collapsed;
                WelcomeSplashOverlay.Opacity = 0;
                ShowEmptyOverviewState();
                HideToTray(showBalloon: false);
                InitializeUpdaterOnStartup();
                return;
            }

            var summaries = _store.ListSummaries();
            RefreshHistoryList(selectId: summaries.Count > 0 ? summaries[0].Id : null);

            StoredScanRecord? latest = null;
            if (summaries.Count > 0)
                latest = _store.Load(summaries[0].Id);

            if (latest is not null)
                BindScanRecord(latest);
            else
                ShowEmptyOverviewState();
        }
        catch (Exception ex)
        {
            ShowEmptyOverviewState();
            ShowToast($"{UiText.Pick("Başlangıç yükleme uyarısı", "Startup warning")}: {ex.Message}");
        }

        await PlayWelcomeSplashAsync();
        InitializeUpdaterOnStartup();
    }

    private async Task PlayWelcomeSplashAsync()
    {
        if (!SystemParameters.ClientAreaAnimation)
        {
            WelcomeSplashOverlay.Visibility = Visibility.Collapsed;
            WelcomeSplashOverlay.Opacity = 0;
            return;
        }

        WelcomeSplashOverlay.Visibility = Visibility.Visible;
        WelcomeSplashOverlay.Opacity = 1;
        WelcomeLogoScale.ScaleX = 1;
        WelcomeLogoScale.ScaleY = 1;
        WelcomeLogoTranslate.X = 0;
        WelcomeLogoTranslate.Y = 0;

        WelcomeShinePosition.BeginAnimation(TranslateTransform.XProperty,
            new DoubleAnimation(-1, 1.15, TimeSpan.FromMilliseconds(580))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseInOut }
            });

        await Task.Delay(TimeSpan.FromMilliseconds(600));

        var glideDuration = TimeSpan.FromMilliseconds(260);
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        var targetX = -(ActualWidth > 0 ? ActualWidth * 0.34 : 360);
        var targetY = -(ActualHeight > 0 ? ActualHeight * 0.38 : 260);

        WelcomeLogoScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1, 0.32, glideDuration) { EasingFunction = ease });
        WelcomeLogoScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1, 0.32, glideDuration) { EasingFunction = ease });
        WelcomeLogoTranslate.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, targetX, glideDuration) { EasingFunction = ease });
        WelcomeLogoTranslate.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(0, targetY, glideDuration) { EasingFunction = ease });

        await WindowAnimations.FadeAsync(WelcomeSplashOverlay, 1, 0, 250);
        WelcomeShinePosition.BeginAnimation(TranslateTransform.XProperty, null);
        WelcomeSplashOverlay.Visibility = Visibility.Collapsed;
    }

    private void ShowEmptyOverviewState()
    {
        _activeRecord = null;
        _activeTriage = null;
        _activeUsb = null;

        OverviewEmptyStateCard.Visibility = Visibility.Visible;
        OverviewScanContent.Visibility = Visibility.Collapsed;

        var neutral = ShellHelpers.GetSeverityVisual("info");
        HeaderVerdictPill.Background = neutral.Bg;
        HeaderVerdictPill.BorderBrush = neutral.Border;
        HeaderVerdictText.Text = UiText.Pick("v1.1.0 · YEREL", "v1.1.0 · LOCAL");
        HeaderVerdictText.Foreground = neutral.Fg;
        HeaderRiskScoreText.Text = string.Empty;
        HeaderScanMeta.Text = UiText.Pick("Hazır · Yerel teşhis", "Ready · Local diagnostics");

        BtnExportHtml.IsEnabled = false;
        BtnExportMd.IsEnabled = false;
        BtnExportJson.IsEnabled = false;
        BtnExportRedacted.IsEnabled = false;
        StartHealthAutoRefresh();
    }

    private async void OnCompactRetryClick(object sender, RoutedEventArgs args)
    {
        CompactRetryButton.Visibility = Visibility.Collapsed;
        await RunScanCycleAsync();
    }

    private async Task RunScanCycleAsync()
    {
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        _running = true;
        CompactRetryButton.Visibility = Visibility.Collapsed;
        Progress.Value = 0;
        Percent.Text = "0%";
        Message.Text = UiText.Pick("Yerel toplayıcılar başlatılıyor...", "Starting local collectors...");

        StartCompactShine();

        try
        {
            var record = await ScanRunner.RunAsync(ShowProgress, ct, _store);
            _running = false;
            Progress.Value = 100;
            Percent.Text = "100%";
            Message.Text = UiText.Pick("Analiz tamamlandı. Sonuç Stüdyosu açılıyor...", "Analysis complete. Opening Results Studio...");
            StopShine();

            BindScanRecord(record);
            RefreshHistoryList(selectId: record.Id);

            await Task.Delay(TimeSpan.FromMilliseconds(180), CancellationToken.None);
            await ExpandToStudioAsync();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _running = false;
            StopShine();
            Close();
        }
        catch (Exception ex)
        {
            ReportFatalFailure($"[S999] {UiText.Pick("Tarama tamamlanamadı", "Scan failed")}: {ex.Message}");
        }
    }

    internal void ReportFatalFailure(string message)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.InvokeAsync(() => ReportFatalFailure(message));
            return;
        }
        _running = false;
        StopShine();
        if (_isStudioMode)
        {
            ShowToast(message);
            return;
        }
        if (ProgressArea is not null)
        {
            ProgressArea.BeginAnimation(OpacityProperty, null);
            ProgressArea.Opacity = 1;
        }
        if (Message is not null) Message.Text = message;
        if (CompactRetryButton is not null) CompactRetryButton.Visibility = Visibility.Visible;
    }

    private void StartCompactShine()
    {
        LogoScale.ScaleX = LogoScale.ScaleY = 0.7;
        LogoPosition.Y = 0;
        ProgressArea.Opacity = 1;
        if (SystemParameters.ClientAreaAnimation)
        {
            ShinePosition.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(-1, 1, TimeSpan.FromSeconds(2.4))
            {
                RepeatBehavior = RepeatBehavior.Forever
            });
        }
    }

    private void StopShine() => ShinePosition.BeginAnimation(TranslateTransform.XProperty, null);

    private void ShowProgress(ScanProgress update)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.InvokeAsync(() => ShowProgress(update));
            return;
        }
        if (!_running || (_scanCts?.IsCancellationRequested ?? false)) return;
        var pct = Math.Clamp(update.Percent, 0, 100);
        Progress.Value = pct;
        Percent.Text = $"{pct}%";
        Message.Text = update.Message;
    }

    private async Task ExpandToStudioAsync()
    {
        await WindowAnimations.FadeAsync(CompactView, CompactView.Opacity, 0, 120);
        CompactView.Visibility = Visibility.Collapsed;
        AmbientGlow.Visibility = Visibility.Collapsed;

        var target = WindowAnimations.GetStudioBounds();
        await WindowAnimations.AnimateBoundsAsync(this, target, 260);

        MinWidth = Math.Min(WindowAnimations.StudioMinWidth, target.Width);
        MinHeight = Math.Min(WindowAnimations.StudioMinHeight, target.Height);
        ResizeMode = ResizeMode.CanResize;
        Chrome.ResizeBorderThickness = new Thickness(6);
        _isStudioMode = true;

        StudioView.Opacity = 0;
        StudioView.Visibility = Visibility.Visible;
        await WindowAnimations.FadeAsync(StudioView, 0, 1, 180);
        SystemTools.AppFootprintOptimizer.TrimSelfMemory(fullGc: false);
    }

    private async Task CollapseToCompactAndRescanAsync()
    {
        StopHealthAutoRefresh();
        if (WindowState == WindowState.Maximized)
            WindowState = WindowState.Normal;

        await WindowAnimations.FadeAsync(StudioView, StudioView.Opacity, 0, 120);
        StudioView.Visibility = Visibility.Collapsed;

        _isStudioMode = false;
        ResizeMode = ResizeMode.CanMinimize;
        Chrome.ResizeBorderThickness = new Thickness(0);
        MinWidth = WindowAnimations.CompactWidth;
        MinHeight = WindowAnimations.CompactHeight;

        var compact = WindowAnimations.GetCompactBounds();
        await WindowAnimations.AnimateBoundsAsync(this, compact, 260);

        AmbientGlow.Visibility = Visibility.Visible;
        CompactView.Opacity = 0;
        CompactView.Visibility = Visibility.Visible;
        await WindowAnimations.FadeAsync(CompactView, 0, 1, 140);

        await RunScanCycleAsync();
    }

    // =========================================================================
    // RESCAN CONFIRMATION OVERLAY
    // =========================================================================

    private async void OnRequestRescanClick(object sender, RoutedEventArgs args)
    {
        if (_running) return;
        RescanConfirmOverlay.Opacity = 0;
        RescanConfirmOverlay.Visibility = Visibility.Visible;
        await WindowAnimations.FadeAsync(RescanConfirmOverlay, 0, 1, 140);
    }

    private async void OnCancelRescanClick(object sender, RoutedEventArgs args)
    {
        await HideRescanConfirmAsync();
    }

    private async void OnConfirmRescanClick(object sender, RoutedEventArgs args)
    {
        await HideRescanConfirmAsync();
        await CollapseToCompactAndRescanAsync();
    }

    private async Task HideRescanConfirmAsync()
    {
        if (RescanConfirmOverlay.Visibility != Visibility.Visible) return;
        await WindowAnimations.FadeAsync(RescanConfirmOverlay, RescanConfirmOverlay.Opacity, 0, 120);
        RescanConfirmOverlay.Visibility = Visibility.Collapsed;
    }

    // =========================================================================
    // BIND ACTIVE SCAN RECORD TO ALL STUDIO TABS
    // =========================================================================

    private void BindScanRecord(StoredScanRecord record)
    {
        _activeRecord = record;
        _activeTriage = SmartTriage.Evaluate(record.Report, record.Analysis);
        _activeUsb = UsbForensics.Analyze(record.Report);

        OverviewEmptyStateCard.Visibility = Visibility.Collapsed;
        OverviewScanContent.Visibility = Visibility.Visible;
        BtnExportHtml.IsEnabled = true;
        BtnExportMd.IsEnabled = true;
        BtnExportJson.IsEnabled = true;
        BtnExportRedacted.IsEnabled = true;

        var verdictVisual = ShellHelpers.GetVerdictVisual(_activeTriage.VerdictKey);
        var verdictLabel = string.IsNullOrWhiteSpace(_activeTriage.VerdictLabel) ? verdictVisual.Label : _activeTriage.VerdictLabel;

        // Calm, non-alarmist top-bar pill (never screaming CRITICAL · 92/100)
        if (_activeTriage.SuspiciousCount == 0)
        {
            var cleanVis = ShellHelpers.GetCollectorStatusVisual("ok");
            HeaderVerdictPill.Background = cleanVis.Bg;
            HeaderVerdictPill.BorderBrush = cleanVis.Border;
            HeaderVerdictText.Text = UiText.Pick("Temiz", "Clean");
            HeaderVerdictText.Foreground = cleanVis.Fg;
        }
        else
        {
            var reviewVis = ShellHelpers.GetSeverityVisual("medium");
            HeaderVerdictPill.Background = reviewVis.Bg;
            HeaderVerdictPill.BorderBrush = reviewVis.Border;
            HeaderVerdictText.Text = UiText.Pick($"İncele ({_activeTriage.SuspiciousCount})", $"Review ({_activeTriage.SuspiciousCount})");
            HeaderVerdictText.Foreground = reviewVis.Fg;
        }
        HeaderRiskScoreText.Text = string.Empty;
        HeaderScanMeta.Text = $"{ShellHelpers.FormatTimestamp(record.CreatedAt)}  ·  {ShellHelpers.FormatDuration(record.DurationMs)}  ·  {record.MachineName}";

        var totalFindings = _activeTriage.SuspiciousFindings.Count + _activeTriage.DualUseTools.Count;
        BadgeFindingsText.Text = totalFindings.ToString(CultureInfo.InvariantCulture);
        BadgeEvidenceText.Text = _activeTriage.AllRows.Count.ToString(CultureInfo.InvariantCulture);
        BadgeThirdPartyText.Text = _activeTriage.ThirdPartyApps.Count.ToString(CultureInfo.InvariantCulture);
        BadgeUsbText.Text = _activeUsb.Devices.Count.ToString(CultureInfo.InvariantCulture);

        KpiTotalEvidence.Text = record.EvidenceCount.ToString(CultureInfo.InvariantCulture);
        KpiOsNoiseNote.Text = $"{UiText.Pick("Doğrulanmış Windows OS", "Verified Windows OS")}: {_activeTriage.WindowsOsCount}";
        KpiIndicators.Text = record.IndicatorCount.ToString(CultureInfo.InvariantCulture);
        KpiDirectMatchesNote.Text = $"{UiText.Pick("Şüpheli", "Suspicious")}: {_activeTriage.SuspiciousCount}";
        KpiCollectors.Text = $"{record.AssessedCollectors}/{record.TotalCollectors}";
        KpiDuration.Text = ShellHelpers.FormatDuration(record.DurationMs);
        KpiMachineName.Text = record.MachineName;

        OverviewVerdictTitle.Text = verdictVisual.Label;
        OverviewVerdictSummary.Text = !UiText.IsEn
            ? $"{record.EvidenceCount} telemetri kaydı ve 95 imza üzerinden değerlendirildi; {(_activeTriage.SuspiciousCount == 0 ? "şüpheli anomali tespit edilmedi" : $"{_activeTriage.SuspiciousCount} şüpheli bulgu incelenmeli")}."
            : (string.IsNullOrWhiteSpace(_activeTriage.VerdictSummary) ? record.Summary : _activeTriage.VerdictSummary);
        OverviewRiskBadge.Background = verdictVisual.Bg;
        OverviewRiskBadge.BorderBrush = verdictVisual.Border;
        OverviewRiskScoreLabel.Text = $"{UiText.Pick("Risk Skoru", "Risk Score")}: {_activeTriage.RiskScore}/100";
        OverviewRiskScoreLabel.Foreground = verdictVisual.Fg;
        UpdateOverviewGaugeAndTierBar(_activeTriage.RiskScore, verdictVisual.Fg);

        TierOsBadge.Text = $"{UiText.Pick("Windows OS", "Windows OS")}: {_activeTriage.WindowsOsCount}";
        TierTrustedBadge.Text = $"{UiText.Pick("Güvenilir 3. Parti", "Trusted 3rd-Party")}: {_activeTriage.TrustedThirdPartyCount}";
        TierUnsignedBadge.Text = $"{UiText.Pick("İmzasız", "Unsigned")}: {_activeTriage.UnsignedSoftwareCount}";
        TierUtilityBadge.Text = $"{UiText.Pick("Sistem Aracı", "System Tool")}: {_activeTriage.SystemUtilityCount}";
        TierSuspiciousBadge.Text = $"{UiText.Pick("Şüpheli", "Suspicious")}: {_activeTriage.SuspiciousCount}";

        var rawHighlights = _activeTriage.SuspiciousFindings
            .Concat(_activeTriage.DualUseTools)
            .Select(FindingRowVm.From)
            .ToList();

        if (rawHighlights.Count == 0 && record.Analysis.Indicators.Length > 0)
        {
            rawHighlights = record.Analysis.Indicators
                .Select(ind => FindingRowVm.FromIndicator(ind, ind.EvidenceIndexes.Length))
                .ToList();
        }

        var topFindings = rawHighlights
            .GroupBy(item => (item.Title, item.SourceLabel))
            .Select(g => g.First() with { OccurrenceCount = g.Count() })
            .Take(6)
            .ToList();

        OverviewTopFindingsList.ItemsSource = topFindings;
        OverviewNoFindingsText.Visibility = topFindings.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        OverviewTopFindingsCount.Text = topFindings.Count == 0
            ? UiText.Pick("Temiz", "Clean")
            : $"{rawHighlights.Count} {UiText.Pick("öne çıkan bulgu", "highlighted findings")}";

        var matrix = record.Analysis.Coverage.Select(c =>
        {
            var st = ShellHelpers.GetCollectorStatusVisual(c.Status);
            return new CollectorHealthVm(
                c.Id,
                c.Title,
                EvidenceAnalysis.StatusLabel(c.Status),
                c.Count,
                c.Explanation,
                st.Bg, st.Border, st.Fg);
        }).ToList();
        CollectorMatrixList.ItemsSource = matrix;

        _findingsExtFilter = "ALL";
        _evidenceExtFilter = "ALL";
        BuildExtensionChips(FindingsExtChipPanel, _activeTriage.AvailableExtensions, isFindings: true);
        BuildExtensionChips(EvidenceExtChipPanel, _activeTriage.AvailableExtensions, isFindings: false);

        _suppressSelectionEvents = true;
        var collectorOptions = new List<CollectorOptionVm>
        {
            new("ALL", $"{UiText.Pick("Tüm Toplayıcılar", "All Collectors")} ({record.Analysis.Coverage.Length})")
        };
        foreach (var cov in record.Analysis.Coverage)
            collectorOptions.Add(new CollectorOptionVm(cov.Id, $"{cov.Title} ({cov.Count})"));
        CollectorFilterCombo.ItemsSource = collectorOptions;
        CollectorFilterCombo.SelectedIndex = 0;
        _suppressSelectionEvents = false;

        RefreshFindingsGrid();
        RefreshEvidenceGrid();
        RefreshThirdPartyGrid();
        RefreshUsbGrids();
    }

    private void BuildExtensionChips(WrapPanel panel, IReadOnlyList<string> extensions, bool isFindings)
    {
        panel.Children.Clear();
        var style = (Style)FindResource("FilterChipToggle");

        void AddChip(string value, string label, bool isChecked)
        {
            var chip = new ToggleButton
            {
                Content = label,
                Tag = value,
                Style = style,
                IsChecked = isChecked
            };
            chip.Click += (_, _) =>
            {
                foreach (var child in panel.Children.OfType<ToggleButton>())
                    child.IsChecked = ReferenceEquals(child, chip);

                if (isFindings)
                {
                    _findingsExtFilter = value;
                    RefreshFindingsGrid();
                }
                else
                {
                    _evidenceExtFilter = value;
                    RefreshEvidenceGrid();
                }
            };
            panel.Children.Add(chip);
        }

        AddChip("ALL", UiText.Pick("Tümü", "All"), true);
        foreach (var ext in extensions.Take(16))
            AddChip(ext, ext, false);
    }

    // =========================================================================
    // SIDEBAR NAVIGATION
    // =========================================================================

    private void OnNavChecked(object sender, RoutedEventArgs args)
    {
        if (!IsLoaded || sender is not RadioButton rb || rb.Tag is not string tag) return;
        SwitchTab(tag);
    }

    private void OnSubNavChecked(object sender, RoutedEventArgs args)
    {
        if (!IsLoaded || sender is not RadioButton rb || rb.Tag is not string tag) return;
        SwitchTab(tag);
    }

    private void SwitchTab(string tag)
    {
        // Map 5 flat sidebar hub tags to their default sub-tab
        var resolvedTag = tag switch
        {
            "sechub" => "findings",
            "cleanhub" => "clean-repair",
            "updateshub" => "updateshub",
            "syshub" => "health",
            "prosuite" => "pro-guard",
            "storagerepair" => "clean-repair",
            _ => tag
        };

        // Show appropriate section sub-tab pill bar
        SubNavSecurity.Visibility = resolvedTag is "findings" or "securitycenter" or "pro-guard" or "pro-privacy" or "anticheat" or "inspector" or "evidence" or "thirdparty" or "usb"
            ? Visibility.Visible : Visibility.Collapsed;
        SubNavClean.Visibility = resolvedTag is "clean-repair" or "clean-disk" or "clean-apps" or "clean-unlock" or "performance" or "startup" or "deeptweaks"
            ? Visibility.Visible : Visibility.Collapsed;
        SubNavUpdates.Visibility = resolvedTag == "updateshub"
            ? Visibility.Visible : Visibility.Collapsed;
        SubNavSystem.Visibility = resolvedTag is "health" or "fancontrol" or "pro-net" or "pro-boot" or "netgamediag" or "diff" or "history" or "deepinspect" or "intel"
            ? Visibility.Visible : Visibility.Collapsed;

        // Sync sub-tab pill checked states cleanly
        if (resolvedTag == "findings") SubSecFindings.IsChecked = true;
        else if (resolvedTag == "securitycenter") SubSecDefender.IsChecked = true;
        else if (resolvedTag == "pro-guard") SubSecGuard.IsChecked = true;
        else if (resolvedTag == "pro-privacy") SubSecPrivacy.IsChecked = true;
        else if (resolvedTag == "anticheat") SubSecIntegrity.IsChecked = true;
        else if (resolvedTag == "inspector") SubSecInspector.IsChecked = true;
        else if (resolvedTag == "clean-repair") SubCleanRepair.IsChecked = true;
        else if (resolvedTag == "clean-disk") SubCleanDisk.IsChecked = true;
        else if (resolvedTag == "clean-apps") SubCleanApps.IsChecked = true;
        else if (resolvedTag == "clean-unlock") SubCleanUnlock.IsChecked = true;
        else if (resolvedTag == "performance") SubCleanPerf.IsChecked = true;
        else if (resolvedTag == "health") SubSysHealth.IsChecked = true;
        else if (resolvedTag == "fancontrol") SubSysFanControl.IsChecked = true;
        else if (resolvedTag == "pro-net") SubSysNet.IsChecked = true;
        else if (resolvedTag == "pro-boot") SubSysBoot.IsChecked = true;
        else if (resolvedTag == "netgamediag") SubSysNetDiag.IsChecked = true;
        else if (resolvedTag == "diff") SubSysDiff.IsChecked = true;
        else if (resolvedTag == "themestudio") NavThemeStudio.IsChecked = true;

        var panelTag = resolvedTag switch
        {
            "pro-guard" or "pro-privacy" or "clean-apps" or "clean-unlock" or "pro-net" or "pro-boot" => "prosuite",
            "clean-repair" or "clean-disk" => "storagerepair",
            _ => resolvedTag
        };

        // Focus ONLY the relevant 1-2 cards inside PanelProSuite / PanelStorageRepair
        CardProStartupGuard.Visibility = resolvedTag == "pro-guard" ? Visibility.Visible : Visibility.Collapsed;
        CardProFirewall.Visibility = resolvedTag == "pro-guard" ? Visibility.Visible : Visibility.Collapsed;
        CardProCamMic.Visibility = resolvedTag == "pro-privacy" ? Visibility.Visible : Visibility.Collapsed;
        CardProPrivacyUsb.Visibility = resolvedTag == "pro-privacy" ? Visibility.Visible : Visibility.Collapsed;
        CardProUninstaller.Visibility = resolvedTag == "clean-apps" ? Visibility.Visible : Visibility.Collapsed;
        CardProUnlocker.Visibility = resolvedTag == "clean-unlock" ? Visibility.Visible : Visibility.Collapsed;
        CardProNetTools.Visibility = resolvedTag == "pro-net" ? Visibility.Visible : Visibility.Collapsed;
        CardProBootBench.Visibility = resolvedTag == "pro-boot" ? Visibility.Visible : Visibility.Collapsed;

        CardStorageUpdateRemnants.Visibility = resolvedTag == "clean-repair" ? Visibility.Visible : Visibility.Collapsed;
        CardStorageDeepRepair.Visibility = resolvedTag == "clean-repair" ? Visibility.Visible : Visibility.Collapsed;
        CardStorageDisk.Visibility = resolvedTag == "clean-disk" ? Visibility.Visible : Visibility.Collapsed;
        CardStorageBloatware.Visibility = Visibility.Collapsed;

        tag = panelTag;

        PanelOverview.Visibility = tag == "overview" ? Visibility.Visible : Visibility.Collapsed;
        PanelFindings.Visibility = tag == "findings" ? Visibility.Visible : Visibility.Collapsed;
        PanelEvidence.Visibility = tag == "evidence" ? Visibility.Visible : Visibility.Collapsed;
        PanelThirdParty.Visibility = tag == "thirdparty" ? Visibility.Visible : Visibility.Collapsed;
        PanelUsb.Visibility = tag == "usb" ? Visibility.Visible : Visibility.Collapsed;
        PanelIntel.Visibility = tag == "intel" ? Visibility.Visible : Visibility.Collapsed;
        PanelHistory.Visibility = tag == "history" ? Visibility.Visible : Visibility.Collapsed;
        PanelDiff.Visibility = tag == "diff" ? Visibility.Visible : Visibility.Collapsed;
        PanelInspector.Visibility = tag == "inspector" ? Visibility.Visible : Visibility.Collapsed;
        PanelDeepInspect.Visibility = tag == "deepinspect" ? Visibility.Visible : Visibility.Collapsed;
        PanelPerformance.Visibility = tag == "performance" ? Visibility.Visible : Visibility.Collapsed;
        PanelDeepTweaks.Visibility = tag == "deeptweaks" ? Visibility.Visible : Visibility.Collapsed;
        PanelStartup.Visibility = tag == "startup" ? Visibility.Visible : Visibility.Collapsed;
        PanelHealth.Visibility = tag == "health" ? Visibility.Visible : Visibility.Collapsed;
        PanelSecurityCenter.Visibility = tag == "securitycenter" ? Visibility.Visible : Visibility.Collapsed;
        PanelAntiCheat.Visibility = tag == "anticheat" ? Visibility.Visible : Visibility.Collapsed;
        PanelStorageRepair.Visibility = tag == "storagerepair" ? Visibility.Visible : Visibility.Collapsed;
        PanelNetGameDiag.Visibility = tag == "netgamediag" ? Visibility.Visible : Visibility.Collapsed;
        PanelProSuite.Visibility = tag == "prosuite" ? Visibility.Visible : Visibility.Collapsed;
        PanelUpdatesHub.Visibility = tag == "updateshub" ? Visibility.Visible : Visibility.Collapsed;
        PanelFanControl.Visibility = tag == "fancontrol" ? Visibility.Visible : Visibility.Collapsed;
        PanelThemeStudio.Visibility = tag == "themestudio" ? Visibility.Visible : Visibility.Collapsed;

        if (tag is "history" or "diff")
        {
            RefreshHistoryList(selectId: _activeRecord?.Id);
            RefreshBaselineStatus();
            RefreshAllowlistGrid();
        }
        if (tag == "deepinspect")
            OnDeepInspectTabOpened();
        if (tag == "performance")
        {
            if (!_perfLoaded) _ = RefreshPerformanceAsync();
            if (!_privacyLoaded) _ = RefreshPrivacyAndHostsAsync();
        }
        if (tag == "deeptweaks" && !_deepTweaksLoaded)
            _ = RefreshDeepTweaksAsync();
        if (tag == "startup" && !_startupLoaded)
            _ = LoadStartupEntriesAsync();

        if (tag is "health" or "overview" or "fancontrol")
            StartHealthAutoRefresh();
        else
            StopHealthAutoRefresh();

        if (tag == "fancontrol") RefreshFanControlUi();
        if (tag == "themestudio") RefreshThemeStudioUi();
        if (tag == "securitycenter") OnSecurityCenterOpened();
        if (tag == "anticheat") OnAntiCheatOpened();
        if (tag == "storagerepair") OnStorageRepairOpened();
        if (tag == "netgamediag") OnNetGameDiagOpened();
        if (tag == "prosuite") OnProSuiteOpened();

        FrameworkElement? activePanel = tag switch
        {
            "overview" => PanelOverview,
            "findings" => PanelFindings,
            "evidence" => PanelEvidence,
            "thirdparty" => PanelThirdParty,
            "usb" => PanelUsb,
            "intel" => PanelIntel,
            "history" => PanelHistory,
            "diff" => PanelDiff,
            "inspector" => PanelInspector,
            "deepinspect" => PanelDeepInspect,
            "performance" => PanelPerformance,
            "deeptweaks" => PanelDeepTweaks,
            "startup" => PanelStartup,
            "health" => PanelHealth,
            "securitycenter" => PanelSecurityCenter,
            "anticheat" => PanelAntiCheat,
            "storagerepair" => PanelStorageRepair,
            "netgamediag" => PanelNetGameDiag,
            "prosuite" => PanelProSuite,
            "updateshub" => PanelUpdatesHub,
            _ => null
        };
        if (activePanel is not null)
            WindowAnimations.AnimatePanelEntranceAsync(activePanel);
    }

    private void UpdateOverviewGaugeAndTierBar(int riskScore, Brush strokeBrush)
    {
        var clamped = Math.Clamp(riskScore, 0, 100);
        OverviewGaugeScoreText.Text = clamped.ToString(CultureInfo.InvariantCulture);
        var neonColor = clamped <= 25
            ? Color.FromRgb(0xF4, 0xF4, 0xF5)
            : clamped <= 60
                ? Color.FromRgb(0xFB, 0xBF, 0x24)
                : Color.FromRgb(0xF8, 0x71, 0x71);
        OverviewScoreArc.Stroke = new SolidColorBrush(neonColor);
        OverviewScoreGlow.Color = neonColor;

        // Draw circular arc from 12 o'clock clockwise (display at least 4% so clean state shows a crisp ring start)
        var pct = clamped == 0 ? 100.0 : clamped;
        var angleDeg = Math.Min(359.9, pct * 3.6);
        const double cx = 46.0;
        const double cy = 46.0;
        const double r = 42.0;
        var start = new Point(cx, cy - r);
        var rad = (angleDeg - 90.0) * Math.PI / 180.0;
        var end = new Point(cx + r * Math.Cos(rad), cy + r * Math.Sin(rad));
        var seg = new System.Windows.Media.ArcSegment(end, new Size(r, r), 0, angleDeg > 180.0, System.Windows.Media.SweepDirection.Clockwise, true);
        var fig = new System.Windows.Media.PathFigure(start, [seg], false);
        OverviewScoreArc.Data = new System.Windows.Media.PathGeometry([fig]);

        if (_activeTriage is null) return;
        var total = _activeTriage.WindowsOsCount + _activeTriage.TrustedThirdPartyCount +
                    _activeTriage.UnsignedSoftwareCount + _activeTriage.SystemUtilityCount + _activeTriage.SuspiciousCount;
        if (total <= 0)
        {
            ColTierOs.Width = new GridLength(1, GridUnitType.Star);
            ColTierTrusted.Width = new GridLength(0, GridUnitType.Star);
            ColTierUnsigned.Width = new GridLength(0, GridUnitType.Star);
            ColTierUtility.Width = new GridLength(0, GridUnitType.Star);
            ColTierSuspicious.Width = new GridLength(0, GridUnitType.Star);
        }
        else
        {
            ColTierOs.Width = new GridLength(_activeTriage.WindowsOsCount, GridUnitType.Star);
            ColTierTrusted.Width = new GridLength(_activeTriage.TrustedThirdPartyCount, GridUnitType.Star);
            ColTierUnsigned.Width = new GridLength(_activeTriage.UnsignedSoftwareCount, GridUnitType.Star);
            ColTierUtility.Width = new GridLength(_activeTriage.SystemUtilityCount, GridUnitType.Star);
            ColTierSuspicious.Width = new GridLength(_activeTriage.SuspiciousCount, GridUnitType.Star);
        }
    }

    private void OnJumpToFindingsClick(object sender, RoutedEventArgs args)
    {
        CatScanResults.IsChecked = true;
        NavFindings.IsChecked = true;
        SwitchTab("findings");
    }

    private void InspectPathInStudio(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            ShowToast(UiText.Pick("Dosya yerel diskte bulunamadı.", "File does not exist on local disk."));
            return;
        }
        CatDeepDiag.IsChecked = true;
        NavInspector.IsChecked = true;
        SwitchTab("inspector");
        _ = InspectFilePathAsync(path);
    }

    // =========================================================================
    // TAB 2: MATCHED RISKS & ANOMALIES
    // =========================================================================

    private void OnFindingsFilterChanged(object sender, EventArgs args) => RefreshFindingsGrid();

    private void RefreshFindingsGrid()
    {
        if (_activeTriage is null) return;
        var all = _activeTriage.SuspiciousFindings.Concat(_activeTriage.DualUseTools).ToList();
        var filtered = SmartTriage.FilterFindings(
            all,
            extensionFilter: _findingsExtFilter,
            searchQuery: FindingsSearchBox.Text,
            fuzzy: true,
            hideOsNoise: FindingsHideOsToggle.IsChecked == true,
            deduplicate: FindingsDedupToggle.IsChecked == true,
            onlyWithPath: FindingsOnlyPathToggle.IsChecked == true);

        var vms = filtered.Select(FindingRowVm.From).ToList();
        FindingsGrid.ItemsSource = vms;
        FindingsCountLabel.Text = UiText.Pick($"{vms.Count} bulgu gösteriliyor (toplam {all.Count})", $"Showing {vms.Count} of {all.Count} findings");

        if (vms.Count > 0)
            FindingsGrid.SelectedIndex = 0;
        else
            UpdateFindingDetail(null);
    }

    private void OnSelectAllFindingsClick(object sender, RoutedEventArgs args)
    {
        FindingsGrid.SelectAll();
    }

    private void OnFindingsSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        var selected = FindingsGrid.SelectedItems.OfType<FindingRowVm>().ToList();
        UpdateFindingDetail(selected.FirstOrDefault());

        if (selected.Count > 1)
        {
            var canRecycleAny = selected.Any(f => SmartTriage.GetPlainSafetyGuidance(f.Classification, UiText.IsTurkish).SafeToDelete && SystemTools.FindingCleaner.CanSafelyClean(f.Path, out _));
            var canCleanAny = selected.Any(f => SystemTools.FindingCleaner.CanCleanTrace(f.Path, f.Title, f.SourceId, f.Classification, out _));
            BtnFindingRecycle.IsEnabled = canRecycleAny;
            BtnFindingCleanTrace.IsEnabled = canCleanAny;
            BtnFindingRecycle.Content = $"{UiText.Pick("Geri Dönüşüm Kutusuna Taşı", "Move to Recycle Bin")} ({selected.Count})";
            BtnFindingCleanTrace.Content = $"{UiText.Pick("İzi / Logu Temizle", "Clean Trace / Log")} ({selected.Count})";
        }
        else
        {
            BtnFindingRecycle.Content = UiText.Pick("Geri Dönüşüm Kutusuna Taşı", "Move to Recycle Bin");
            BtnFindingCleanTrace.Content = UiText.Pick("İzi / Logu Temizle", "Clean Trace / Log");
        }
    }

    private void UpdateFindingDetail(FindingRowVm? item)
    {
        _selectedFinding = item;
        UpdateRecycleButtonState(BtnFindingRecycle, item?.Path, item?.Classification);
        if (item is not null)
            UpdateCleanTraceButtonState(BtnFindingCleanTrace, item.Path, item.Title, item.SourceId, item.Classification);
        else
            BtnFindingCleanTrace.IsEnabled = false;
        if (item is null)
        {
            FindingDetailTitle.Text = UiText.Pick("Detay görmek için bir bulgu satırı seçin.", "Click any row above to inspect full details.");
            FindingDetailClassPill.Visibility = Visibility.Collapsed;
            FindingDetailReason.Text = string.Empty;
            FindingDetailWhy.Text = string.Empty;
            FindingDetailAction.Text = string.Empty;
            FindingDetailMeta.Text = string.Empty;
            FindingDetailVerify.Text = "—";
            CopyPsVerifyBtn.Visibility = Visibility.Collapsed;
            CopyUsnVerifyBtn.Visibility = Visibility.Collapsed;
            return;
        }

        var guidance = SmartTriage.GetPlainSafetyGuidance(item.Classification, UiText.IsTurkish);
        FindingDetailTitle.Text = $"{item.Title}  [{item.SourceLabel}]";
        FindingDetailClassPill.Background = item.ClassBg;
        FindingDetailClassPill.BorderBrush = item.ClassBorder;
        FindingDetailClassText.Text = guidance.SafetyBadge;
        FindingDetailClassText.Foreground = item.ClassFg;
        FindingDetailClassPill.Visibility = Visibility.Visible;

        FindingDetailReason.Text = guidance.PlainExplanation;
        FindingDetailWhy.Text = item.WhyDangerous;
        FindingDetailAction.Text = string.IsNullOrWhiteSpace(item.ActionHint) ? string.Empty : $"{UiText.Pick("Öneri", "Action")}: {item.ActionHint}";
        FindingDetailMeta.Text = $"Publisher: {item.Publisher} · Signature: {item.SignatureStatus} · Provenance: {item.Provenance}\nPath: {(item.HasPath ? item.Path : "—")} · SHA-256: {item.Sha256}";
        FindingDetailVerify.Text = string.IsNullOrWhiteSpace(item.VerifySteps) ? item.DetectionMethod : item.VerifySteps;
        CopyPsVerifyBtn.Visibility = string.IsNullOrWhiteSpace(item.VerifyPsCmd) ? Visibility.Collapsed : Visibility.Visible;
        CopyUsnVerifyBtn.Visibility = string.IsNullOrWhiteSpace(item.VerifyUsnCmd) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnCopySummaryReportClick(object sender, RoutedEventArgs args)
    {
        if (_activeTriage is null) return;
        if (ShellHelpers.TryCopyText(_activeTriage.ClipboardReport))
            ShowToast(UiText.Pick("Özet rapor panoya kopyalandı.", "Summary report copied to clipboard."));
    }

    private void OnCopySelectedFindingPathClick(object sender, RoutedEventArgs args)
    {
        if (_selectedFinding is null || !_selectedFinding.HasPath)
        {
            ShowToast(UiText.Pick("Seçili bulguda kopyalanacak dosya yolu yok.", "No path available for selected finding."));
            return;
        }
        if (ShellHelpers.TryCopyText(_selectedFinding.Path))
            ShowToast(UiText.Pick("Dosya yolu panoya kopyalandı.", "Path copied to clipboard."));
    }

    private void OnOpenSelectedFindingFolderClick(object sender, RoutedEventArgs args)
    {
        if (_selectedFinding is null || !ShellHelpers.OpenInExplorer(_selectedFinding.Path))
            ShowToast(UiText.Pick("Dosya konumu yerel diskte bulunamadı.", "File location not found on disk."));
    }

    private void OnInspectSelectedFindingClick(object sender, RoutedEventArgs args) => InspectPathInStudio(_selectedFinding?.Path);

    private void OnCopyFindingPsCmdClick(object sender, RoutedEventArgs args)
    {
        if (ShellHelpers.TryCopyText(_selectedFinding?.VerifyPsCmd))
            ShowToast(UiText.Pick("PowerShell komutu kopyalandı.", "PowerShell command copied."));
    }

    private void OnCopyFindingUsnCmdClick(object sender, RoutedEventArgs args)
    {
        if (ShellHelpers.TryCopyText(_selectedFinding?.VerifyUsnCmd))
            ShowToast(UiText.Pick("USN sorgusu kopyalandı.", "USN query copied."));
    }

    // =========================================================================
    // TAB 3: ALL EVIDENCE & SEARCH (CLICK-TO-EXPAND)
    // =========================================================================

    private void OnEvidenceFilterChanged(object sender, EventArgs args)
    {
        if (_suppressSelectionEvents) return;
        RefreshEvidenceGrid();
    }

    private void RefreshEvidenceGrid()
    {
        if (_activeTriage is null) return;
        var sourceId = (CollectorFilterCombo.SelectedItem as CollectorOptionVm)?.Id ?? "ALL";
        var filtered = SmartTriage.FilterRows(
            _activeTriage,
            sourceFilter: sourceId,
            extensionFilter: _evidenceExtFilter,
            searchQuery: EvidenceSearchBox.Text,
            fuzzy: true,
            hideOsNoise: EvidenceHideOsToggle.IsChecked == true,
            deduplicate: EvidenceDedupToggle.IsChecked == true,
            onlyWithPath: EvidenceOnlyPathToggle.IsChecked == true);

        var vms = filtered.Select(EvidenceRowVm.From).ToList();
        EvidenceGrid.ItemsSource = vms;
        EvidenceCountLabel.Text = UiText.Pick($"{vms.Count} kayıt gösteriliyor (toplam {_activeTriage.AllRows.Count})", $"Showing {vms.Count} of {_activeTriage.AllRows.Count} records");
        if (vms.Count > 0) EvidenceGrid.SelectedIndex = 0;
    }

    private void OnEvidenceSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (EvidenceGrid.SelectedItem is not EvidenceRowVm row)
        {
            EvDetailClassPill.Visibility = Visibility.Collapsed;
            UpdateRecycleButtonState(BtnEvidenceRecycle, null);
            BtnEvidenceCleanTrace.IsEnabled = false;
            return;
        }
        UpdateRecycleButtonState(BtnEvidenceRecycle, row.FullPath, row.Classification);
        UpdateCleanTraceButtonState(BtnEvidenceCleanTrace, row.FullPath, row.Title, row.SourceId, row.Classification);
        var guidance = SmartTriage.GetPlainSafetyGuidance(row.Classification, UiText.IsTurkish);
        EvDetailTitle.Text = $"{row.Title}  [{row.SourceLabel}]";
        EvDetailClassPill.Background = row.ClassBg;
        EvDetailClassPill.BorderBrush = row.ClassBorder;
        EvDetailClassText.Text = guidance.SafetyBadge;
        EvDetailClassText.Foreground = row.ClassFg;
        EvDetailClassPill.Visibility = Visibility.Visible;
        EvDetailReason.Text = $"{guidance.PlainExplanation}  ·  {row.ClassificationReason}";
        EvDetailPath.Text = $"{UiText.Pick("Yol", "Path")}: {(row.HasPath ? row.FullPath : "—")}";
        EvDetailMeta.Text = $"Publisher: {row.Publisher} · Signature: {row.SignatureLabel} · Provenance: {row.ProvenanceLabel} · Time: {row.ObservedAtText} · SHA-256: {row.Sha256}";
    }

    private void OnCopySelectedEvidencePathClick(object sender, RoutedEventArgs args)
    {
        if (EvidenceGrid.SelectedItem is not EvidenceRowVm row || !row.HasPath)
        {
            ShowToast(UiText.Pick("Seçili kayıtta dosya yolu yok.", "No path on selected record."));
            return;
        }
        if (ShellHelpers.TryCopyText(row.FullPath))
            ShowToast(UiText.Pick("Dosya yolu panoya kopyalandı.", "Path copied to clipboard."));
    }

    private void OnOpenSelectedEvidenceFolderClick(object sender, RoutedEventArgs args)
    {
        if (EvidenceGrid.SelectedItem is not EvidenceRowVm row || !ShellHelpers.OpenInExplorer(row.FullPath))
            ShowToast(UiText.Pick("Dosya konumu yerel diskte bulunamadı.", "File location not found on disk."));
    }

    private void OnInspectSelectedEvidenceClick(object sender, RoutedEventArgs args)
    {
        InspectPathInStudio((EvidenceGrid.SelectedItem as EvidenceRowVm)?.FullPath);
    }

    // =========================================================================
    // TAB 4: 3RD-PARTY SOFTWARE (CLICK-TO-EXPAND)
    // =========================================================================

    private void OnThirdPartyFilterChanged(object sender, TextChangedEventArgs args) => RefreshThirdPartyGrid();

    private void RefreshThirdPartyGrid()
    {
        if (_activeTriage is null) return;
        var query = ThirdPartySearchBox.Text;
        IEnumerable<ThirdPartyAppGroup> pool = _activeTriage.ThirdPartyApps;
        if (!string.IsNullOrWhiteSpace(query))
        {
            pool = pool.Where(g =>
            {
                var blob = $"{g.DisplayName} {g.Publisher} {g.BestPath} {g.Extension} {string.Join(' ', g.Sources)}";
                return SmartTriage.FuzzyMatch(blob, query, fuzzy: true) is not null;
            });
        }

        var vms = pool.Select(ThirdPartyAppVm.From).ToList();
        ThirdPartyGrid.ItemsSource = vms;
        ThirdPartyCountLabel.Text = UiText.Pick($"{vms.Count} yazılım", $"{vms.Count} apps");
        if (vms.Count > 0) ThirdPartyGrid.SelectedIndex = 0;
    }

    private void OnThirdPartySelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (ThirdPartyGrid.SelectedItem is not ThirdPartyAppVm app)
        {
            TpDetailClassPill.Visibility = Visibility.Collapsed;
            return;
        }
        TpDetailTitle.Text = $"{app.DisplayName}  ({app.Extension})";
        TpDetailClassPill.Background = app.ClassBg;
        TpDetailClassPill.BorderBrush = app.ClassBorder;
        TpDetailClassText.Text = app.ClassificationLabel;
        TpDetailClassText.Foreground = app.ClassFg;
        TpDetailClassPill.Visibility = Visibility.Visible;
        TpDetailReason.Text = $"{UiText.Pick("Neden", "Reason")}: {app.ClassificationReason}";
        TpDetailPath.Text = $"{UiText.Pick("Yol", "Path")}: {(app.HasPath ? app.BestPath : "—")}";
        TpDetailMeta.Text = $"Publisher: {app.Publisher} · Signature: {app.Signature} · Sources: {app.SourcesText} · Runs: {app.RunCountText} · Last Seen: {app.LastObservedText} · SHA-256: {app.Sha256}";
    }

    private void OnCopyThirdPartyPathClick(object sender, RoutedEventArgs args)
    {
        if (ThirdPartyGrid.SelectedItem is not ThirdPartyAppVm app || !app.HasPath)
        {
            ShowToast(UiText.Pick("Seçili yazılımda dosya yolu yok.", "No path for selected app."));
            return;
        }
        if (ShellHelpers.TryCopyText(app.BestPath))
            ShowToast(UiText.Pick("Dosya yolu panoya kopyalandı.", "Path copied to clipboard."));
    }

    private void OnOpenThirdPartyFolderClick(object sender, RoutedEventArgs args)
    {
        if (ThirdPartyGrid.SelectedItem is not ThirdPartyAppVm app || !ShellHelpers.OpenInExplorer(app.BestPath))
            ShowToast(UiText.Pick("Dosya konumu yerel diskte bulunamadı.", "File location not found on disk."));
    }

    private void OnInspectSelectedThirdPartyClick(object sender, RoutedEventArgs args)
    {
        InspectPathInStudio((ThirdPartyGrid.SelectedItem as ThirdPartyAppVm)?.BestPath);
    }

    // =========================================================================
    // TAB 5: USB & EXTERNAL DRIVES + VID/PID DECODER + CLICK-TO-EXPAND
    // =========================================================================

    private void OnVidPidInputChanged(object sender, TextChangedEventArgs args)
    {
        var raw = VidPidInputBox.Text;
        if (string.IsNullOrWhiteSpace(raw))
        {
            var neutral = ShellHelpers.GetSeverityVisual("info");
            VidPidBadge.Background = neutral.Bg;
            VidPidBadge.BorderBrush = neutral.Border;
            VidPidBadgeText.Text = UiText.Pick("HAZIR", "READY");
            VidPidBadgeText.Foreground = neutral.Fg;
            VidPidResultText.Text = UiText.Pick("Üretici ve HID/DMA sınıflandırması için bir VID/PID değeri yazın.", "Enter a VID/PID string to decode manufacturer and HID/DMA classification.");
            return;
        }

        var parsed = UsbForensics.ParseVidPid(raw);
        if (parsed is null)
        {
            var warn = ShellHelpers.GetSeverityVisual("medium");
            VidPidBadge.Background = warn.Bg;
            VidPidBadge.BorderBrush = warn.Border;
            VidPidBadgeText.Text = UiText.Pick("GEÇERSİZ", "INVALID");
            VidPidBadgeText.Foreground = warn.Fg;
            VidPidResultText.Text = UiText.Pick("Geçerli bir 4 haneli hex VID/PID bulunamadı (örnek: VID_1A86&PID_7523).", "No valid 4-digit hex VID/PID found (e.g. VID_1A86&PID_7523).");
            return;
        }

        var visual = parsed.IsDmaBridge
            ? ShellHelpers.GetSeverityVisual("critical") with { Label = "DMA / FPGA" }
            : parsed.IsSuspiciousHid
                ? ShellHelpers.GetSeverityVisual("high") with { Label = UiText.Pick("ŞÜPHELİ HID", "SUSPICIOUS HID") }
                : parsed.IsKnownVendor
                    ? ShellHelpers.GetCollectorStatusVisual("ok") with { Label = UiText.Pick("BİLİNEN", "KNOWN") }
                    : ShellHelpers.GetSeverityVisual("info") with { Label = UiText.Pick("BİLİNMEYEN", "UNKNOWN") };

        VidPidBadge.Background = visual.Bg;
        VidPidBadge.BorderBrush = visual.Border;
        VidPidBadgeText.Text = visual.Label;
        VidPidBadgeText.Foreground = visual.Fg;

        var pidPart = string.IsNullOrWhiteSpace(parsed.Pid) ? string.Empty : $" · PID: {parsed.Pid}";
        VidPidResultText.Text = $"VID: {parsed.Vid}{pidPart}  →  {parsed.Vendor}";
    }

    private void OnUsbFilterChanged(object sender, TextChangedEventArgs args) => RefreshUsbGrids();

    private void RefreshUsbGrids()
    {
        if (_activeUsb is null) return;
        var q = UsbSearchBox.Text;
        var devices = UsbForensics.SearchDevices(_activeUsb, q, fuzzy: true).Select(UsbDeviceVm.From).ToList();
        var activity = UsbForensics.SearchExternalActivity(_activeUsb, q, fuzzy: true).Select(ExternalActivityVm.From).ToList();

        UsbDevicesGrid.ItemsSource = devices;
        ExternalActivityGrid.ItemsSource = activity;
        UsbDevicesTitle.Text = $"{UiText.Pick("BAĞLANAN USB AYGITLARI", "CONNECTED USB DEVICES")} ({devices.Count})";
        ExternalActivityTitle.Text = $"{UiText.Pick("HARİCİ SÜRÜCÜ ETKİNLİĞİ", "EXTERNAL DRIVE ACTIVITY")} ({activity.Count})";
    }

    private void OnUsbDeviceSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (UsbDevicesGrid.SelectedItem is not UsbDeviceVm d) return;
        UsbDetailTitle.Text = $"{d.Name}  —  {d.Vendor}  [{d.RiskBadgeText}]";
        UsbDetailBody.Text = $"VID/PID: {d.VidPidDisplay} · First Seen: {d.FirstSeen} · Last Seen: {d.LastSeen}\nProvenance: {d.Provenance} · Summary: {d.Summary}";
    }

    private void OnExternalActivitySelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (ExternalActivityGrid.SelectedItem is not ExternalActivityVm a) return;
        UsbDetailTitle.Text = $"{a.NameOrDrive}  [{a.TypeLabel}]";
        UsbDetailBody.Text = $"Path: {(a.HasPath ? a.FullPath : "—")} · Ext: {a.Extension} · Time: {a.ObservedAtText}";
    }

    private void OnCopyUsbActivityPathClick(object sender, RoutedEventArgs args)
    {
        if (ExternalActivityGrid.SelectedItem is not ExternalActivityVm item || !item.HasPath)
        {
            ShowToast(UiText.Pick("Seçili etkinlikte dosya yolu yok.", "No path on selected activity."));
            return;
        }
        if (ShellHelpers.TryCopyText(item.FullPath))
            ShowToast(UiText.Pick("Harici dosya yolu kopyalandı.", "External path copied."));
    }

    private void OnOpenUsbActivityFolderClick(object sender, RoutedEventArgs args)
    {
        if (ExternalActivityGrid.SelectedItem is not ExternalActivityVm item || !ShellHelpers.OpenInExplorer(item.FullPath))
            ShowToast(UiText.Pick("Konum yerel diskte bulunamadı (sürücü çıkarılmış olabilir).", "Location not found on disk (drive may be disconnected)."));
    }

    private void OnInspectSelectedUsbActivityClick(object sender, RoutedEventArgs args)
    {
        InspectPathInStudio((ExternalActivityGrid.SelectedItem as ExternalActivityVm)?.FullPath);
    }

    // =========================================================================
    // TAB 6: SIGNATURE DB & GUIDE
    // =========================================================================

    private void OnIntelFilterChanged(object sender, EventArgs args) => RefreshIntelGrid();

    private void RefreshIntelGrid()
    {
        var category = (IntelCategoryCombo.SelectedItem as CategoryOptionVm)?.Key ?? "ALL";
        var matches = ForensicIntelDb.SearchSignatures(IntelSearchBox.Text, category)
            .Select(IntelSignatureVm.From)
            .ToList();

        IntelGrid.ItemsSource = matches;
        IntelCountLabel.Text = $"{matches.Count} / {ForensicIntelDb.AllSignatures.Count} {UiText.Pick("imza", "signatures")}";
        if (matches.Count > 0)
            IntelGrid.SelectedIndex = 0;
        else
            UpdateIntelDetail(null);
    }

    private void OnIntelSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        UpdateIntelDetail(IntelGrid.SelectedItem as IntelSignatureVm);
    }

    private void UpdateIntelDetail(IntelSignatureVm? sig)
    {
        _selectedIntel = sig;
        if (sig is null)
        {
            IntelDetailName.Text = UiText.Pick("Detay için bir imza seçin.", "Select a signature for details.");
            IntelDetailDesc.Text = string.Empty;
            IntelDetailMethod.Text = string.Empty;
            IntelDetailVerify.Text = string.Empty;
            CopyIntelAliasesBtn.Visibility = Visibility.Collapsed;
            return;
        }

        IntelDetailName.Text = $"{sig.Name}  ({sig.ExtensionsText})";
        IntelDetailDesc.Text = sig.Description;
        IntelDetailMethod.Text = $"{UiText.Pick("Tespit", "Detection")}: {sig.DetectionMethod}";
        IntelDetailVerify.Text = $"{UiText.Pick("Doğrulama", "Verification")}: {sig.VerifySteps}";
        CopyIntelAliasesBtn.Visibility = Visibility.Visible;
    }

    private void OnCopyIntelAliasesClick(object sender, RoutedEventArgs args)
    {
        if (ShellHelpers.TryCopyText(_selectedIntel?.AliasesText))
            ShowToast(UiText.Pick("İmza aliasları panoya kopyalandı.", "Aliases copied to clipboard."));
    }

    private void OnCopyGuideStepClick(object sender, RoutedEventArgs args)
    {
        if (sender is Button { Tag: string text } && ShellHelpers.TryCopyText(text))
            ShowToast(UiText.Pick("Kılavuz adımı kopyalandı.", "Guide step copied."));
    }

    // =========================================================================
    // TAB 7: SCAN HISTORY + CLICK-TO-EXPAND + EXPORT / IMPORT / SWITCHER
    // =========================================================================

    private void RefreshHistoryList(string? selectId)
    {
        var summaries = _store.ListSummaries().Select(ScanHistoryItemVm.From).ToList();
        BadgeHistoryText.Text = summaries.Count.ToString(CultureInfo.InvariantCulture);

        _suppressSelectionEvents = true;
        HistoryGrid.ItemsSource = summaries;
        PastScanCombo.ItemsSource = summaries;
        SyncDiffCombos(summaries);

        var selectedIdx = selectId is null ? 0 : summaries.FindIndex(x => string.Equals(x.Id, selectId, StringComparison.OrdinalIgnoreCase));
        if (selectedIdx >= 0 && selectedIdx < summaries.Count)
            PastScanCombo.SelectedIndex = selectedIdx;
        else if (summaries.Count > 0)
            PastScanCombo.SelectedIndex = 0;
        _suppressSelectionEvents = false;
    }

    private void OnHistorySelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (HistoryGrid.SelectedItem is not ScanHistoryItemVm item) return;
        HistoryDetailTitle.Text = $"{item.CreatedAtText}  ·  {item.VerdictLabel} (Score: {item.RiskScore}/100)  ·  {item.MachineName}";
        HistoryDetailSummary.Text = item.Summary;
        HistoryDetailMeta.Text = $"Evidence: {item.EvidenceCount} · Indicators: {item.IndicatorCount} · Collectors: {item.CollectorsText} · Duration: {item.DurationText}\nFile: {item.FilePath}";
    }

    private void OnCompareSelectedHistoryClick(object sender, RoutedEventArgs args)
    {
        CatHistory.IsChecked = true;
        NavDiff.IsChecked = true;
        SwitchTab("diff");
    }

    private void OnPastScanSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (_suppressSelectionEvents) return;
        if (PastScanCombo.SelectedItem is not ScanHistoryItemVm item) return;
        if (string.Equals(item.Id, _activeRecord?.Id, StringComparison.OrdinalIgnoreCase)) return;
        LoadScanFromHistory(item.Id);
    }

    private void OnLoadSelectedHistoryClick(object sender, RoutedEventArgs args)
    {
        if (HistoryGrid.SelectedItem is not ScanHistoryItemVm item)
        {
            ShowToast(UiText.Pick("Yüklemek için bir tarama seçin.", "Select a saved scan to load."));
            return;
        }
        LoadScanFromHistory(item.Id);
        NavOverview.IsChecked = true;
        SwitchTab("overview");
    }

    private void OnHistoryGridDoubleClick(object sender, MouseButtonEventArgs args)
    {
        if (HistoryGrid.SelectedItem is not ScanHistoryItemVm item) return;
        LoadScanFromHistory(item.Id);
        NavOverview.IsChecked = true;
        SwitchTab("overview");
    }

    private void LoadScanFromHistory(string id)
    {
        var loaded = _store.Load(id);
        if (loaded is null)
        {
            ShowToast(UiText.Pick("Seçili tarama dosyası okunamadı.", "Could not read selected scan file."));
            return;
        }
        BindScanRecord(loaded);
        RefreshHistoryList(selectId: loaded.Id);
        ShowToast($"{UiText.Pick("Tarama yüklendi", "Loaded scan")}: {ShellHelpers.FormatTimestamp(loaded.CreatedAt)}");
    }

    private void OnDeleteSelectedHistoryClick(object sender, RoutedEventArgs args)
    {
        if (HistoryGrid.SelectedItem is not ScanHistoryItemVm item)
        {
            ShowToast(UiText.Pick("Silmek için bir tarama seçin.", "Select a scan to delete."));
            return;
        }
        if (_store.Delete(item.Id))
        {
            RefreshHistoryList(selectId: _activeRecord?.Id);
            ShowToast(UiText.Pick("Tarama geçmişten silindi.", "Scan deleted from history."));
        }
        else
        {
            ShowToast(UiText.Pick("Tarama dosyası silinemedi.", "Could not delete scan file."));
        }
    }

    private void OnOpenStorageFolderClick(object sender, RoutedEventArgs args)
    {
        Directory.CreateDirectory(_store.StorageDirectory);
        if (!ShellHelpers.OpenInExplorer(_store.StorageDirectory))
            ShowToast(UiText.Pick("Depolama klasörü açılamadı.", "Could not open storage folder."));
    }

    private void OnExportJsonClick(object sender, RoutedEventArgs args)
    {
        if (_activeRecord is null) return;
        var dlg = new SaveFileDialog
        {
            Title = UiText.Pick("FOSHEPTIC Tarama Raporunu Dışa Aktar", "Export Fosheptic Scan Report"),
            Filter = "JSON (*.json)|*.json",
            DefaultExt = ".json",
            FileName = $"fosheptic-scan-{_activeRecord.Id}.json"
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            _store.ExportToFile(_activeRecord, dlg.FileName);
            ShowToast(UiText.Pick("Tarama JSON olarak dışa aktarıldı.", "Scan exported as JSON."));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("Dışa aktarma hatası", "Export error")}: {ex.Message}");
        }
    }

    private void OnImportJsonClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog
        {
            Title = UiText.Pick("FOSHEPTIC Tarama Raporu İçe Aktar", "Import Fosheptic Scan Report"),
            Filter = "JSON (*.json)|*.json",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            var imported = _store.ImportFromFile(dlg.FileName);
            BindScanRecord(imported);
            RefreshHistoryList(selectId: imported.Id);
            NavOverview.IsChecked = true;
            SwitchTab("overview");
            ShowToast(UiText.Pick("Tarama JSON başarıyla içe aktarıldı.", "Scan JSON imported."));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("İçe aktarma hatası", "Import error")}: {ex.Message}");
        }
    }

    // =========================================================================
    // FLOATING GLASS TOAST
    // =========================================================================

    private async void ShowToast(string text)
    {
        _toastCts?.Cancel();
        _toastCts?.Dispose();
        _toastCts = new CancellationTokenSource();
        var ct = _toastCts.Token;

        ToastText.Text = text;
        ToastBanner.Visibility = Visibility.Visible;
        await WindowAnimations.FadeAsync(ToastBanner, ToastBanner.Opacity, 1, 140);

        try
        {
            await Task.Delay(TimeSpan.FromMilliseconds(2400), ct);
            await WindowAnimations.FadeAsync(ToastBanner, 1, 0, 200);
            ToastBanner.Visibility = Visibility.Collapsed;
        }
        catch (OperationCanceledException)
        {
            // Superseded by newer toast
        }
    }
}
