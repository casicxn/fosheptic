using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;
using Fosheptic.Scanner.SystemTools;
using Microsoft.Win32;

namespace Fosheptic.Scanner.UI;

public partial class CommandDockWindow : Window
{
    private const int GwlExStyle = -20;
    private const int WsExToolWindow = 0x00000080;
    private const int WsExNoActivate = 0x08000000;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
    private static extern int GetWindowLong(nint hWnd, int nIndex);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)]
    private static extern int SetWindowLong(nint hWnd, int nIndex, int dwNewLong);

    private readonly DispatcherTimer _telemetryTimer;
    private readonly DispatcherTimer _edgeTimer;
    private readonly Action _onOpenMain;
    private readonly Action _onCleanRam;
    private readonly Action _onCleanCache;
    private readonly Func<string> _onToggleFanMode;
    private readonly Action _onQuickScan;
    private readonly Action _onToggleMiniHud;
    private readonly Action _onHideDock;
    private bool _sampling;
    private bool _liveSamplingActive;
    private DockEdge _currentDockEdge = DockEdge.Top;

    internal CommandDockWindow(
        Action onOpenMain,
        Action onCleanRam,
        Action onCleanCache,
        Func<string> onToggleFanMode,
        Action onQuickScan,
        Action onToggleMiniHud,
        Action onHideDock)
    {
        _onOpenMain = onOpenMain;
        _onCleanRam = onCleanRam;
        _onCleanCache = onCleanCache;
        _onToggleFanMode = onToggleFanMode;
        _onQuickScan = onQuickScan;
        _onToggleMiniHud = onToggleMiniHud;
        _onHideDock = onHideDock;

        InitializeComponent();

        _telemetryTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1000) };
        _telemetryTimer.Tick += async (_, _) => await RefreshTelemetryAsync();

        _edgeTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
        _edgeTimer.Tick += (_, _) => UpdateDockPlacementAndFullscreenGuard();

        Loaded += (_, _) =>
        {
            UpdateLanguage();
            UpdateDockPlacementAndFullscreenGuard();
        };
        SizeChanged += (_, _) => PositionAtCurrentEdge();
        SystemEvents.DisplaySettingsChanged += OnSystemDisplayChanged;
        SystemEvents.UserPreferenceChanged += OnSystemPreferenceChanged;

        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
            {
                if (!_liveSamplingActive)
                {
                    SystemHealthMonitor.StartLiveSampling();
                    _liveSamplingActive = true;
                }
                UpdateLanguage();
                UpdateDockPlacementAndFullscreenGuard();
                _telemetryTimer.Start();
                _edgeTimer.Start();
                _ = RefreshTelemetryAsync();
            }
            else
            {
                _telemetryTimer.Stop();
                _edgeTimer.Stop();
                if (_liveSamplingActive)
                {
                    SystemHealthMonitor.StopLiveSampling();
                    _liveSamplingActive = false;
                }
            }
        };

        Closed += (_, _) =>
        {
            _telemetryTimer.Stop();
            _edgeTimer.Stop();
            SystemEvents.DisplaySettingsChanged -= OnSystemDisplayChanged;
            SystemEvents.UserPreferenceChanged -= OnSystemPreferenceChanged;
            if (_liveSamplingActive)
            {
                SystemHealthMonitor.StopLiveSampling();
                _liveSamplingActive = false;
            }
        };
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == nint.Zero) return;
        var exStyle = GetWindowLong(hwnd, GwlExStyle);
        _ = SetWindowLong(hwnd, GwlExStyle, exStyle | WsExToolWindow | WsExNoActivate);
    }

    internal void UpdateLanguage()
    {
        BtnDockBrand.ToolTip = UiText.Pick("Fosheptic'i Aç", "Open Fosheptic");
        BtnDockRam.ToolTip = UiText.Pick("RAM'i Şimdi Temizle", "Clean RAM Now");
        BtnDockCache.ToolTip = UiText.Pick("Önbellekleri Temizle (Oyunlar korunur)", "Clean Caches (Games protected)");
        BtnDockFan.ToolTip = UiText.Pick("Fan Modunu Değiştir (Oto ↔ Özel Eğri)", "Switch Fan Mode (Auto ↔ Custom Curve)");
        BtnDockScan.ToolTip = UiText.Pick("Hızlı Güvenlik Taraması", "Quick Security Scan");
        BtnDockHud.ToolTip = UiText.Pick("Mini HUD Aç / Kapat", "Toggle Mini HUD");
        BtnDockClose.ToolTip = UiText.Pick("Masaüstü Çubuğunu Gizle", "Hide Desktop Dock");
    }

    internal void SetFanBadge(string label)
    {
        DockFanText.Text = label;
    }

    private void OnSystemDisplayChanged(object? sender, EventArgs e) =>
        Dispatcher.InvokeAsync(UpdateDockPlacementAndFullscreenGuard);

    private void OnSystemPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e) =>
        Dispatcher.InvokeAsync(UpdateDockPlacementAndFullscreenGuard);

    private void UpdateDockPlacementAndFullscreenGuard()
    {
        if (!IsVisible) return;

        var fullscreen = TaskbarEdgeDetector.IsFullscreenAppActive();
        Opacity = fullscreen ? 0.0 : 1.0;
        IsHitTestVisible = !fullscreen;

        var taskbarEdge = TaskbarEdgeDetector.DetectTaskbarEdge();
        var opposite = TaskbarEdgeDetector.ResolveOppositeDockEdge(taskbarEdge);
        if (opposite != _currentDockEdge)
        {
            _currentDockEdge = opposite;
            ApplyOrientation(opposite);
        }
        PositionAtCurrentEdge();
    }

    private void ApplyOrientation(DockEdge edge)
    {
        var vertical = edge is DockEdge.Left or DockEdge.Right;
        var orient = vertical ? Orientation.Vertical : Orientation.Horizontal;

        DockRootStack.Orientation = orient;
        DockMetricsStack.Orientation = orient;
        DockActionsStack.Orientation = orient;

        if (vertical)
        {
            DockSep1.Width = 36;
            DockSep1.Height = 1;
            DockSep1.Margin = new Thickness(0, 6, 0, 6);
            DockSep2.Width = 36;
            DockSep2.Height = 1;
            DockSep2.Margin = new Thickness(0, 6, 0, 6);
        }
        else
        {
            DockSep1.Width = 1;
            DockSep1.Height = 18;
            DockSep1.Margin = new Thickness(8, 0, 8, 0);
            DockSep2.Width = 1;
            DockSep2.Height = 18;
            DockSep2.Margin = new Thickness(8, 0, 8, 0);
        }
    }

    private void PositionAtCurrentEdge()
    {
        var workArea = SystemParameters.WorkArea;
        var w = ActualWidth > 0 ? ActualWidth : 540;
        var h = ActualHeight > 0 ? ActualHeight : 54;
        var pos = TaskbarEdgeDetector.ComputeDockPosition(_currentDockEdge, workArea, w, h, margin: 4.0);
        Left = pos.X;
        Top = pos.Y;
    }

    private async Task RefreshTelemetryAsync()
    {
        if (_sampling || !IsVisible) return;
        _sampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: false);
            DockCpuText.Text = $"{Math.Round(snap.CpuUsagePercent).ToString("0", CultureInfo.InvariantCulture)}%";
            DockRamText.Text = $"{Math.Round(snap.RamUsedPercent).ToString("0", CultureInfo.InvariantCulture)}%";
            DockGpuText.Text = snap.GpuTempC.HasValue
                ? $"{snap.GpuTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C"
                : snap.GpuUsagePercent.HasValue
                    ? $"{Math.Round(snap.GpuUsagePercent.Value).ToString("0", CultureInfo.InvariantCulture)}%"
                    : "—";
        }
        catch
        {
            // Keep dock resilient across transient sensor reads
        }
        finally
        {
            _sampling = false;
        }
    }

    private void OnDockOpenClick(object sender, RoutedEventArgs e) => _onOpenMain();
    private void OnDockCleanRamClick(object sender, RoutedEventArgs e) => _onCleanRam();
    private void OnDockCleanCacheClick(object sender, RoutedEventArgs e) => _onCleanCache();
    private void OnDockFanToggleClick(object sender, RoutedEventArgs e) => DockFanText.Text = _onToggleFanMode();
    private void OnDockQuickScanClick(object sender, RoutedEventArgs e) => _onQuickScan();
    private void OnDockToggleHudClick(object sender, RoutedEventArgs e) => _onToggleMiniHud();
    private void OnDockCloseClick(object sender, RoutedEventArgs e) => _onHideDock();
}
