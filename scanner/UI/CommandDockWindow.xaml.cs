using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media.Animation;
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
    private readonly Action<string> _onNavigateTab;
    private readonly Action _onCleanRam;
    private readonly Func<string> _onToggleFanMode;
    private readonly Action _onToggleMiniHud;
    private readonly Action _onHideDock;
    private bool _sampling;
    private bool _checkingEdge;
    private bool _liveSamplingActive;
    private bool _isFullscreenHidden;
    private DockEdge _currentDockEdge = DockEdge.Top;

    internal CommandDockWindow(
        Action<string> onNavigateTab,
        Action onCleanRam,
        Func<string> onToggleFanMode,
        Action onToggleMiniHud,
        Action onHideDock)
    {
        _onNavigateTab = onNavigateTab;
        _onCleanRam = onCleanRam;
        _onToggleFanMode = onToggleFanMode;
        _onToggleMiniHud = onToggleMiniHud;
        _onHideDock = onHideDock;

        InitializeComponent();

        _telemetryTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(1000)
        };
        _telemetryTimer.Tick += async (_, _) => await RefreshTelemetryAsync();

        _edgeTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(350)
        };
        _edgeTimer.Tick += async (_, _) => await UpdateDockPlacementAndFullscreenGuardAsync();

        Loaded += (_, _) =>
        {
            UpdateLanguage();
            PositionAtCurrentEdge();
            AnimateDockIn();
            _ = UpdateDockPlacementAndFullscreenGuardAsync();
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
                PositionAtCurrentEdge();
                AnimateDockIn();
                _telemetryTimer.Start();
                _edgeTimer.Start();
                _ = RefreshTelemetryAsync();
                _ = UpdateDockPlacementAndFullscreenGuardAsync();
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
        TxtTabOverview.Text = UiText.Pick("Ana Sayfa", "Home");
        TxtTabSecurity.Text = UiText.Pick("Güvenlik", "Security");
        TxtTabClean.Text = UiText.Pick("Temizlik", "Clean");
        TxtTabUpdates.Text = UiText.Pick("Güncelle", "Updates");
        TxtTabSystem.Text = UiText.Pick("Sistem", "System");
        TxtTabTheme.Text = UiText.Pick("Tema", "Theme");

        BtnDockRam.ToolTip = UiText.Pick("RAM'i Şimdi Temizle", "Clean RAM Now");
        BtnDockFan.ToolTip = UiText.Pick("Fan Modunu Değiştir (Oto ↔ Özel Eğri)", "Switch Fan Mode (Auto ↔ Custom Curve)");
        BtnDockHud.ToolTip = UiText.Pick("Mini HUD Aç / Kapat", "Toggle Mini HUD");
        BtnDockClose.ToolTip = UiText.Pick("Masaüstü Çubuğunu Gizle", "Hide Desktop Dock");
    }

    internal void SetFanBadge(string label)
    {
        DockFanText.Text = label;
    }

    private void OnSystemDisplayChanged(object? sender, EventArgs e) =>
        Dispatcher.InvokeAsync(() => _ = UpdateDockPlacementAndFullscreenGuardAsync());

    private void OnSystemPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e) =>
        Dispatcher.InvokeAsync(() => _ = UpdateDockPlacementAndFullscreenGuardAsync());

    private async Task UpdateDockPlacementAndFullscreenGuardAsync()
    {
        if (!IsVisible || _checkingEdge) return;
        _checkingEdge = true;
        try
        {
            var (fullscreen, opposite) = await Task.Run(() =>
            {
                var fs = TaskbarEdgeDetector.IsFullscreenAppActive();
                var edge = TaskbarEdgeDetector.DetectTaskbarEdge();
                return (fs, TaskbarEdgeDetector.ResolveOppositeDockEdge(edge));
            });

            if (!IsVisible) return;

            if (opposite != _currentDockEdge)
            {
                _currentDockEdge = opposite;
                ApplyOrientation(opposite);
                PositionAtCurrentEdge();
            }

            if (fullscreen != _isFullscreenHidden)
            {
                _isFullscreenHidden = fullscreen;
                if (fullscreen)
                    AnimateDockOut();
                else
                    AnimateDockIn();
            }
        }
        catch
        {
            // Keep dock responsive if shell state query fails transiently
        }
        finally
        {
            _checkingEdge = false;
        }
    }

    private void AnimateDockIn()
    {
        if (_isFullscreenHidden) return;
        IsHitTestVisible = true;
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        var fade = new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(150)) { EasingFunction = ease };
        DockOuterBorder.BeginAnimation(OpacityProperty, fade);

        var (startX, startY) = _currentDockEdge switch
        {
            DockEdge.Bottom => (0.0, 8.0),
            DockEdge.Left => (-8.0, 0.0),
            DockEdge.Right => (8.0, 0.0),
            _ => (0.0, -8.0)
        };
        DockSlideTransform.BeginAnimation(System.Windows.Media.TranslateTransform.XProperty,
            new DoubleAnimation(startX, 0.0, TimeSpan.FromMilliseconds(160)) { EasingFunction = ease });
        DockSlideTransform.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty,
            new DoubleAnimation(startY, 0.0, TimeSpan.FromMilliseconds(160)) { EasingFunction = ease });
    }

    private void AnimateDockOut()
    {
        IsHitTestVisible = false;
        var fade = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(110));
        DockOuterBorder.BeginAnimation(OpacityProperty, fade);
    }

    private void ApplyOrientation(DockEdge edge)
    {
        var vertical = edge is DockEdge.Left or DockEdge.Right;
        var orient = vertical ? Orientation.Vertical : Orientation.Horizontal;

        DockRootStack.Orientation = orient;
        DockTabsStack.Orientation = orient;
        DockMetricsStack.Orientation = orient;
        DockActionsStack.Orientation = orient;

        if (vertical)
        {
            DockSep1.Width = 44;
            DockSep1.Height = 1;
            DockSep1.Margin = new Thickness(0, 5, 0, 5);
            DockSep2.Width = 44;
            DockSep2.Height = 1;
            DockSep2.Margin = new Thickness(0, 5, 0, 5);
        }
        else
        {
            DockSep1.Width = 1;
            DockSep1.Height = 16;
            DockSep1.Margin = new Thickness(6, 0, 6, 0);
            DockSep2.Width = 1;
            DockSep2.Height = 16;
            DockSep2.Margin = new Thickness(6, 0, 6, 0);
        }
    }

    private void PositionAtCurrentEdge()
    {
        var workArea = SystemParameters.WorkArea;
        var w = ActualWidth > 0 ? ActualWidth : 680;
        var h = ActualHeight > 0 ? ActualHeight : 42;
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

    private void OnDockTabClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string tabTag })
            _onNavigateTab(tabTag);
    }

    private void OnDockCleanRamClick(object sender, RoutedEventArgs e) => _onCleanRam();
    private void OnDockFanToggleClick(object sender, RoutedEventArgs e) => DockFanText.Text = _onToggleFanMode();
    private void OnDockToggleHudClick(object sender, RoutedEventArgs e) => _onToggleMiniHud();
    private void OnDockCloseClick(object sender, RoutedEventArgs e) => _onHideDock();
}
