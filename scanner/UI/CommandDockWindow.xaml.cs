using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Fosheptic.Scanner.SystemTools;
using Microsoft.Win32;

namespace Fosheptic.Scanner.UI;

internal sealed record CommandDockCallbacks(
    Action<string> OpenFullSection,
    Func<Task<string>> CleanRamAsync,
    Func<Task<string>> CleanCacheAsync,
    Func<bool> GetProtectGameCaches,
    Action<bool> SetProtectGameCaches,
    Action StartQuickScan,
    Action OpenWindowsUpdate,
    Func<string> SetFanAuto,
    Func<string> SetFanCurve,
    Func<int, string> SetFanManual,
    Func<string> GetFanModeLabel,
    Action ToggleMiniHud,
    Action<CustomThemeConfig> ApplyThemePreset,
    Action<string> ApplyAccentColor,
    Action HideDock,
    Action? OpenAppUpdater = null);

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

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)]
    private static extern int SetWindowCompositionAttribute(nint hwnd, ref WindowCompositionAttributeData data);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int dwAttribute, ref int pvAttribute, int cbAttribute);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out NativePoint lpPoint);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AccentPolicy
    {
        public int AccentState;
        public int AccentFlags;
        public uint GradientColor;
        public int AnimationId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowCompositionAttributeData
    {
        public int Attribute;
        public nint Data;
        public int SizeOfData;
    }

    private static readonly string[] QuickAccentSwatches =
    [
        "#F4F4F5", "#10B981", "#3B82F6", "#38BDF8", "#8B5CF6",
        "#A855F7", "#EC4899", "#EF4444", "#F59E0B", "#22C55E"
    ];

    private readonly DispatcherTimer _telemetryTimer;
    private readonly DispatcherTimer _edgeTimer;
    private readonly DispatcherTimer _hoverTimer;
    private readonly CommandDockCallbacks _cb;
    private bool _sampling;
    private bool _checkingEdge;
    private bool _liveSamplingActive;
    private bool _isFullscreenHidden;
    private bool _isRevealed;
    private bool _suppressFlyoutEvents;
    private string? _activeFlyoutTab;
    private string? _pendingUpdateVersion;
    private long _lastFlyoutOpenedTicks;
    private long _lastHoverActiveTicks;
    private DockEdge _currentDockEdge = DockEdge.Top;

    internal CommandDockWindow(CommandDockCallbacks callbacks)
    {
        _cb = callbacks;

        InitializeComponent();
        BuildThemeFlyoutControls();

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

        _hoverTimer = new DispatcherTimer(DispatcherPriority.Input)
        {
            Interval = TimeSpan.FromMilliseconds(60)
        };
        _hoverTimer.Tick += (_, _) => OnHoverTimerTick();

        Loaded += (_, _) =>
        {
            UpdateLanguage();
            ApplyOrientation(_currentDockEdge);
            PositionAtCurrentEdge();
            TuckDock(immediate: true);
            _hoverTimer.Start();
            _ = UpdateDockPlacementAndFullscreenGuardAsync();
        };
        SizeChanged += (_, _) => PositionAtCurrentEdge();
        Deactivated += (_, _) =>
        {
            if (_activeFlyoutTab is not null && Environment.TickCount64 - _lastFlyoutOpenedTicks >= 500)
                CloseFlyout();
        };
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape && _activeFlyoutTab is not null)
            {
                e.Handled = true;
                CloseFlyout();
            }
        };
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
                if (_activeFlyoutTab is null)
                    TuckDock(immediate: true);
                else
                    RevealDock();
                _telemetryTimer.Start();
                _edgeTimer.Start();
                _hoverTimer.Start();
                _ = RefreshTelemetryAsync();
                _ = UpdateDockPlacementAndFullscreenGuardAsync();
            }
            else
            {
                CloseFlyoutImmediate();
                _telemetryTimer.Stop();
                _edgeTimer.Stop();
                _hoverTimer.Stop();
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
            _hoverTimer.Stop();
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
        SetNoActivateMode(noActivate: true);
        EnableBlurBehind();
    }

    private void EnableBlurBehind()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == nint.Zero) return;

        try
        {
            int cornerPref = 2; // DWMWCP_ROUND
            _ = DwmSetWindowAttribute(hwnd, 33, ref cornerPref, sizeof(int));
        }
        catch { }

        var accent = new AccentPolicy
        {
            AccentState = 4, // ACCENT_ENABLE_ACRYLICBLURBEHIND
            AccentFlags = 2,
            GradientColor = 0x26101014
        };
        var size = Marshal.SizeOf<AccentPolicy>();
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(accent, ptr, false);
            var data = new WindowCompositionAttributeData
            {
                Attribute = 19, // WCA_ACCENT_POLICY
                SizeOfData = size,
                Data = ptr
            };
            if (SetWindowCompositionAttribute(hwnd, ref data) == 0)
            {
                accent.AccentState = 3; // ACCENT_ENABLE_BLURBEHIND fallback
                Marshal.StructureToPtr(accent, ptr, false);
                _ = SetWindowCompositionAttribute(hwnd, ref data);
            }
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private void SetNoActivateMode(bool noActivate)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == nint.Zero) return;
        var exStyle = GetWindowLong(hwnd, GwlExStyle) | WsExToolWindow;
        exStyle = noActivate ? (exStyle | WsExNoActivate) : (exStyle & ~WsExNoActivate);
        _ = SetWindowLong(hwnd, GwlExStyle, exStyle);
    }

    internal void UpdateLanguage()
    {
        TxtTabOverview.Text = UiText.Pick("Ana Sayfa", "Home");
        TxtTabSecurity.Text = UiText.Pick("Güvenlik", "Security");
        TxtTabClean.Text = UiText.Pick("Temizlik", "Clean");
        TxtTabUpdates.Text = _pendingUpdateVersion is not null
            ? UiText.Pick("Yeni Güncelleme", "New Update")
            : UiText.Pick("Güncelle", "Updates");
        TxtTabSystem.Text = UiText.Pick("Sistem", "System");
        TxtTabTheme.Text = UiText.Pick("Tema", "Theme");
        if (_pendingUpdateVersion is not null)
            TxtFlyoutInstallUpdate.Text = UiText.Pick(
                $"Yeni Güncelleme: {_pendingUpdateVersion} — İndir & Kur",
                $"New Update: {_pendingUpdateVersion} — Download & Install");

        TxtFlyoutOpenFull.Text = UiText.Pick("Tam Pencere ↗", "Full Window ↗");
        TxtFlyoutCleanRam.Text = UiText.Pick("RAM'i Şimdi Temizle", "Clean RAM Now");
        TxtFlyoutCleanCache.Text = UiText.Pick("Önbellekleri Temizle", "Clean Caches");
        TxtFlyoutQuickScan.Text = UiText.Pick("Hızlı Güvenlik Taraması", "Quick Security Scan");
        TxtFlyoutSecScan.Text = UiText.Pick("Hızlı Taramayı Başlat", "Start Quick Scan");
        TxtFlyoutSecFull.Text = UiText.Pick("Bulguları & Araçları Gör", "Open Findings & Tools");
        ChkDockProtectGames.Content = UiText.Pick("Oyun & Shader Önbelleklerini Koru", "Protect Game & Shader Caches");
        TxtFlyoutCleanNow.Text = UiText.Pick("Önbellekleri Şimdi Temizle", "Clean Caches Now");
        TxtFlyoutTrimRam.Text = UiText.Pick("RAM'i Boşalt", "Trim RAM");
        FlyoutUpdatesDesc.Text = UiText.Pick(
            "Windows Update, ekran kartı sürücüleri ve kurulu uygulamaları tek yerden kontrol edin.",
            "Check Windows Update, GPU drivers, and installed apps from one place.");
        TxtFlyoutWinUpdate.Text = UiText.Pick("Windows Update'i Aç", "Open Windows Update");
        TxtFlyoutScanDrivers.Text = UiText.Pick("Sürücü & Winget Taramasını Aç", "Open Driver & Winget Scan");
        TxtFlyoutFanHeader.Text = UiText.Pick("GPU Fan Kontrolü", "GPU Fan Control");
        TxtDockApplyFan.Text = UiText.Pick("Uygula", "Apply");
        TxtDockFanAuto.Text = UiText.Pick("Otomatik (VBIOS)", "Auto (VBIOS)");
        TxtDockFanCurve.Text = UiText.Pick("Özel Eğri", "Custom Curve");
        TxtDockHudToggle.Text = UiText.Pick("Mini HUD Aç/Kapa", "Toggle Mini HUD");
        ChkDockAutoStart.Content = UiText.Pick("Windows ile otomatik başlat (Task Scheduler)", "Start with Windows (Task Scheduler)");
        TxtFlyoutPresetsLabel.Text = UiText.Pick("Hazır Temalar", "Theme Presets");
        TxtFlyoutSwatchesLabel.Text = UiText.Pick("Hızlı Vurgu Rengi", "Quick Accent Color");

        BtnDockRam.ToolTip = UiText.Pick("RAM'i Şimdi Temizle", "Clean RAM Now");
        BtnDockFan.ToolTip = UiText.Pick("Fan Modunu Değiştir (Oto ↔ Özel Eğri)", "Switch Fan Mode (Auto ↔ Custom Curve)");
        BtnDockHud.ToolTip = UiText.Pick("Mini HUD Aç / Kapat", "Toggle Mini HUD");
        BtnDockClose.ToolTip = UiText.Pick("Masaüstü Çubuğunu Gizle", "Hide Desktop Dock");
    }

    internal void SetFanBadge(string label)
    {
        DockFanText.Text = label;
        FlyoutFanValText.Text = label;
    }

    internal void SetUpdateAvailable(string? versionTag)
    {
        _pendingUpdateVersion = string.IsNullOrWhiteSpace(versionTag) ? null : versionTag.Trim();
        var hasUpdate = _pendingUpdateVersion is not null;
        ElpDockUpdateDot.Visibility = hasUpdate ? Visibility.Visible : Visibility.Collapsed;
        TxtTabUpdates.Text = hasUpdate
            ? UiText.Pick("Yeni Güncelleme", "New Update")
            : UiText.Pick("Güncelle", "Updates");
        BtnFlyoutInstallUpdate.Visibility = hasUpdate ? Visibility.Visible : Visibility.Collapsed;
        if (hasUpdate)
        {
            TxtFlyoutInstallUpdate.Text = UiText.Pick(
                $"Yeni Güncelleme: {_pendingUpdateVersion} — İndir & Kur",
                $"New Update: {_pendingUpdateVersion} — Download & Install");
        }
    }

    private void BuildThemeFlyoutControls()
    {
        DockThemePresetsPanel.Children.Clear();
        foreach (var preset in CustomThemeService.GetPresets())
        {
            var p = preset;
            var row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(new System.Windows.Shapes.Ellipse
            {
                Width = 9,
                Height = 9,
                Fill = new SolidColorBrush(CustomThemeService.ParseOrDefault(p.AccentHex, Colors.White)),
                Margin = new Thickness(0, 0, 6, 0)
            });
            row.Children.Add(new TextBlock { Text = p.Name, FontSize = 10.5 });

            var btn = new Button
            {
                Content = row,
                Style = (Style)FindResource("DockActionButton"),
                Margin = new Thickness(0, 0, 5, 5),
                Padding = new Thickness(8, 4, 8, 4)
            };
            btn.Click += (_, _) => _cb.ApplyThemePreset(p);
            DockThemePresetsPanel.Children.Add(btn);
        }

        DockThemeSwatchesPanel.Children.Clear();
        foreach (var hex in QuickAccentSwatches)
        {
            var colorHex = hex;
            var btn = new Button
            {
                Width = 24,
                Height = 24,
                Margin = new Thickness(0, 0, 5, 4),
                Padding = new Thickness(0),
                Cursor = Cursors.Hand,
                Focusable = false,
                Background = new SolidColorBrush(CustomThemeService.ParseOrDefault(colorHex, Colors.White)),
                BorderBrush = new SolidColorBrush(Color.FromArgb(0x60, 0xFF, 0xFF, 0xFF)),
                BorderThickness = new Thickness(1),
                ToolTip = colorHex
            };
            btn.Click += (_, _) => _cb.ApplyAccentColor(colorHex);
            DockThemeSwatchesPanel.Children.Add(btn);
        }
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
                if (!_isRevealed && _activeFlyoutTab is null)
                    TuckDock(immediate: true);
            }

            var effectiveFullscreen = fullscreen && _activeFlyoutTab is null;
            if (effectiveFullscreen != _isFullscreenHidden)
            {
                _isFullscreenHidden = effectiveFullscreen;
                if (effectiveFullscreen)
                {
                    CloseFlyoutImmediate();
                    AnimateDockOut();
                }
                else
                {
                    IsHitTestVisible = true;
                    if (_isRevealed)
                        RevealDock();
                    else
                        TuckDock(immediate: true);
                }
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

    private void RevealDock()
    {
        if (_isFullscreenHidden) return;
        _isRevealed = true;
        IsHitTestVisible = true;
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        DockOuterBorder.BeginAnimation(OpacityProperty,
            new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease });
        DockSlideTransform.BeginAnimation(TranslateTransform.XProperty,
            new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease });
        DockSlideTransform.BeginAnimation(TranslateTransform.YProperty,
            new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease });
    }

    private void TuckDock(bool immediate = false)
    {
        if (_activeFlyoutTab is not null) return;
        _isRevealed = false;
        IsHitTestVisible = true;

        var barW = DockOuterBorder.ActualWidth > 0 ? DockOuterBorder.ActualWidth : 680;
        var barH = DockOuterBorder.ActualHeight > 0 ? DockOuterBorder.ActualHeight : 44;
        var (tx, ty) = _currentDockEdge switch
        {
            DockEdge.Bottom => (0.0, Math.Max(0.0, barH - 5.0)),
            DockEdge.Left => (-Math.Max(0.0, barW - 5.0), 0.0),
            DockEdge.Right => (Math.Max(0.0, barW - 5.0), 0.0),
            _ => (0.0, -Math.Max(0.0, barH - 5.0))
        };

        if (immediate)
        {
            DockOuterBorder.BeginAnimation(OpacityProperty, null);
            DockSlideTransform.BeginAnimation(TranslateTransform.XProperty, null);
            DockSlideTransform.BeginAnimation(TranslateTransform.YProperty, null);
            DockOuterBorder.Opacity = 0.72;
            DockSlideTransform.X = tx;
            DockSlideTransform.Y = ty;
            return;
        }

        var ease = new CubicEase { EasingMode = EasingMode.EaseInOut };
        DockOuterBorder.BeginAnimation(OpacityProperty,
            new DoubleAnimation(0.72, TimeSpan.FromMilliseconds(200)) { EasingFunction = ease });
        DockSlideTransform.BeginAnimation(TranslateTransform.XProperty,
            new DoubleAnimation(tx, TimeSpan.FromMilliseconds(200)) { EasingFunction = ease });
        DockSlideTransform.BeginAnimation(TranslateTransform.YProperty,
            new DoubleAnimation(ty, TimeSpan.FromMilliseconds(200)) { EasingFunction = ease });
    }

    private void AnimateDockOut()
    {
        IsHitTestVisible = false;
        DockOuterBorder.BeginAnimation(OpacityProperty, new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(110)));
    }

    private void OnHoverTimerTick()
    {
        if (!IsVisible || _isFullscreenHidden) return;

        if (_activeFlyoutTab is not null)
        {
            _lastHoverActiveTicks = Environment.TickCount64;
            if (!_isRevealed) RevealDock();
            return;
        }

        if (!GetCursorPos(out var rawPt)) return;
        var matrix = PresentationSource.FromVisual(this)?.CompositionTarget?.TransformFromDevice ?? Matrix.Identity;
        var cursor = matrix.Transform(new Point(rawPt.X, rawPt.Y));

        var workArea = SystemParameters.WorkArea;
        var dockW = DockOuterBorder.ActualWidth > 0 ? DockOuterBorder.ActualWidth : 680;
        var dockH = DockOuterBorder.ActualHeight > 0 ? DockOuterBorder.ActualHeight : 44;
        var isHovered = false;

        switch (_currentDockEdge)
        {
            case DockEdge.Top:
                isHovered = (_isRevealed && cursor.X >= Left - 8 && cursor.X <= Left + dockW + 8 && cursor.Y >= Top && cursor.Y <= Top + dockH + 8)
                         || (cursor.Y <= workArea.Top + 6 && cursor.X >= Left - 24 && cursor.X <= Left + dockW + 24);
                break;
            case DockEdge.Bottom:
                isHovered = (_isRevealed && cursor.X >= Left - 8 && cursor.X <= Left + dockW + 8 && cursor.Y >= Top - 8 && cursor.Y <= Top + dockH)
                         || (cursor.Y >= workArea.Bottom - 6 && cursor.X >= Left - 24 && cursor.X <= Left + dockW + 24);
                break;
            case DockEdge.Left:
                isHovered = (_isRevealed && cursor.Y >= Top - 8 && cursor.Y <= Top + dockH + 8 && cursor.X >= Left && cursor.X <= Left + dockW + 8)
                         || (cursor.X <= workArea.Left + 6 && cursor.Y >= Top - 24 && cursor.Y <= Top + dockH + 24);
                break;
            case DockEdge.Right:
                isHovered = (_isRevealed && cursor.Y >= Top - 8 && cursor.Y <= Top + dockH + 8 && cursor.X >= Left - 8 && cursor.X <= Left + dockW)
                         || (cursor.X >= workArea.Right - 6 && cursor.Y >= Top - 24 && cursor.Y <= Top + dockH + 24);
                break;
        }

        if (isHovered)
        {
            _lastHoverActiveTicks = Environment.TickCount64;
            if (!_isRevealed) RevealDock();
        }
        else if (_isRevealed && Environment.TickCount64 - _lastHoverActiveTicks > 350)
        {
            TuckDock(immediate: false);
        }
    }

    private void ApplyOrientation(DockEdge edge)
    {
        var vertical = edge is DockEdge.Left or DockEdge.Right;
        var orient = vertical ? Orientation.Vertical : Orientation.Horizontal;

        DockRootStack.Orientation = orient;
        DockTabsStack.Orientation = orient;
        DockMetricsStack.Orientation = orient;
        DockActionsStack.Orientation = orient;

        DockOuterBorder.CornerRadius = edge switch
        {
            DockEdge.Bottom => new CornerRadius(12, 12, 0, 0),
            DockEdge.Left => new CornerRadius(0, 12, 12, 0),
            DockEdge.Right => new CornerRadius(12, 0, 0, 12),
            _ => new CornerRadius(0, 0, 12, 12)
        };
        DockOuterBorder.BorderThickness = edge switch
        {
            DockEdge.Bottom => new Thickness(1, 1, 1, 0),
            DockEdge.Left => new Thickness(0, 1, 1, 1),
            DockEdge.Right => new Thickness(1, 1, 0, 1),
            _ => new Thickness(1, 0, 1, 1)
        };

        DockFlyoutBorder.Margin = edge switch
        {
            DockEdge.Bottom => new Thickness(0, 0, 0, 4),
            DockEdge.Left => new Thickness(4, 0, 0, 0),
            DockEdge.Right => new Thickness(0, 0, 4, 0),
            _ => new Thickness(0, 4, 0, 0)
        };

        if (vertical)
        {
            DockPeekPill.Width = 3;
            DockPeekPill.Height = 44;
            DockPeekPill.HorizontalAlignment = edge == DockEdge.Left ? HorizontalAlignment.Right : HorizontalAlignment.Left;
            DockPeekPill.VerticalAlignment = VerticalAlignment.Center;
            DockPeekPill.Margin = edge == DockEdge.Left ? new Thickness(0, 0, -3, 0) : new Thickness(-3, 0, 0, 0);
            DockRootStack.Margin = edge == DockEdge.Left ? new Thickness(0, 0, 4, 0) : new Thickness(4, 0, 0, 0);
        }
        else
        {
            DockPeekPill.Width = 44;
            DockPeekPill.Height = 3;
            DockPeekPill.HorizontalAlignment = HorizontalAlignment.Center;
            DockPeekPill.VerticalAlignment = edge == DockEdge.Bottom ? VerticalAlignment.Top : VerticalAlignment.Bottom;
            DockPeekPill.Margin = edge == DockEdge.Bottom ? new Thickness(0, -3, 0, 0) : new Thickness(0, 0, 0, -3);
            DockRootStack.Margin = edge == DockEdge.Bottom ? new Thickness(0, 4, 0, 0) : new Thickness(0, 0, 0, 4);
        }

        // Place flyout inward away from the docked edge.
        DockShellStack.Children.Clear();
        if (edge is DockEdge.Bottom or DockEdge.Right)
        {
            DockShellStack.Orientation = edge == DockEdge.Bottom ? Orientation.Vertical : Orientation.Horizontal;
            DockShellStack.Children.Add(DockFlyoutBorder);
            DockShellStack.Children.Add(DockOuterBorder);
        }
        else
        {
            DockShellStack.Orientation = edge == DockEdge.Left ? Orientation.Horizontal : Orientation.Vertical;
            DockShellStack.Children.Add(DockOuterBorder);
            DockShellStack.Children.Add(DockFlyoutBorder);
        }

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
        var h = ActualHeight > 0 ? ActualHeight : 44;
        var pos = TaskbarEdgeDetector.ComputeDockPosition(_currentDockEdge, workArea, w, h, margin: 0.0);
        Left = pos.X;
        Top = pos.Y;
    }

    private void OpenFlyoutForTab(string tabTag)
    {
        if (string.Equals(_activeFlyoutTab, tabTag, StringComparison.Ordinal))
        {
            CloseFlyout();
            return;
        }

        _activeFlyoutTab = tabTag;
        _lastFlyoutOpenedTicks = Environment.TickCount64;
        HighlightActiveTab(tabTag);

        FlyoutOverviewPanel.Visibility = tabTag == "overview" ? Visibility.Visible : Visibility.Collapsed;
        FlyoutSecurityPanel.Visibility = tabTag == "sechub" ? Visibility.Visible : Visibility.Collapsed;
        FlyoutCleanPanel.Visibility = tabTag == "cleanhub" ? Visibility.Visible : Visibility.Collapsed;
        FlyoutUpdatesPanel.Visibility = tabTag == "updateshub" ? Visibility.Visible : Visibility.Collapsed;
        FlyoutSystemPanel.Visibility = tabTag == "syshub" ? Visibility.Visible : Visibility.Collapsed;
        FlyoutThemePanel.Visibility = tabTag == "themestudio" ? Visibility.Visible : Visibility.Collapsed;

        FlyoutTitleText.Text = tabTag switch
        {
            "overview" => UiText.Pick("Ana Sayfa · Canlı Özet", "Home · Live Overview"),
            "sechub" => UiText.Pick("Güvenlik Durumu", "Security Posture"),
            "cleanhub" => UiText.Pick("Temizlik & Bellek", "Clean & Memory"),
            "updateshub" => UiText.Pick("Güncellemeler", "Updates"),
            "syshub" => UiText.Pick("Sistem & GPU Fan Kontrolü", "System & GPU Fan Control"),
            "themestudio" => UiText.Pick("Hızlı Tema Stüdyosu", "Quick Theme Studio"),
            _ => "Fosheptic"
        };

        SyncFlyoutState(tabTag);

        SetNoActivateMode(noActivate: false);
        DockFlyoutBorder.Visibility = Visibility.Visible;
        PositionAtCurrentEdge();
        Activate();

        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        DockFlyoutBorder.BeginAnimation(OpacityProperty,
            new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(140)) { EasingFunction = ease });
        FlyoutSlideTransform.BeginAnimation(TranslateTransform.YProperty,
            new DoubleAnimation(_currentDockEdge == DockEdge.Bottom ? 6.0 : -6.0, 0.0, TimeSpan.FromMilliseconds(150)) { EasingFunction = ease });

        _ = RefreshTelemetryAsync();
    }

    private void CloseFlyout()
    {
        if (_activeFlyoutTab is null) return;
        _activeFlyoutTab = null;
        HighlightActiveTab(null);
        SetNoActivateMode(noActivate: true);
        DockFlyoutBorder.BeginAnimation(OpacityProperty, null);
        DockFlyoutBorder.Visibility = Visibility.Collapsed;
        DockFlyoutBorder.Opacity = 0;
        PositionAtCurrentEdge();
    }

    private void CloseFlyoutImmediate()
    {
        _activeFlyoutTab = null;
        HighlightActiveTab(null);
        DockFlyoutBorder.Visibility = Visibility.Collapsed;
        DockFlyoutBorder.Opacity = 0;
    }

    private void HighlightActiveTab(string? activeTag)
    {
        Button[] buttons = [BtnTabOverview, BtnTabSecurity, BtnTabClean, BtnTabUpdates, BtnTabSystem, BtnTabTheme];
        foreach (var b in buttons)
        {
            var isMatch = activeTag is not null && string.Equals(b.Tag as string, activeTag, StringComparison.Ordinal);
            b.Background = isMatch
                ? new SolidColorBrush(Color.FromArgb(0x30, 0xFF, 0xFF, 0xFF))
                : Brushes.Transparent;
            b.BorderBrush = isMatch
                ? (Brush)FindResource("FrostedElementBorder")
                : Brushes.Transparent;
        }
    }

    private void SyncFlyoutState(string tabTag)
    {
        _suppressFlyoutEvents = true;
        try
        {
            if (tabTag == "cleanhub")
            {
                ChkDockProtectGames.IsChecked = _cb.GetProtectGameCaches();
            }
            else if (tabTag == "syshub")
            {
                ChkDockAutoStart.IsChecked = WindowsAutoStartService.IsEnabled();
                var label = _cb.GetFanModeLabel();
                FlyoutFanValText.Text = label;
                DockFanText.Text = label;
            }
        }
        finally
        {
            _suppressFlyoutEvents = false;
        }
    }

    private async Task RefreshTelemetryAsync()
    {
        if (_sampling || !IsVisible) return;
        _sampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: false);
            var cpuStr = $"{Math.Round(snap.CpuUsagePercent).ToString("0", CultureInfo.InvariantCulture)}%";
            var ramStr = $"{Math.Round(snap.RamUsedPercent).ToString("0", CultureInfo.InvariantCulture)}%";
            var gpuStr = snap.GpuTempC.HasValue
                ? $"{snap.GpuTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C"
                : snap.GpuUsagePercent.HasValue
                    ? $"{Math.Round(snap.GpuUsagePercent.Value).ToString("0", CultureInfo.InvariantCulture)}%"
                    : "—";

            DockCpuText.Text = cpuStr;
            DockRamText.Text = ramStr;
            DockGpuText.Text = gpuStr;

            if (_activeFlyoutTab == "overview")
            {
                FlyoutCpuVal.Text = cpuStr;
                FlyoutCpuSub.Text = snap.CpuFrequencyGhz.HasValue
                    ? $"{snap.CpuFrequencyGhz.Value.ToString("0.00", CultureInfo.InvariantCulture)} GHz"
                    : $"{snap.LogicalCores}C";
                FlyoutRamVal.Text = ramStr;
                FlyoutRamSub.Text = $"{snap.RamUsedGb.ToString("0.0", CultureInfo.InvariantCulture)} / {snap.RamTotalGb.ToString("0.0", CultureInfo.InvariantCulture)} GB";
                FlyoutGpuVal.Text = gpuStr;
                FlyoutGpuSub.Text = snap.GpuUsagePercent.HasValue
                    ? $"{Math.Round(snap.GpuUsagePercent.Value).ToString("0", CultureInfo.InvariantCulture)}% {(snap.GpuFanPercent.HasValue ? $"· F{snap.GpuFanPercent.Value}%" : string.Empty)}"
                    : "—";
                FlyoutDiskVal.Text = snap.DiskActivePercent.HasValue
                    ? $"{Math.Round(snap.DiskActivePercent.Value).ToString("0", CultureInfo.InvariantCulture)}%"
                    : "0%";
                FlyoutDiskSub.Text = $"R {(snap.DiskReadMBps ?? 0).ToString("0.0", CultureInfo.InvariantCulture)} MB/s";
            }
            else if (_activeFlyoutTab == "sechub")
            {
                FlyoutSecBootVal.Text = FormatBoolStatus(snap.Security.SecureBootEnabled);
                FlyoutTpmVal.Text = snap.Security.TpmPresent == true
                    ? (snap.Security.TpmVersion ?? UiText.Pick("Aktif", "Active"))
                    : UiText.Pick("Yok", "Missing");
                FlyoutHvciVal.Text = FormatBoolStatus(snap.Security.HvciEnabled);
                FlyoutDefenderVal.Text = FormatBoolStatus(snap.Security.DefenderRealTimeEnabled);
            }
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

    private static string FormatBoolStatus(bool? value) => value switch
    {
        true => UiText.Pick("Açık", "On"),
        false => UiText.Pick("Kapalı", "Off"),
        null => "—"
    };

    private void OnDockTabClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        Topmost = true;
        if (sender is FrameworkElement { Tag: string tabTag })
            OpenFlyoutForTab(tabTag);
    }

    private void OnFlyoutOpenFullClick(object sender, RoutedEventArgs e)
    {
        var tab = _activeFlyoutTab ?? "overview";
        CloseFlyout();
        _cb.OpenFullSection(tab);
    }

    private void OnFlyoutCloseClick(object sender, RoutedEventArgs e) => CloseFlyout();

    private async void OnDockCleanRamClick(object sender, RoutedEventArgs e)
    {
        var msg = await _cb.CleanRamAsync();
        if (_activeFlyoutTab == "cleanhub")
            FlyoutCleanStatusText.Text = msg;
    }

    private async void OnFlyoutCleanCacheClick(object sender, RoutedEventArgs e)
    {
        var msg = await _cb.CleanCacheAsync();
        if (_activeFlyoutTab == "cleanhub")
            FlyoutCleanStatusText.Text = msg;
    }

    private void OnFlyoutQuickScanClick(object sender, RoutedEventArgs e)
    {
        CloseFlyout();
        _cb.StartQuickScan();
    }

    private void OnFlyoutOpenWinUpdateClick(object sender, RoutedEventArgs e) => _cb.OpenWindowsUpdate();

    private void OnFlyoutOpenAppUpdaterClick(object sender, RoutedEventArgs e)
    {
        CloseFlyout();
        _cb.OpenAppUpdater?.Invoke();
    }

    private void OnDockProtectGamesChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressFlyoutEvents) return;
        _cb.SetProtectGameCaches(ChkDockProtectGames.IsChecked == true);
    }

    private void OnDockFanToggleClick(object sender, RoutedEventArgs e)
    {
        var next = _cb.GetFanModeLabel() == UiText.Pick("Eğri", "Curve")
            ? _cb.SetFanAuto()
            : _cb.SetFanCurve();
        SetFanBadge(next);
    }

    private void OnDockFanAutoClick(object sender, RoutedEventArgs e) => SetFanBadge(_cb.SetFanAuto());
    private void OnDockFanCurveClick(object sender, RoutedEventArgs e) => SetFanBadge(_cb.SetFanCurve());

    private void OnDockFanSliderChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (!IsLoaded) return;
        FlyoutFanValText.Text = $"{Math.Round(SliderDockFan.Value)}%";
    }

    private void OnDockApplyFanSliderClick(object sender, RoutedEventArgs e) =>
        SetFanBadge(_cb.SetFanManual((int)Math.Round(SliderDockFan.Value)));

    private void OnDockAutoStartChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressFlyoutEvents) return;
        var res = WindowsAutoStartService.SetEnabledDetailed(ChkDockAutoStart.IsChecked == true);
        if (!res.Success)
        {
            _suppressFlyoutEvents = true;
            ChkDockAutoStart.IsChecked = res.IsEnabled;
            _suppressFlyoutEvents = false;
        }
    }

    private void OnDockToggleHudClick(object sender, RoutedEventArgs e) => _cb.ToggleMiniHud();
    private void OnDockCloseClick(object sender, RoutedEventArgs e) => _cb.HideDock();
}
