using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Fosheptic.Scanner.SystemTools;
using Microsoft.Win32;

namespace Fosheptic.Scanner.UI;

internal sealed record CommandDockCallbacks(
    Action<string, Rect, DockEdge> ToggleAttachedSection,
    Action CleanRam,
    Func<string> ToggleFanMode,
    Action ToggleMiniHud,
    Action DisableDock);

public partial class CommandDockWindow : Window
{
    private const double ShoulderRadius = 18.0;
    private const double CornerRadius = 13.0;
    private const int GwlExStyle = -20;
    private const int WsExToolWindow = 0x00000080;
    private const int WsExNoActivate = 0x08000000;
    private const int Srccopy = 0x00CC0020;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
    private static extern int GetWindowLong(nint hWnd, int nIndex);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)]
    private static extern int SetWindowLong(nint hWnd, int nIndex, int dwNewLong);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out NativePoint lpPoint);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint GetDC(nint hWnd);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)]
    private static extern int ReleaseDC(nint hWnd, nint hDC);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern nint CreateCompatibleDC(nint hdc);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern nint CreateCompatibleBitmap(nint hdc, int cx, int cy);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern nint SelectObject(nint hdc, nint h);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool BitBlt(nint hdc, int x, int y, int cx, int cy, nint hdcSrc, int x1, int y1, uint rop);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(nint ho);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteDC(nint hdc);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern int GetDIBits(nint hdc, nint hbm, uint start, uint cLines, [Out] byte[] lpvBits, ref BitmapInfo lpbmi, uint usage);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfo
    {
        public BitmapInfoHeader bmiHeader;
        public uint bmiColors;
    }

    private readonly DispatcherTimer _telemetryTimer;
    private readonly DispatcherTimer _edgeTimer;
    private readonly DispatcherTimer _hoverTimer;
    private readonly CommandDockCallbacks _cb;

    private bool _sampling;
    private bool _refreshPending;
    private bool _checkingEdge;
    private bool _liveSamplingActive;
    private bool _subscribedLiveSample;
    private bool _isFullscreenHidden;
    private bool _isRevealed;
    private bool _isRenderingHooked;
    private long _lastHoverActiveTicks;
    private long _lastFrameTicks;
    private double _currentSlideDip;
    private double _targetSlideDip;
    private double _measuredWidthDip = 760;
    private double _measuredHeightDip = 40;
    private string? _activeAttachedTab;
    private DockEdge _currentDockEdge = DockEdge.Top;

    internal bool IsDockEnabled { get; private set; }

    internal CommandDockWindow(CommandDockCallbacks callbacks)
    {
        _cb = callbacks;

        InitializeComponent();

        _telemetryTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(1000)
        };
        _telemetryTimer.Tick += async (_, _) => await RefreshTelemetryAsync();

        _edgeTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(450)
        };
        _edgeTimer.Tick += async (_, _) => await UpdateDockPlacementAndFullscreenGuardAsync();

        _hoverTimer = new DispatcherTimer(DispatcherPriority.Input)
        {
            Interval = TimeSpan.FromMilliseconds(32)
        };
        _hoverTimer.Tick += (_, _) => OnHoverTimerTick();

        SystemEvents.DisplaySettingsChanged += OnSystemDisplayChanged;
        SystemEvents.UserPreferenceChanged += OnSystemPreferenceChanged;

        Closed += (_, _) =>
        {
            StopRenderingAnimation();
            _hoverTimer.Stop();
            _telemetryTimer.Stop();
            _edgeTimer.Stop();
            SystemEvents.DisplaySettingsChanged -= OnSystemDisplayChanged;
            SystemEvents.UserPreferenceChanged -= OnSystemPreferenceChanged;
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
        };
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == nint.Zero) return;

        var exStyle = GetWindowLong(hwnd, GwlExStyle) | WsExToolWindow | WsExNoActivate;
        _ = SetWindowLong(hwnd, GwlExStyle, exStyle);
    }

    internal void SetDockEnabled(bool enabled)
    {
        IsDockEnabled = enabled;
        if (enabled)
        {
            _isRevealed = false;
            StopRenderingAnimation();
            Hide();
            UpdateLanguage();
            _edgeTimer.Start();
            _hoverTimer.Start();
            _ = UpdateDockPlacementAndFullscreenGuardAsync();
            _ = RefreshTelemetryAsync();
        }
        else
        {
            StopRenderingAnimation();
            _hoverTimer.Stop();
            _edgeTimer.Stop();
            _telemetryTimer.Stop();
            _isRevealed = false;
            _activeAttachedTab = null;
            HighlightActiveTab(null);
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
            Hide();
        }
    }

    internal void SetActiveAttachedTab(string? tabTag)
    {
        _activeAttachedTab = tabTag;
        HighlightActiveTab(tabTag);
        if (tabTag is not null)
        {
            _lastHoverActiveTicks = Environment.TickCount64;
            if (IsDockEnabled && !_isRevealed)
                RevealDock();
        }
    }

    internal void UpdateLanguage()
    {
        TxtTabOverview.Text = UiText.Pick("Ana Sayfa", "Home");
        TxtTabSecurity.Text = UiText.Pick("Güvenlik", "Security");
        TxtTabClean.Text = UiText.Pick("Temizlik", "Clean");
        TxtTabUpdates.Text = ElpDockUpdateDot.Visibility == Visibility.Visible
            ? UiText.Pick("Yeni Güncelleme", "New Update")
            : UiText.Pick("Güncelle", "Updates");
        TxtTabSystem.Text = UiText.Pick("Sistem", "System");
        TxtTabTheme.Text = UiText.Pick("Tema", "Theme");

        BtnDockRam.ToolTip = UiText.Pick("RAM'i Şimdi Temizle", "Clean RAM Now");
        BtnDockFan.ToolTip = UiText.Pick("Fan Modunu Değiştir (Oto ↔ Özel Eğri)", "Switch Fan Mode (Auto ↔ Custom Curve)");
        BtnDockHud.ToolTip = UiText.Pick("Mini HUD Aç / Kapat", "Toggle Mini HUD");
        BtnDockClose.ToolTip = UiText.Pick("Üst Çubuğu Kapat", "Turn Off Top Bar");
    }

    internal void SetUpdateAvailable(string? versionTag)
    {
        var hasUpdate = !string.IsNullOrWhiteSpace(versionTag);
        ElpDockUpdateDot.Visibility = hasUpdate ? Visibility.Visible : Visibility.Collapsed;
        TxtTabUpdates.Text = hasUpdate
            ? UiText.Pick("Yeni Güncelleme", "New Update")
            : UiText.Pick("Güncelle", "Updates");
        BtnTabUpdates.ToolTip = hasUpdate
            ? UiText.Pick($"Yeni güncelleme mevcut: {versionTag}", $"New update available: {versionTag}")
            : UiText.Pick("Güncellemeler", "Updates");
    }

    internal void SetFanBadge(string label) => DockFanText.Text = label;

    private void OnNotchContainerSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (e.NewSize.Width <= 1 || e.NewSize.Height <= 1) return;
        _measuredWidthDip = e.NewSize.Width;
        _measuredHeightDip = e.NewSize.Height;
        RebuildFusedNotchGeometries(_measuredWidthDip, _measuredHeightDip);
        PositionWindowFlush();
    }

    private void RebuildFusedNotchGeometries(double width, double height)
    {
        var s = Math.Min(ShoulderRadius, Math.Min(width * 0.15, height * 0.48));
        var r = Math.Min(CornerRadius, Math.Min((width - 2 * s) * 0.25, height - s - 2));
        if (r < 4) r = 4;

        var fillFig = new PathFigure { IsClosed = true };
        var strokeFig = new PathFigure { IsClosed = false };

        switch (_currentDockEdge)
        {
            case DockEdge.Bottom:
                fillFig.StartPoint = new Point(0, height);
                fillFig.Segments.Add(new ArcSegment(new Point(s, height - s), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(s, r), true));
                fillFig.Segments.Add(new ArcSegment(new Point(s + r, 0), new Size(r, r), 0, false, SweepDirection.Clockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width - s - r, 0), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width - s, r), new Size(r, r), 0, false, SweepDirection.Clockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width - s, height - s), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width, height), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                NotchTintPath.Fill = CreateBezelTintBrush(new Point(0, 1), new Point(0, 0));
                break;

            case DockEdge.Left:
                fillFig.StartPoint = new Point(0, 0);
                fillFig.Segments.Add(new ArcSegment(new Point(s, s), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width - r, s), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width, s + r), new Size(r, r), 0, false, SweepDirection.Clockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width, height - s - r), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width - r, height - s), new Size(r, r), 0, false, SweepDirection.Clockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(s, height - s), true));
                fillFig.Segments.Add(new ArcSegment(new Point(0, height), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                NotchTintPath.Fill = CreateBezelTintBrush(new Point(0, 0), new Point(1, 0));
                break;

            case DockEdge.Right:
                fillFig.StartPoint = new Point(width, 0);
                fillFig.Segments.Add(new ArcSegment(new Point(width - s, s), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(r, s), true));
                fillFig.Segments.Add(new ArcSegment(new Point(0, s + r), new Size(r, r), 0, false, SweepDirection.Counterclockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(0, height - s - r), true));
                fillFig.Segments.Add(new ArcSegment(new Point(r, height - s), new Size(r, r), 0, false, SweepDirection.Counterclockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width - s, height - s), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width, height), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                NotchTintPath.Fill = CreateBezelTintBrush(new Point(1, 0), new Point(0, 0));
                break;

            default: // Top — flares seamlessly out of the top monitor bezel
                fillFig.StartPoint = new Point(0, 0);
                fillFig.Segments.Add(new ArcSegment(new Point(s, s), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(s, height - r), true));
                fillFig.Segments.Add(new ArcSegment(new Point(s + r, height), new Size(r, r), 0, false, SweepDirection.Counterclockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width - s - r, height), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width - s, height - r), new Size(r, r), 0, false, SweepDirection.Counterclockwise, true));
                fillFig.Segments.Add(new LineSegment(new Point(width - s, s), true));
                fillFig.Segments.Add(new ArcSegment(new Point(width, 0), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                NotchTintPath.Fill = CreateBezelTintBrush(new Point(0, 0), new Point(0, 1));
                break;
        }

        strokeFig.IsClosed = false;
        var rIn = Math.Max(3.5, r - 0.5);
        switch (_currentDockEdge)
        {
            case DockEdge.Bottom:
                strokeFig.StartPoint = new Point(0.5, height);
                strokeFig.Segments.Add(new ArcSegment(new Point(s + 0.5, height - s), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(s + 0.5, r), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(s + r, 0.5), new Size(rIn, rIn), 0, false, SweepDirection.Clockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - s - r, 0.5), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width - s - 0.5, r), new Size(rIn, rIn), 0, false, SweepDirection.Clockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - s - 0.5, height - s), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width - 0.5, height), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                break;

            case DockEdge.Left:
                strokeFig.StartPoint = new Point(0, 0.5);
                strokeFig.Segments.Add(new ArcSegment(new Point(s, s + 0.5), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - r, s + 0.5), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width - 0.5, s + r), new Size(rIn, rIn), 0, false, SweepDirection.Clockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - 0.5, height - s - r), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width - r, height - s - 0.5), new Size(rIn, rIn), 0, false, SweepDirection.Clockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(s, height - s - 0.5), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(0, height - 0.5), new Size(s, s), 0, false, SweepDirection.Counterclockwise, true));
                break;

            case DockEdge.Right:
                strokeFig.StartPoint = new Point(width, 0.5);
                strokeFig.Segments.Add(new ArcSegment(new Point(width - s, s + 0.5), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(r, s + 0.5), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(0.5, s + r), new Size(rIn, rIn), 0, false, SweepDirection.Counterclockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(0.5, height - s - r), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(r, height - s - 0.5), new Size(rIn, rIn), 0, false, SweepDirection.Counterclockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - s, height - s - 0.5), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width, height - 0.5), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                break;

            default:
                strokeFig.StartPoint = new Point(0.5, 0);
                strokeFig.Segments.Add(new ArcSegment(new Point(s + 0.5, s), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(s + 0.5, height - r), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(s + r, height - 0.5), new Size(rIn, rIn), 0, false, SweepDirection.Counterclockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - s - r, height - 0.5), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width - s - 0.5, height - r), new Size(rIn, rIn), 0, false, SweepDirection.Counterclockwise, true));
                strokeFig.Segments.Add(new LineSegment(new Point(width - s - 0.5, s), true));
                strokeFig.Segments.Add(new ArcSegment(new Point(width - 0.5, 0), new Size(s, s), 0, false, SweepDirection.Clockwise, true));
                break;
        }

        var fillGeo = new PathGeometry([fillFig]);
        fillGeo.Freeze();
        NotchFillPath.Data = fillGeo;
        NotchTintPath.Data = fillGeo;

        var strokeGeo = new PathGeometry([strokeFig]);
        strokeGeo.Freeze();
        NotchStrokePath.Data = strokeGeo;
    }

    private static LinearGradientBrush CreateBezelTintBrush(Point start, Point end)
    {
        var b = new LinearGradientBrush
        {
            StartPoint = start,
            EndPoint = end,
            GradientStops =
            {
                new GradientStop(Color.FromArgb(0xCC, 0x02, 0x02, 0x03), 0.00),
                new GradientStop(Color.FromArgb(0x44, 0x0A, 0x0A, 0x0E), 0.22),
                new GradientStop(Color.FromArgb(0x28, 0x0A, 0x0A, 0x0E), 1.00)
            }
        };
        b.Freeze();
        return b;
    }

    private void CaptureBlurredBackdropIfHidden()
    {
        if (!OperatingSystem.IsWindows() || IsVisible) return;

        try
        {
            var pos = GetVisibleDockBoundsDip();
            var dpi = GetDpiScale();
            var pxX = (int)Math.Round(pos.Left * dpi);
            var pxY = (int)Math.Round(pos.Top * dpi);
            var pxW = Math.Max(8, (int)Math.Round(pos.Width * dpi));
            var pxH = Math.Max(8, (int)Math.Round(pos.Height * dpi));

            var screenDc = GetDC(nint.Zero);
            if (screenDc == nint.Zero) return;

            var memDc = CreateCompatibleDC(screenDc);
            if (memDc == nint.Zero)
            {
                _ = ReleaseDC(nint.Zero, screenDc);
                return;
            }

            var hBmp = CreateCompatibleBitmap(screenDc, pxW, pxH);
            if (hBmp == nint.Zero)
            {
                _ = DeleteDC(memDc);
                _ = ReleaseDC(nint.Zero, screenDc);
                return;
            }

            var old = SelectObject(memDc, hBmp);
            try
            {
                if (!BitBlt(memDc, 0, 0, pxW, pxH, screenDc, pxX, pxY, Srccopy))
                    return;

                var bmi = new BitmapInfo
                {
                    bmiHeader = new BitmapInfoHeader
                    {
                        biSize = (uint)Marshal.SizeOf<BitmapInfoHeader>(),
                        biWidth = pxW,
                        biHeight = -pxH, // top-down
                        biPlanes = 1,
                        biBitCount = 32,
                        biCompression = 0 // BI_RGB
                    }
                };

                var pixels = new byte[pxW * pxH * 4];
                if (GetDIBits(memDc, hBmp, 0, (uint)pxH, pixels, ref bmi, 0) == 0)
                    return;

                ApplyFastBoxBlur(pixels, pxW, pxH, radius: 14);

                var wb = new WriteableBitmap(pxW, pxH, 96.0 * dpi, 96.0 * dpi, PixelFormats.Bgra32, null);
                wb.WritePixels(new Int32Rect(0, 0, pxW, pxH), pixels, pxW * 4, 0);
                wb.Freeze();

                var brush = new ImageBrush(wb) { Stretch = Stretch.Fill };
                brush.Freeze();
                NotchFillPath.Fill = brush;
            }
            finally
            {
                _ = SelectObject(memDc, old);
                _ = DeleteObject(hBmp);
                _ = DeleteDC(memDc);
                _ = ReleaseDC(nint.Zero, screenDc);
            }
        }
        catch
        {
            // Fall back smoothly to gradient glass fill if GDI capture is unavailable
        }
    }

    private static void ApplyFastBoxBlur(byte[] bgra, int width, int height, int radius)
    {
        var temp = new byte[bgra.Length];
        var window = radius * 2 + 1;

        // Horizontal pass
        for (var y = 0; y < height; y++)
        {
            var row = y * width * 4;
            int sumB = 0, sumG = 0, sumR = 0;
            for (var k = -radius; k <= radius; k++)
            {
                var sx = Math.Clamp(k, 0, width - 1);
                var idx = row + sx * 4;
                sumB += bgra[idx];
                sumG += bgra[idx + 1];
                sumR += bgra[idx + 2];
            }

            for (var x = 0; x < width; x++)
            {
                var dst = row + x * 4;
                temp[dst] = (byte)(sumB / window);
                temp[dst + 1] = (byte)(sumG / window);
                temp[dst + 2] = (byte)(sumR / window);
                temp[dst + 3] = 255;

                var removeX = Math.Clamp(x - radius, 0, width - 1);
                var addX = Math.Clamp(x + radius + 1, 0, width - 1);
                var remIdx = row + removeX * 4;
                var addIdx = row + addX * 4;
                sumB += bgra[addIdx] - bgra[remIdx];
                sumG += bgra[addIdx + 1] - bgra[remIdx + 1];
                sumR += bgra[addIdx + 2] - bgra[remIdx + 2];
            }
        }

        // Vertical pass
        for (var x = 0; x < width; x++)
        {
            int sumB = 0, sumG = 0, sumR = 0;
            for (var k = -radius; k <= radius; k++)
            {
                var sy = Math.Clamp(k, 0, height - 1);
                var idx = (sy * width + x) * 4;
                sumB += temp[idx];
                sumG += temp[idx + 1];
                sumR += temp[idx + 2];
            }

            for (var y = 0; y < height; y++)
            {
                var dst = (y * width + x) * 4;
                bgra[dst] = (byte)(sumB / window);
                bgra[dst + 1] = (byte)(sumG / window);
                bgra[dst + 2] = (byte)(sumR / window);
                bgra[dst + 3] = 255;

                var removeY = Math.Clamp(y - radius, 0, height - 1);
                var addY = Math.Clamp(y + radius + 1, 0, height - 1);
                var remIdx = (removeY * width + x) * 4;
                var addIdx = (addY * width + x) * 4;
                sumB += temp[addIdx] - temp[remIdx];
                sumG += temp[addIdx + 1] - temp[remIdx + 1];
                sumR += temp[addIdx + 2] - temp[remIdx + 2];
            }
        }
    }

    private double GetDpiScale()
    {
        if (PresentationSource.FromVisual(this)?.CompositionTarget is { } t)
            return t.TransformToDevice.M11;
        return 1.0;
    }

    private void OnSystemDisplayChanged(object? sender, EventArgs e) =>
        Dispatcher.InvokeAsync(() => _ = UpdateDockPlacementAndFullscreenGuardAsync());

    private void OnSystemPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e) =>
        Dispatcher.InvokeAsync(() => _ = UpdateDockPlacementAndFullscreenGuardAsync());

    private async Task UpdateDockPlacementAndFullscreenGuardAsync()
    {
        if (!IsDockEnabled || _checkingEdge) return;
        _checkingEdge = true;
        try
        {
            var (fullscreen, opposite) = await Task.Run(() =>
            {
                var fs = TaskbarEdgeDetector.IsFullscreenAppActive();
                var edge = TaskbarEdgeDetector.DetectTaskbarEdge();
                return (fs, TaskbarEdgeDetector.ResolveOppositeDockEdge(edge));
            });

            if (!IsDockEnabled) return;

            if (opposite != _currentDockEdge)
            {
                _currentDockEdge = opposite;
                ApplyOrientation(opposite);
                RebuildFusedNotchGeometries(_measuredWidthDip, _measuredHeightDip);
                PositionWindowFlush();
            }

            var effectiveFullscreen = fullscreen && _activeAttachedTab is null;
            if (effectiveFullscreen != _isFullscreenHidden)
            {
                _isFullscreenHidden = effectiveFullscreen;
                if (effectiveFullscreen && IsVisible)
                    HideDockSmooth();
            }
        }
        catch
        {
            // Keep dock responsive across transient shell queries
        }
        finally
        {
            _checkingEdge = false;
        }
    }

    private double GetHiddenTransformDip() => _currentDockEdge switch
    {
        DockEdge.Bottom => _measuredHeightDip + 2.0,
        DockEdge.Left => -(_measuredWidthDip + 2.0),
        DockEdge.Right => _measuredWidthDip + 2.0,
        _ => -(_measuredHeightDip + 2.0)
    };

    private void RevealDock()
    {
        if (!IsDockEnabled || _isFullscreenHidden) return;
        var wasRevealed = _isRevealed;
        _isRevealed = true;

        PositionWindowFlush();

        if (!IsVisible)
        {
            CaptureBlurredBackdropIfHidden();
            _currentSlideDip = GetHiddenTransformDip();
            ApplySlideTransform(_currentSlideDip);
            Show();
        }
        else if (!wasRevealed && !_isRenderingHooked)
        {
            _currentSlideDip = GetHiddenTransformDip();
            ApplySlideTransform(_currentSlideDip);
        }

        IsHitTestVisible = true;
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
        _telemetryTimer.Start();
        _ = RefreshTelemetryAsync();

        _targetSlideDip = 0.0;
        StartRenderingAnimation();
    }

    private void HideDockSmooth()
    {
        if (_activeAttachedTab is not null) return;
        _isRevealed = false;
        IsHitTestVisible = false;
        _targetSlideDip = GetHiddenTransformDip();
        if (IsVisible)
            StartRenderingAnimation();
    }

    private void StartRenderingAnimation()
    {
        _lastFrameTicks = Stopwatch.GetTimestamp();
        if (_isRenderingHooked) return;
        CompositionTarget.Rendering += OnCompositionRendering;
        _isRenderingHooked = true;
    }

    private void StopRenderingAnimation()
    {
        if (!_isRenderingHooked) return;
        CompositionTarget.Rendering -= OnCompositionRendering;
        _isRenderingHooked = false;
    }

    private void OnCompositionRendering(object? sender, EventArgs e)
    {
        var now = Stopwatch.GetTimestamp();
        var dt = Math.Clamp((now - _lastFrameTicks) / (double)Stopwatch.Frequency, 0.001, 0.05);
        _lastFrameTicks = now;

        // Frame-rate-independent exponential ease at full monitor VSync (120/144/240 FPS)
        var factor = 1.0 - Math.Exp(-24.0 * dt);
        var next = _currentSlideDip + (_targetSlideDip - _currentSlideDip) * factor;

        if (Math.Abs(_targetSlideDip - next) < 0.35)
        {
            _currentSlideDip = _targetSlideDip;
            ApplySlideTransform(_currentSlideDip);
            StopRenderingAnimation();

            if (!_isRevealed && _activeAttachedTab is null)
            {
                Hide();
                _telemetryTimer.Stop();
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
            return;
        }

        _currentSlideDip = next;
        ApplySlideTransform(_currentSlideDip);
    }

    private void ApplySlideTransform(double offsetDip)
    {
        if (_currentDockEdge is DockEdge.Left or DockEdge.Right)
        {
            NotchSlideTransform.X = offsetDip;
            NotchSlideTransform.Y = 0;
        }
        else
        {
            NotchSlideTransform.X = 0;
            NotchSlideTransform.Y = offsetDip;
        }
    }

    private void PositionWindowFlush()
    {
        var bounds = GetVisibleDockBoundsDip();
        Left = bounds.Left;
        Top = bounds.Top;
    }

    private void OnHoverTimerTick()
    {
        if (!IsDockEnabled || _isFullscreenHidden) return;

        if (_activeAttachedTab is not null)
        {
            _lastHoverActiveTicks = Environment.TickCount64;
            if (!_isRevealed) RevealDock();
            return;
        }

        if (!GetCursorPos(out var rawPt)) return;
        var matrix = PresentationSource.FromVisual(this)?.CompositionTarget?.TransformFromDevice ?? Matrix.Identity;
        var cursor = matrix.Transform(new Point(rawPt.X, rawPt.Y));

        var bounds = GetVisibleDockBoundsDip();
        var screenW = SystemParameters.PrimaryScreenWidth;
        var screenH = SystemParameters.PrimaryScreenHeight;

        var isHovered = _currentDockEdge switch
        {
            DockEdge.Top => (_isRevealed && IsVisible && cursor.X >= bounds.Left - 10 && cursor.X <= bounds.Right + 10 && cursor.Y >= 0 && cursor.Y <= bounds.Bottom + 8)
                            || (cursor.Y <= 3.0 && cursor.X >= bounds.Left - 48 && cursor.X <= bounds.Right + 48),
            DockEdge.Bottom => (_isRevealed && IsVisible && cursor.X >= bounds.Left - 10 && cursor.X <= bounds.Right + 10 && cursor.Y >= bounds.Top - 8 && cursor.Y <= screenH)
                               || (cursor.Y >= screenH - 3.0 && cursor.X >= bounds.Left - 48 && cursor.X <= bounds.Right + 48),
            DockEdge.Left => (_isRevealed && IsVisible && cursor.Y >= bounds.Top - 10 && cursor.Y <= bounds.Bottom + 10 && cursor.X >= 0 && cursor.X <= bounds.Right + 8)
                             || (cursor.X <= 3.0 && cursor.Y >= bounds.Top - 48 && cursor.Y <= bounds.Bottom + 48),
            DockEdge.Right => (_isRevealed && IsVisible && cursor.Y >= bounds.Top - 10 && cursor.Y <= bounds.Bottom + 10 && cursor.X >= bounds.Left - 8 && cursor.X <= screenW)
                              || (cursor.X >= screenW - 3.0 && cursor.Y >= bounds.Top - 48 && cursor.Y <= bounds.Bottom + 48),
            _ => false
        };

        if (isHovered)
        {
            _lastHoverActiveTicks = Environment.TickCount64;
            if (!_isRevealed) RevealDock();
        }
        else if (_isRevealed && Environment.TickCount64 - _lastHoverActiveTicks > 320)
        {
            HideDockSmooth();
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

        DockRootStack.Margin = vertical
            ? new Thickness(6, 26, 6, 26)
            : new Thickness(26, 5, 26, 7);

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
            DockSep1.Margin = new Thickness(7, 0, 7, 0);
            DockSep2.Width = 1;
            DockSep2.Height = 16;
            DockSep2.Margin = new Thickness(7, 0, 7, 0);
        }
    }

    private Rect GetVisibleDockBoundsDip()
    {
        var screenW = SystemParameters.PrimaryScreenWidth;
        var screenH = SystemParameters.PrimaryScreenHeight;
        var pos = TaskbarEdgeDetector.ComputeDockPosition(
            _currentDockEdge,
            new Rect(0, 0, screenW, screenH),
            _measuredWidthDip,
            _measuredHeightDip,
            margin: 0.0);
        return new Rect(pos.X, pos.Y, _measuredWidthDip, _measuredHeightDip);
    }

    private void HighlightActiveTab(string? activeTag)
    {
        Button[] buttons = [BtnTabOverview, BtnTabSecurity, BtnTabClean, BtnTabUpdates, BtnTabSystem, BtnTabTheme];
        foreach (var b in buttons)
        {
            var isMatch = activeTag is not null && string.Equals(b.Tag as string, activeTag, StringComparison.Ordinal);
            b.Background = isMatch
                ? new SolidColorBrush(Color.FromArgb(0x4D, 0x2E, 0x2E, 0x38))
                : Brushes.Transparent;
            b.BorderBrush = isMatch
                ? (Brush)FindResource("FrostedElementBorder")
                : Brushes.Transparent;
        }
    }

    private void OnLiveSampleUpdated()
    {
        if (!IsDockEnabled || !IsVisible) return;
        Dispatcher.InvokeAsync(() => _ = RefreshTelemetryAsync());
    }

    private async Task RefreshTelemetryAsync()
    {
        if (_sampling)
        {
            _refreshPending = true;
            return;
        }
        _sampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: false);
            DockCpuText.Text = SystemHealthMonitor.FormatPercentInt(snap.CpuUsagePercent);
            DockRamText.Text = SystemHealthMonitor.FormatPercentInt(snap.RamUsedPercent);
            DockGpuText.Text = (snap.GpuUsagePercent.HasValue, snap.GpuTempC.HasValue) switch
            {
                (true, true) => $"{SystemHealthMonitor.FormatPercentInt(snap.GpuUsagePercent!.Value)} {SystemHealthMonitor.FormatTempInt(snap.GpuTempC!.Value)}",
                (true, false) => SystemHealthMonitor.FormatPercentInt(snap.GpuUsagePercent!.Value),
                (false, true) => SystemHealthMonitor.FormatTempInt(snap.GpuTempC!.Value),
                _ => "—"
            };
        }
        catch
        {
            // Keep dock resilient across transient sensor reads
        }
        finally
        {
            _sampling = false;
            if (_refreshPending && IsDockEnabled && IsVisible)
            {
                _refreshPending = false;
                _ = RefreshTelemetryAsync();
            }
            else
            {
                _refreshPending = false;
            }
        }
    }

    private void OnDockTabClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (sender is FrameworkElement { Tag: string tabTag })
            _cb.ToggleAttachedSection(tabTag, GetVisibleDockBoundsDip(), _currentDockEdge);
    }

    private void OnDockCleanRamClick(object sender, RoutedEventArgs e) => _cb.CleanRam();
    private void OnDockFanToggleClick(object sender, RoutedEventArgs e) => DockFanText.Text = _cb.ToggleFanMode();
    private void OnDockToggleHudClick(object sender, RoutedEventArgs e) => _cb.ToggleMiniHud();
    private void OnDockCloseClick(object sender, RoutedEventArgs e) => _cb.DisableDock();
}
