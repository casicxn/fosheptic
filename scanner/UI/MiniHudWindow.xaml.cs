using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Scanner.UI;

public partial class MiniHudWindow : Window
{
    private const int GwlExStyle = -20;
    private const int WsExTransparent = 0x00000020;
    private const int WsExToolWindow = 0x00000080;
    private const int WsExNoActivate = 0x08000000;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
    private static extern int GetWindowLong(nint hWnd, int nIndex);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)]
    private static extern int SetWindowLong(nint hWnd, int nIndex, int dwNewLong);

    private readonly DispatcherTimer _timer;
    private bool _sampling;
    private bool _liveSamplingActive;

    public MiniHudWindow()
    {
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1000) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += (_, _) => PositionTopRight();
        SizeChanged += (_, _) => PositionTopRight();
        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
            {
                if (!_liveSamplingActive)
                {
                    SystemHealthMonitor.StartLiveSampling();
                    _liveSamplingActive = true;
                }
                PositionTopRight();
                _timer.Start();
                _ = RefreshAsync();
            }
            else
            {
                _timer.Stop();
                if (_liveSamplingActive)
                {
                    SystemHealthMonitor.StopLiveSampling();
                    _liveSamplingActive = false;
                }
            }
        };
        Closed += (_, _) =>
        {
            _timer.Stop();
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
        _ = SetWindowLong(hwnd, GwlExStyle, exStyle | WsExTransparent | WsExToolWindow | WsExNoActivate);
    }

    private void PositionTopRight()
    {
        var work = SystemParameters.WorkArea;
        var w = ActualWidth > 0 ? ActualWidth : 260;
        Left = work.Right - w - 16;
        Top = work.Top + 16;
    }

    private async Task RefreshAsync()
    {
        if (_sampling || !IsVisible) return;
        _sampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: false);

            var gpuTempPart = snap.GpuTempC.HasValue ? $"{snap.GpuTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C" : null;
            var gpuLoadPart = snap.GpuUsagePercent.HasValue ? $"{snap.GpuUsagePercent.Value:0}%" : null;
            var gpuFanPart = snap.GpuFanPercent.HasValue ? $"F{snap.GpuFanPercent.Value}%" : null;
            var gpuParts = new[] { gpuTempPart, gpuLoadPart, gpuFanPart }.Where(p => p is not null).ToArray();
            HudGpuText.Text = gpuParts.Length > 0 ? string.Join(" · ", gpuParts) : "—";
            HudCpuText.Text = $"{snap.CpuUsagePercent.ToString("0", CultureInfo.InvariantCulture)}%";
            HudRamText.Text = $"{snap.RamUsedPercent.ToString("0", CultureInfo.InvariantCulture)}%";
            HudDiskText.Text = snap.DiskActivePercent.HasValue
                ? $"{snap.DiskActivePercent.Value.ToString("0", CultureInfo.InvariantCulture)}%"
                : "—";
        }
        catch
        {
            // Keep overlay resilient if a sensor sample is transiently unavailable
        }
        finally
        {
            _sampling = false;
        }
    }
}
