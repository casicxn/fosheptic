using System.Globalization;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Scanner.UI;

public partial class MiniHudWindow : Window
{
    private readonly DispatcherTimer _timer;
    private bool _sampling;

    public MiniHudWindow()
    {
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
            {
                _timer.Start();
                _ = RefreshAsync();
            }
            else
            {
                _timer.Stop();
            }
        };
    }

    private void OnHudMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed)
            DragMove();
    }

    private void OnCloseHudClick(object sender, RoutedEventArgs e)
    {
        Hide();
    }

    private async Task RefreshAsync()
    {
        if (_sampling) return;
        _sampling = true;
        try
        {
            var snap = await SystemHealthMonitor.CaptureAsync(forceSmartRefresh: false);
            var (ramPct, _, _) = AutoOptimizerService.ReadMemoryStatus();
            var effectiveRam = ramPct > 0 ? ramPct : snap.RamUsedPercent;

            HudCpuText.Text = $"CPU {snap.CpuUsagePercent.ToString("0", CultureInfo.InvariantCulture)}%";
            HudRamText.Text = $"RAM {effectiveRam.ToString("0", CultureInfo.InvariantCulture)}%";
            HudGpuText.Text = snap.GpuTempC.HasValue
                ? $"GPU {snap.GpuTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C"
                : (snap.GpuUsagePercent.HasValue ? $"GPU {snap.GpuUsagePercent.Value:0}%" : "GPU —");
            HudDiskText.Text = snap.DiskActivePercent.HasValue
                ? $"DISK {snap.DiskActivePercent.Value.ToString("0", CultureInfo.InvariantCulture)}%"
                : "DISK —";
        }
        catch
        {
            // Keep HUD resilient if a sensor sample is transiently unavailable
        }
        finally
        {
            _sampling = false;
        }
    }
}
