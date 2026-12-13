using System.Globalization;
using System.Windows;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace Fosheptic.Scanner.UI;

internal sealed class TrayIconService : IDisposable
{
    private readonly Forms.NotifyIcon _notifyIcon;
    private readonly Forms.ContextMenuStrip _menu;
    private readonly Forms.ToolStripMenuItem _openItem;
    private readonly Forms.ToolStripMenuItem _miniHudItem;
    private readonly Forms.ToolStripMenuItem _commandDockItem;
    private readonly Forms.ToolStripMenuItem _fanAutoItem;
    private readonly Forms.ToolStripMenuItem _fanCurveItem;
    private readonly Forms.ToolStripMenuItem _cleanRamItem;
    private readonly Forms.ToolStripMenuItem _quickScanItem;
    private readonly Forms.ToolStripMenuItem _exitItem;
    private readonly Drawing.Icon? _ownedIcon;
    private bool _disposed;

    internal TrayIconService(
        Action onOpen,
        Action onCleanRam,
        Action onQuickScan,
        Action onExit,
        Action? onToggleMiniHud = null,
        Action? onFanAuto = null,
        Action? onFanCurve = null,
        Action? onToggleCommandDock = null)
    {
        _openItem = new Forms.ToolStripMenuItem();
        _openItem.Click += (_, _) => onOpen();

        _miniHudItem = new Forms.ToolStripMenuItem();
        _miniHudItem.Click += (_, _) => onToggleMiniHud?.Invoke();
        _miniHudItem.Visible = onToggleMiniHud is not null;

        _commandDockItem = new Forms.ToolStripMenuItem();
        _commandDockItem.Click += (_, _) => onToggleCommandDock?.Invoke();
        _commandDockItem.Visible = onToggleCommandDock is not null;

        _fanAutoItem = new Forms.ToolStripMenuItem();
        _fanAutoItem.Click += (_, _) => onFanAuto?.Invoke();
        _fanAutoItem.Visible = onFanAuto is not null;

        _fanCurveItem = new Forms.ToolStripMenuItem();
        _fanCurveItem.Click += (_, _) => onFanCurve?.Invoke();
        _fanCurveItem.Visible = onFanCurve is not null;

        _cleanRamItem = new Forms.ToolStripMenuItem();
        _cleanRamItem.Click += (_, _) => onCleanRam();

        _quickScanItem = new Forms.ToolStripMenuItem();
        _quickScanItem.Click += (_, _) => onQuickScan();

        _exitItem = new Forms.ToolStripMenuItem();
        _exitItem.Click += (_, _) => onExit();

        _menu = new Forms.ContextMenuStrip
        {
            Renderer = new Forms.ToolStripProfessionalRenderer(new DarkTrayColorTable()),
            BackColor = Drawing.Color.FromArgb(0x12, 0x12, 0x14),
            ForeColor = Drawing.Color.FromArgb(0xEC, 0xEC, 0xEF),
            ShowImageMargin = false
        };
        _menu.Items.Add(_openItem);
        _menu.Items.Add(_commandDockItem);
        _menu.Items.Add(_miniHudItem);
        _menu.Items.Add(_cleanRamItem);
        _menu.Items.Add(_quickScanItem);
        if (onFanAuto is not null || onFanCurve is not null)
        {
            _menu.Items.Add(new Forms.ToolStripSeparator());
            if (onFanAuto is not null) _menu.Items.Add(_fanAutoItem);
            if (onFanCurve is not null) _menu.Items.Add(_fanCurveItem);
        }
        _menu.Items.Add(new Forms.ToolStripSeparator());
        _menu.Items.Add(_exitItem);

        _ownedIcon = LoadEmbeddedBrandIcon();

        _notifyIcon = new Forms.NotifyIcon
        {
            Text = "Fosheptic PC Manager",
            Icon = _ownedIcon ?? Drawing.SystemIcons.Application,
            ContextMenuStrip = _menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => onOpen();

        UpdateLanguage();
    }

    internal void UpdateLanguage()
    {
        if (_disposed) return;
        _openItem.Text = UiText.Pick("Fosheptic PC Manager'ı Aç", "Open Fosheptic PC Manager");
        _commandDockItem.Text = UiText.Pick("Üst Masaüstü Çubuğu (Aç/Kapat)", "Top Desktop Dock (Toggle)");
        _miniHudItem.Text = UiText.Pick("Mini HUD (Aç/Kapat)", "Mini HUD (Toggle)");
        _fanAutoItem.Text = UiText.Pick("Fan: Otomatik (VBIOS)", "Fan: Auto (VBIOS)");
        _fanCurveItem.Text = UiText.Pick("Fan: Özel Eğri", "Fan: Custom Curve");
        _cleanRamItem.Text = UiText.Pick("RAM'i Şimdi Temizle", "Clean RAM Now");
        _quickScanItem.Text = UiText.Pick("Hızlı Tarama", "Quick Scan");
        _exitItem.Text = UiText.Pick("Tamamen Çık", "Exit Completely");
        _notifyIcon.Text = UiText.Pick("Fosheptic PC Manager — Sistem & Performans", "Fosheptic PC Manager — System & Performance");
    }

    internal void SetCommandDockChecked(bool enabled)
    {
        if (_disposed) return;
        _commandDockItem.Checked = enabled;
    }

    internal void UpdateLiveTooltip(double cpuPct, double ramPct, double? gpuTempC)
    {
        if (_disposed) return;
        try
        {
            var gpuPart = gpuTempC.HasValue
                ? $" · GPU {gpuTempC.Value.ToString("0", CultureInfo.InvariantCulture)}°C"
                : string.Empty;
            var text = $"Fosheptic · CPU {cpuPct.ToString("0", CultureInfo.InvariantCulture)}% · RAM {ramPct.ToString("0", CultureInfo.InvariantCulture)}%{gpuPart}";
            if (text.Length > 63)
                text = text[..63];
            _notifyIcon.Text = text;
        }
        catch
        {
            // Ignore tray tooltip update errors
        }
    }

    private sealed class DarkTrayColorTable : Forms.ProfessionalColorTable
    {
        private static readonly Drawing.Color Bg = Drawing.Color.FromArgb(0x12, 0x12, 0x14);
        private static readonly Drawing.Color Hover = Drawing.Color.FromArgb(0x22, 0x22, 0x26);
        private static readonly Drawing.Color Border = Drawing.Color.FromArgb(0x2E, 0x2E, 0x32);

        public override Drawing.Color ToolStripDropDownBackground => Bg;
        public override Drawing.Color MenuBorder => Border;
        public override Drawing.Color MenuItemBorder => Border;
        public override Drawing.Color MenuItemSelected => Hover;
        public override Drawing.Color MenuItemSelectedGradientBegin => Hover;
        public override Drawing.Color MenuItemSelectedGradientEnd => Hover;
        public override Drawing.Color SeparatorDark => Border;
        public override Drawing.Color SeparatorLight => Border;
    }

    internal void ShowBalloon(string title, string text, int timeoutMs = 2500)
    {
        if (_disposed) return;
        try
        {
            _notifyIcon.ShowBalloonTip(timeoutMs, title, text, Forms.ToolTipIcon.Info);
        }
        catch
        {
            // Ignore tray notification errors on locked/headless desktops
        }
    }

    private static Drawing.Icon? LoadEmbeddedBrandIcon()
    {
        try
        {
            var uri = new Uri("pack://application:,,,/FOSHEPTIC;component/assets/brand-f.ico", UriKind.Absolute);
            var streamInfo = Application.GetResourceStream(uri);
            if (streamInfo?.Stream is not null)
            {
                using var stream = streamInfo.Stream;
                return new Drawing.Icon(stream);
            }
        }
        catch
        {
            // Fall back to system icon if resource stream is unavailable
        }
        return null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            _menu.Dispose();
            _ownedIcon?.Dispose();
        }
        catch
        {
            // Best-effort cleanup on exit
        }
    }
}
