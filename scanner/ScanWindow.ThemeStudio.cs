using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Fosheptic.Scanner.UI;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace Fosheptic.Scanner;

public partial class ScanWindow
{
    private readonly CustomThemeService _themeService = new();
    private CustomThemeConfig _activeTheme = CustomThemeService.DefaultTheme;
    private bool _suppressThemeEvents;
    private string _selectedThemeSlot = "accent";
    private double _pickerHue;
    private double _pickerSat = 1.0;
    private double _pickerVal = 1.0;
    private bool _draggingSvPad;
    private bool _draggingHueBar;
    private bool _swatchesBuilt;

    private void InitializeCustomThemeOnStartup()
    {
        _activeTheme = _themeService.Load();
        ApplyThemeLive(_activeTheme);
    }

    private void ApplyThemeLive(CustomThemeConfig cfg)
    {
        _activeTheme = CustomThemeService.Normalize(cfg);
        if (Application.Current is not null)
            CustomThemeService.ApplyToResources(_activeTheme, Application.Current.Resources);
        CustomThemeService.ApplyToResources(_activeTheme, Resources);
    }

    private void RefreshThemeStudioUi()
    {
        _suppressThemeEvents = true;
        try
        {
            TxtThemeBgHex.Text = _activeTheme.BackgroundHex;
            TxtThemeSurfaceHex.Text = _activeTheme.SurfaceHex;
            TxtThemeCardHex.Text = _activeTheme.CardHex;
            TxtThemeAccentHex.Text = _activeTheme.AccentHex;
            TxtThemeTextHex.Text = _activeTheme.TextPrimaryHex;
            TxtThemeBorderHex.Text = _activeTheme.BorderHex;

            SliderThemeCardOpacity.Value = _activeTheme.CardOpacity * 100.0;
            SliderThemeGlowOpacity.Value = _activeTheme.AmbientGlowOpacity * 100.0;
            TxtThemeCardOpacityVal.Text = $"{Math.Round(_activeTheme.CardOpacity * 100)}%";
            TxtThemeGlowOpacityVal.Text = $"{Math.Round(_activeTheme.AmbientGlowOpacity * 100)}%";

            UpdateThemeSwatch(SwatchThemeBg, _activeTheme.BackgroundHex);
            UpdateThemeSwatch(SwatchThemeSurface, _activeTheme.SurfaceHex);
            UpdateThemeSwatch(SwatchThemeCard, _activeTheme.CardHex);
            UpdateThemeSwatch(SwatchThemeAccent, _activeTheme.AccentHex);
            UpdateThemeSwatch(SwatchThemeText, _activeTheme.TextPrimaryHex);
            UpdateThemeSwatch(SwatchThemeBorder, _activeTheme.BorderHex);

            TxtThemeActiveLabel.Text = UiText.Pick(
                $"Etkin Tema: {_activeTheme.Name} ({_activeTheme.AccentHex})",
                $"Active Theme: {_activeTheme.Name} ({_activeTheme.AccentHex})");

            BuildThemePresetButtons();
            InitializeVisualColorStudio();
        }
        finally
        {
            _suppressThemeEvents = false;
        }
    }

    private void BuildThemePresetButtons()
    {
        ThemePresetsWrapPanel.Children.Clear();
        foreach (var preset in CustomThemeService.GetPresets())
        {
            var p = preset;
            var isCurrent = string.Equals(_activeTheme.PresetId, p.PresetId, StringComparison.OrdinalIgnoreCase);

            var row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(new Border
            {
                Width = 12,
                Height = 12,
                CornerRadius = new CornerRadius(6),
                Background = new SolidColorBrush(CustomThemeService.ParseOrDefault(p.AccentHex, Colors.White)),
                BorderBrush = new SolidColorBrush(CustomThemeService.ParseOrDefault(p.BorderHex, Colors.Gray)),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 8, 0)
            });
            row.Children.Add(new TextBlock
            {
                Text = p.Name,
                VerticalAlignment = VerticalAlignment.Center
            });

            var btn = new Button
            {
                Content = row,
                Style = (Style)FindResource(isCurrent ? "PrimaryButton" : "GhostButton"),
                Height = 32,
                Padding = new Thickness(12, 4, 12, 4),
                Margin = new Thickness(0, 0, 8, 8)
            };
            btn.Click += (_, _) =>
            {
                ApplyThemeLive(p);
                _themeService.Save(_activeTheme);
                RefreshThemeStudioUi();
                ShowToast(UiText.Pick($"Tema uygulandı: {p.Name}", $"Theme applied: {p.Name}"));
            };
            ThemePresetsWrapPanel.Children.Add(btn);
        }
    }

    private static void UpdateThemeSwatch(Border target, string hex)
    {
        var color = CustomThemeService.ParseOrDefault(hex, Colors.Black);
        target.Background = new SolidColorBrush(color);
    }

    private void OnThemeHexChanged(object sender, TextChangedEventArgs args)
    {
        if (_suppressThemeEvents || !IsLoaded) return;

        var draft = _activeTheme with
        {
            PresetId = "custom",
            Name = UiText.Pick("Özel Tema", "Custom Theme"),
            BackgroundHex = CustomThemeService.NormalizeHex(TxtThemeBgHex.Text, _activeTheme.BackgroundHex),
            SurfaceHex = CustomThemeService.NormalizeHex(TxtThemeSurfaceHex.Text, _activeTheme.SurfaceHex),
            CardHex = CustomThemeService.NormalizeHex(TxtThemeCardHex.Text, _activeTheme.CardHex),
            AccentHex = CustomThemeService.NormalizeHex(TxtThemeAccentHex.Text, _activeTheme.AccentHex),
            TextPrimaryHex = CustomThemeService.NormalizeHex(TxtThemeTextHex.Text, _activeTheme.TextPrimaryHex),
            BorderHex = CustomThemeService.NormalizeHex(TxtThemeBorderHex.Text, _activeTheme.BorderHex)
        };

        ApplyThemeLive(draft);
        UpdateThemeSwatch(SwatchThemeBg, _activeTheme.BackgroundHex);
        UpdateThemeSwatch(SwatchThemeSurface, _activeTheme.SurfaceHex);
        UpdateThemeSwatch(SwatchThemeCard, _activeTheme.CardHex);
        UpdateThemeSwatch(SwatchThemeAccent, _activeTheme.AccentHex);
        UpdateThemeSwatch(SwatchThemeText, _activeTheme.TextPrimaryHex);
        UpdateThemeSwatch(SwatchThemeBorder, _activeTheme.BorderHex);
        UpdateVisualSlotDotsAndHighlight();
        TxtThemeActiveLabel.Text = UiText.Pick(
            $"Etkin Tema: {_activeTheme.Name} ({_activeTheme.AccentHex})",
            $"Active Theme: {_activeTheme.Name} ({_activeTheme.AccentHex})");
    }

    private void OnThemeSliderChanged(object sender, RoutedPropertyChangedEventArgs<double> args)
    {
        if (_suppressThemeEvents || !IsLoaded) return;

        var cardOpacity = Math.Round(SliderThemeCardOpacity.Value / 100.0, 2);
        var glowOpacity = Math.Round(SliderThemeGlowOpacity.Value / 100.0, 2);
        TxtThemeCardOpacityVal.Text = $"{Math.Round(cardOpacity * 100)}%";
        TxtThemeGlowOpacityVal.Text = $"{Math.Round(glowOpacity * 100)}%";

        ApplyThemeLive(_activeTheme with
        {
            PresetId = "custom",
            Name = UiText.Pick("Özel Tema", "Custom Theme"),
            CardOpacity = cardOpacity,
            AmbientGlowOpacity = glowOpacity
        });
    }

    private void OnPickThemeColorClick(object sender, RoutedEventArgs args)
    {
        if (sender is not FrameworkElement { Tag: string slot }) return;

        var currentHex = slot switch
        {
            "bg" => _activeTheme.BackgroundHex,
            "surface" => _activeTheme.SurfaceHex,
            "card" => _activeTheme.CardHex,
            "accent" => _activeTheme.AccentHex,
            "text" => _activeTheme.TextPrimaryHex,
            "border" => _activeTheme.BorderHex,
            _ => _activeTheme.AccentHex
        };

        var current = CustomThemeService.ParseOrDefault(currentHex, Colors.White);
        using var dlg = new Forms.ColorDialog
        {
            FullOpen = true,
            Color = System.Drawing.Color.FromArgb(current.R, current.G, current.B)
        };
        if (dlg.ShowDialog() != Forms.DialogResult.OK)
            return;

        var pickedHex = $"#{dlg.Color.R:X2}{dlg.Color.G:X2}{dlg.Color.B:X2}";
        var next = slot switch
        {
            "bg" => _activeTheme with { PresetId = "custom", Name = "Custom Theme", BackgroundHex = pickedHex },
            "surface" => _activeTheme with { PresetId = "custom", Name = "Custom Theme", SurfaceHex = pickedHex },
            "card" => _activeTheme with { PresetId = "custom", Name = "Custom Theme", CardHex = pickedHex },
            "accent" => _activeTheme with { PresetId = "custom", Name = "Custom Theme", AccentHex = pickedHex },
            "text" => _activeTheme with { PresetId = "custom", Name = "Custom Theme", TextPrimaryHex = pickedHex },
            "border" => _activeTheme with { PresetId = "custom", Name = "Custom Theme", BorderHex = pickedHex },
            _ => _activeTheme
        };

        ApplyThemeLive(next);
        RefreshThemeStudioUi();
    }

    private void OnSaveCustomThemeClick(object sender, RoutedEventArgs args)
    {
        _activeTheme = _themeService.Save(_activeTheme);
        RefreshThemeStudioUi();
        ShowToast(UiText.Pick("Özel tema kaydedildi ve uygulandı.", "Custom theme saved and applied."));
    }

    private void OnResetDefaultThemeClick(object sender, RoutedEventArgs args)
    {
        _activeTheme = _themeService.ResetToDefault();
        ApplyThemeLive(_activeTheme);
        RefreshThemeStudioUi();
        ShowToast(UiText.Pick("Varsayılan Carbon Monochrome temasına dönüldü.", "Reset to default Carbon Monochrome theme."));
    }

    private void OnExportThemeClick(object sender, RoutedEventArgs args)
    {
        var dlg = new SaveFileDialog
        {
            Title = UiText.Pick("Temayı JSON Olarak Dışa Aktar", "Export Theme as JSON"),
            Filter = "JSON (*.json)|*.json",
            DefaultExt = ".json",
            FileName = $"fosheptic-theme-{_activeTheme.PresetId}.json"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            _themeService.ExportToFile(_activeTheme, dlg.FileName);
            ShowToast(UiText.Pick("Tema dosyası dışa aktarıldı.", "Theme exported."));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("Dışa aktarma hatası", "Export error")}: {ex.Message}");
        }
    }

    private void OnImportThemeClick(object sender, RoutedEventArgs args)
    {
        var dlg = new OpenFileDialog
        {
            Title = UiText.Pick("Tema JSON Dosyası İçe Aktar", "Import Theme JSON"),
            Filter = "JSON (*.json)|*.json"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            _activeTheme = _themeService.ImportFromFile(dlg.FileName);
            ApplyThemeLive(_activeTheme);
            RefreshThemeStudioUi();
            ShowToast(UiText.Pick($"Tema içe aktarıldı: {_activeTheme.Name}", $"Theme imported: {_activeTheme.Name}"));
        }
        catch (Exception ex)
        {
            ShowToast($"{UiText.Pick("İçe aktarma hatası", "Import error")}: {ex.Message}");
        }
    }

    // =========================================================================
    // VISUAL HSV COLOR STUDIO
    // =========================================================================

    private static readonly string[] CuratedSwatches =
    [
        // 8 deep dark surfaces
        "#020202", "#08080A", "#0E0E12", "#141418",
        "#030706", "#070203", "#02050B", "#060502",
        // 10 vibrant accents
        "#F4F4F5", "#10B981", "#3B82F6", "#A855F7", "#EF4444",
        "#F59E0B", "#EC4899", "#14B8A6", "#38BDF8", "#84CC16"
    ];

    private void InitializeVisualColorStudio()
    {
        if (BorderHueGradient.Background is not LinearGradientBrush)
        {
            var rainbow = new LinearGradientBrush { StartPoint = new Point(0, 0.5), EndPoint = new Point(1, 0.5) };
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(255, 0, 0), 0.00));
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(255, 255, 0), 0.17));
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(0, 255, 0), 0.33));
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(0, 255, 255), 0.50));
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(0, 0, 255), 0.67));
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(255, 0, 255), 0.83));
            rainbow.GradientStops.Add(new GradientStop(Color.FromRgb(255, 0, 0), 1.00));
            rainbow.Freeze();
            BorderHueGradient.Background = rainbow;
        }

        if (!_swatchesBuilt)
        {
            _swatchesBuilt = true;
            ThemeQuickSwatchesPanel.Children.Clear();
            foreach (var hex in CuratedSwatches)
            {
                var c = CustomThemeService.ParseOrDefault(hex, Colors.Black);
                var btn = new Button
                {
                    Width = 22,
                    Height = 22,
                    Margin = new Thickness(0, 0, 6, 6),
                    Padding = new Thickness(0),
                    Background = new SolidColorBrush(c),
                    BorderBrush = new SolidColorBrush(Color.FromArgb(0x66, 0xFF, 0xFF, 0xFF)),
                    BorderThickness = new Thickness(1),
                    Cursor = Cursors.Hand,
                    ToolTip = hex
                };
                var capturedHex = hex;
                btn.Click += (_, _) => ApplyPickedHexToSelectedSlot(capturedHex);
                ThemeQuickSwatchesPanel.Children.Add(btn);
            }
        }

        UpdateVisualSlotDotsAndHighlight();
        SyncHsvPickerFromSelectedSlot();
    }

    private void UpdateVisualSlotDotsAndHighlight()
    {
        UpdateThemeSwatch(DotSlotBg, _activeTheme.BackgroundHex);
        UpdateThemeSwatch(DotSlotSurface, _activeTheme.SurfaceHex);
        UpdateThemeSwatch(DotSlotCard, _activeTheme.CardHex);
        UpdateThemeSwatch(DotSlotAccent, _activeTheme.AccentHex);
        UpdateThemeSwatch(DotSlotText, _activeTheme.TextPrimaryHex);
        UpdateThemeSwatch(DotSlotBorder, _activeTheme.BorderHex);

        var activeBorder = (Brush)FindResource("AccentBrightBrush");
        var normalBorder = (Brush)FindResource("BorderDefaultBrush");
        BtnSlotBg.BorderBrush = _selectedThemeSlot == "bg" ? activeBorder : normalBorder;
        BtnSlotSurface.BorderBrush = _selectedThemeSlot == "surface" ? activeBorder : normalBorder;
        BtnSlotCard.BorderBrush = _selectedThemeSlot == "card" ? activeBorder : normalBorder;
        BtnSlotAccent.BorderBrush = _selectedThemeSlot == "accent" ? activeBorder : normalBorder;
        BtnSlotText.BorderBrush = _selectedThemeSlot == "text" ? activeBorder : normalBorder;
        BtnSlotBorder.BorderBrush = _selectedThemeSlot == "border" ? activeBorder : normalBorder;
    }

    private void SyncHsvPickerFromSelectedSlot()
    {
        var hex = _selectedThemeSlot switch
        {
            "bg" => _activeTheme.BackgroundHex,
            "surface" => _activeTheme.SurfaceHex,
            "card" => _activeTheme.CardHex,
            "text" => _activeTheme.TextPrimaryHex,
            "border" => _activeTheme.BorderHex,
            _ => _activeTheme.AccentHex
        };
        var color = CustomThemeService.ParseOrDefault(hex, Colors.White);
        (_pickerHue, _pickerSat, _pickerVal) = RgbToHsv(color);
        RenderSvPadBitmap(_pickerHue);
        PositionPickerIndicators();
    }

    private void PositionPickerIndicators()
    {
        var x = Math.Clamp(_pickerSat, 0.0, 1.0) * 260.0;
        var y = (1.0 - Math.Clamp(_pickerVal, 0.0, 1.0)) * 150.0;
        Canvas.SetLeft(ElpColorReticle, Math.Clamp(x - 6, 0, 248));
        Canvas.SetTop(ElpColorReticle, Math.Clamp(y - 6, 0, 138));

        var hx = (Math.Clamp(_pickerHue, 0.0, 360.0) / 360.0) * 260.0;
        Canvas.SetLeft(RectHueThumb, Math.Clamp(hx - 3, 0, 254));
    }

    private void RenderSvPadBitmap(double hue)
    {
        const int w = 260;
        const int h = 150;
        var pixels = new byte[w * h * 4];
        for (int py = 0; py < h; py++)
        {
            double v = 1.0 - (py / (double)(h - 1));
            for (int px = 0; px < w; px++)
            {
                double s = px / (double)(w - 1);
                var c = HsvToRgb(hue, s, v);
                int idx = (py * w + px) * 4;
                pixels[idx + 0] = c.B;
                pixels[idx + 1] = c.G;
                pixels[idx + 2] = c.R;
                pixels[idx + 3] = 255;
            }
        }
        var bmp = new WriteableBitmap(w, h, 96, 96, PixelFormats.Bgra32, null);
        bmp.WritePixels(new Int32Rect(0, 0, w, h), pixels, w * 4, 0);
        bmp.Freeze();
        ImgColorSvPad.Source = bmp;
    }

    private void OnThemeSlotClick(object sender, RoutedEventArgs args)
    {
        if (sender is not Button btn || btn.Tag is not string slot) return;
        _selectedThemeSlot = slot;
        UpdateVisualSlotDotsAndHighlight();
        SyncHsvPickerFromSelectedSlot();
    }

    private void OnColorSvPadMouseDown(object sender, MouseButtonEventArgs e)
    {
        _draggingSvPad = true;
        CanvasColorSvPad.CaptureMouse();
        UpdateColorFromSvPad(e.GetPosition(CanvasColorSvPad));
    }

    private void OnColorSvPadMouseMove(object sender, MouseEventArgs e)
    {
        if (!_draggingSvPad || e.LeftButton != MouseButtonState.Pressed) return;
        UpdateColorFromSvPad(e.GetPosition(CanvasColorSvPad));
    }

    private void OnColorSvPadMouseUp(object sender, MouseButtonEventArgs e)
    {
        if (!_draggingSvPad) return;
        _draggingSvPad = false;
        CanvasColorSvPad.ReleaseMouseCapture();
    }

    private void OnColorHueBarMouseDown(object sender, MouseButtonEventArgs e)
    {
        _draggingHueBar = true;
        CanvasColorHueBar.CaptureMouse();
        UpdateHueFromBar(e.GetPosition(CanvasColorHueBar));
    }

    private void OnColorHueBarMouseMove(object sender, MouseEventArgs e)
    {
        if (!_draggingHueBar || e.LeftButton != MouseButtonState.Pressed) return;
        UpdateHueFromBar(e.GetPosition(CanvasColorHueBar));
    }

    private void OnColorHueBarMouseUp(object sender, MouseButtonEventArgs e)
    {
        if (!_draggingHueBar) return;
        _draggingHueBar = false;
        CanvasColorHueBar.ReleaseMouseCapture();
    }

    private void UpdateColorFromSvPad(Point pos)
    {
        _pickerSat = Math.Clamp(pos.X / 260.0, 0.0, 1.0);
        _pickerVal = 1.0 - Math.Clamp(pos.Y / 150.0, 0.0, 1.0);
        PositionPickerIndicators();
        var c = HsvToRgb(_pickerHue, _pickerSat, _pickerVal);
        ApplyPickedHexToSelectedSlot($"#{c.R:X2}{c.G:X2}{c.B:X2}", syncPicker: false);
    }

    private void UpdateHueFromBar(Point pos)
    {
        _pickerHue = Math.Clamp(pos.X / 260.0, 0.0, 1.0) * 360.0;
        RenderSvPadBitmap(_pickerHue);
        PositionPickerIndicators();
        var c = HsvToRgb(_pickerHue, _pickerSat, _pickerVal);
        ApplyPickedHexToSelectedSlot($"#{c.R:X2}{c.G:X2}{c.B:X2}", syncPicker: false);
    }

    private void ApplyPickedHexToSelectedSlot(string hex, bool syncPicker = true)
    {
        var normalized = CustomThemeService.NormalizeHex(hex, "#FFFFFF");
        var draft = _selectedThemeSlot switch
        {
            "bg" => _activeTheme with { PresetId = "custom", Name = UiText.Pick("Özel Tema", "Custom Theme"), BackgroundHex = normalized },
            "surface" => _activeTheme with { PresetId = "custom", Name = UiText.Pick("Özel Tema", "Custom Theme"), SurfaceHex = normalized },
            "card" => _activeTheme with { PresetId = "custom", Name = UiText.Pick("Özel Tema", "Custom Theme"), CardHex = normalized },
            "text" => _activeTheme with { PresetId = "custom", Name = UiText.Pick("Özel Tema", "Custom Theme"), TextPrimaryHex = normalized },
            "border" => _activeTheme with { PresetId = "custom", Name = UiText.Pick("Özel Tema", "Custom Theme"), BorderHex = normalized },
            _ => _activeTheme with { PresetId = "custom", Name = UiText.Pick("Özel Tema", "Custom Theme"), AccentHex = normalized }
        };

        ApplyThemeLive(draft);
        _suppressThemeEvents = true;
        try
        {
            TxtThemeBgHex.Text = _activeTheme.BackgroundHex;
            TxtThemeSurfaceHex.Text = _activeTheme.SurfaceHex;
            TxtThemeCardHex.Text = _activeTheme.CardHex;
            TxtThemeAccentHex.Text = _activeTheme.AccentHex;
            TxtThemeTextHex.Text = _activeTheme.TextPrimaryHex;
            TxtThemeBorderHex.Text = _activeTheme.BorderHex;
        }
        finally
        {
            _suppressThemeEvents = false;
        }

        UpdateThemeSwatch(SwatchThemeBg, _activeTheme.BackgroundHex);
        UpdateThemeSwatch(SwatchThemeSurface, _activeTheme.SurfaceHex);
        UpdateThemeSwatch(SwatchThemeCard, _activeTheme.CardHex);
        UpdateThemeSwatch(SwatchThemeAccent, _activeTheme.AccentHex);
        UpdateThemeSwatch(SwatchThemeText, _activeTheme.TextPrimaryHex);
        UpdateThemeSwatch(SwatchThemeBorder, _activeTheme.BorderHex);
        UpdateVisualSlotDotsAndHighlight();
        if (syncPicker)
            SyncHsvPickerFromSelectedSlot();

        TxtThemeActiveLabel.Text = UiText.Pick(
            $"Etkin Tema: {_activeTheme.Name} ({_activeTheme.AccentHex})",
            $"Active Theme: {_activeTheme.Name} ({_activeTheme.AccentHex})");
    }

    internal static (double Hue, double Sat, double Val) RgbToHsv(Color c)
    {
        double r = c.R / 255.0;
        double g = c.G / 255.0;
        double b = c.B / 255.0;
        double max = Math.Max(r, Math.Max(g, b));
        double min = Math.Min(r, Math.Min(g, b));
        double delta = max - min;

        double hue = 0.0;
        if (delta > 1e-6)
        {
            if (max == r) hue = 60.0 * (((g - b) / delta) % 6.0);
            else if (max == g) hue = 60.0 * (((b - r) / delta) + 2.0);
            else hue = 60.0 * (((r - g) / delta) + 4.0);
            if (hue < 0) hue += 360.0;
        }

        double sat = max <= 1e-6 ? 0.0 : delta / max;
        return (hue, sat, max);
    }

    internal static Color HsvToRgb(double hue, double sat, double val)
    {
        double h = ((hue % 360.0) + 360.0) % 360.0;
        double s = Math.Clamp(sat, 0.0, 1.0);
        double v = Math.Clamp(val, 0.0, 1.0);

        double c = v * s;
        double x = c * (1.0 - Math.Abs((h / 60.0) % 2.0 - 1.0));
        double m = v - c;

        (double r1, double g1, double b1) = h switch
        {
            < 60 => (c, x, 0.0),
            < 120 => (x, c, 0.0),
            < 180 => (0.0, c, x),
            < 240 => (0.0, x, c),
            < 300 => (x, 0.0, c),
            _ => (c, 0.0, x)
        };

        return Color.FromRgb(
            (byte)Math.Clamp(Math.Round((r1 + m) * 255.0), 0, 255),
            (byte)Math.Clamp(Math.Round((g1 + m) * 255.0), 0, 255),
            (byte)Math.Clamp(Math.Round((b1 + m) * 255.0), 0, 255));
    }
}
