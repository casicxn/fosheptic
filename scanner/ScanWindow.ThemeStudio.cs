using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Fosheptic.Scanner.UI;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace Fosheptic.Scanner;

public partial class ScanWindow
{
    private readonly CustomThemeService _themeService = new();
    private CustomThemeConfig _activeTheme = CustomThemeService.DefaultTheme;
    private bool _suppressThemeEvents;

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
}
