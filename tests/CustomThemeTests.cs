using System.IO;
using System.Windows;
using System.Windows.Media;
using Fosheptic.Scanner.UI;

namespace Fosheptic.Tests;

public class CustomThemeTests
{
    [Fact]
    public void CustomThemeService_validates_hex_contrast_and_presets()
    {
        Assert.True(CustomThemeService.TryParseHexColor("#10b981", out var emerald));
        Assert.Equal(Color.FromRgb(0x10, 0xB9, 0x81), emerald);
        Assert.False(CustomThemeService.TryParseHexColor("not-a-color", out _));
        Assert.Equal("#AABBCC", CustomThemeService.NormalizeHex("aabbcc", "#000000"));
        Assert.Equal("#000000", CustomThemeService.NormalizeHex("bad", "#000000"));

        // Bright accent -> dark button text, dark accent -> white button text
        Assert.Equal(Color.FromRgb(0x09, 0x09, 0x0B), CustomThemeService.GetContrastingForeground(Color.FromRgb(0xF4, 0xF4, 0xF5)));
        Assert.Equal(Color.FromRgb(0xFF, 0xFF, 0xFF), CustomThemeService.GetContrastingForeground(Color.FromRgb(0x1D, 0x4E, 0xD8)));

        var presets = CustomThemeService.GetPresets();
        Assert.True(presets.Count >= 7);
        foreach (var preset in presets)
        {
            Assert.True(CustomThemeService.TryParseHexColor(preset.BackgroundHex, out _));
            Assert.True(CustomThemeService.TryParseHexColor(preset.AccentHex, out _));
        }

        var resources = new ResourceDictionary();
        CustomThemeService.ApplyToResources(presets[1], resources);
        Assert.IsType<SolidColorBrush>(resources["BgDeepBrush"]);
        Assert.IsType<LinearGradientBrush>(resources["PrimaryButtonGradient"]);
        var glow1 = Assert.IsType<ImageBrush>(resources["AmbientGlowBrush1"]);
        Assert.True(glow1.IsFrozen);
    }

    [Fact]
    public void CustomThemeService_persists_handles_corrupt_json_and_roundtrips_export_import()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticThemeTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var themePath = Path.Combine(tempRoot, "theme.json");
            var svc = new CustomThemeService(themePath);

            // Missing file returns default Carbon Monochrome
            var initial = svc.Load();
            Assert.Equal("carbon-monochrome", initial.PresetId);

            // Save custom theme
            var custom = new CustomThemeConfig
            {
                PresetId = "custom",
                Name = "My Neon Theme",
                BackgroundHex = "#030508",
                SurfaceHex = "#080D14",
                CardHex = "#101824",
                AccentHex = "#22C55E",
                TextPrimaryHex = "#F8FAFC",
                TextSecondaryHex = "#94A3B8",
                BorderHex = "#1E3A2F",
                CardOpacity = 0.85,
                AmbientGlowOpacity = 0.22
            };
            svc.Save(custom);
            var loaded = svc.Load();
            Assert.Equal("#22C55E", loaded.AccentHex);
            Assert.Equal(0.85, loaded.CardOpacity);

            // Export & Import round-trip
            var exportPath = Path.Combine(tempRoot, "shared-theme.json");
            svc.ExportToFile(loaded, exportPath);
            svc.ResetToDefault();
            Assert.Equal("carbon-monochrome", svc.Load().PresetId);

            var imported = svc.ImportFromFile(exportPath);
            Assert.Equal("#22C55E", imported.AccentHex);

            // Corrupt JSON falls back gracefully without throwing
            File.WriteAllText(themePath, "{ broken json");
            Assert.Equal("carbon-monochrome", svc.Load().PresetId);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }
}
