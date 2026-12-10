using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;

namespace Fosheptic.Scanner.UI;

internal sealed record CustomThemeConfig
{
    public string PresetId { get; init; } = "carbon-monochrome";
    public string Name { get; init; } = "Carbon Monochrome";
    public string BackgroundHex { get; init; } = "#020202";
    public string SurfaceHex { get; init; } = "#080808";
    public string CardHex { get; init; } = "#101012";
    public string AccentHex { get; init; } = "#F4F4F5";
    public string TextPrimaryHex { get; init; } = "#E4E4E7";
    public string TextSecondaryHex { get; init; } = "#A3A3A3";
    public string BorderHex { get; init; } = "#323236";
    public double CardOpacity { get; init; } = 0.90;
    public double AmbientGlowOpacity { get; init; } = 0.08;
}

internal sealed class CustomThemeService
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    internal string FilePath { get; }

    internal CustomThemeService(string? filePath = null)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "theme.json")
            : filePath;
    }

    internal static IReadOnlyList<CustomThemeConfig> GetPresets() =>
    [
        new CustomThemeConfig(),
        new CustomThemeConfig
        {
            PresetId = "obsidian-emerald",
            Name = "Obsidian Emerald",
            BackgroundHex = "#030706",
            SurfaceHex = "#07100D",
            CardHex = "#0C1713",
            AccentHex = "#10B981",
            TextPrimaryHex = "#ECFDF5",
            TextSecondaryHex = "#94B3A8",
            BorderHex = "#1E3A30",
            CardOpacity = 0.90,
            AmbientGlowOpacity = 0.14
        },
        new CustomThemeConfig
        {
            PresetId = "crimson-stealth",
            Name = "Crimson Stealth",
            BackgroundHex = "#070203",
            SurfaceHex = "#100608",
            CardHex = "#180A0D",
            AccentHex = "#EF4444",
            TextPrimaryHex = "#FEF2F2",
            TextSecondaryHex = "#B89A9E",
            BorderHex = "#471D24",
            CardOpacity = 0.90,
            AmbientGlowOpacity = 0.14
        },
        new CustomThemeConfig
        {
            PresetId = "cobalt-midnight",
            Name = "Cobalt Midnight",
            BackgroundHex = "#02050B",
            SurfaceHex = "#070D19",
            CardHex = "#0C1526",
            AccentHex = "#3B82F6",
            TextPrimaryHex = "#EFF6FF",
            TextSecondaryHex = "#94A3B8",
            BorderHex = "#1E3354",
            CardOpacity = 0.90,
            AmbientGlowOpacity = 0.15
        },
        new CustomThemeConfig
        {
            PresetId = "amber-gold",
            Name = "Amber Gold",
            BackgroundHex = "#060502",
            SurfaceHex = "#100D05",
            CardHex = "#181308",
            AccentHex = "#F59E0B",
            TextPrimaryHex = "#FFFBEB",
            TextSecondaryHex = "#B8AD92",
            BorderHex = "#473818",
            CardOpacity = 0.90,
            AmbientGlowOpacity = 0.13
        },
        new CustomThemeConfig
        {
            PresetId = "cyber-violet",
            Name = "Cyber Violet",
            BackgroundHex = "#05020A",
            SurfaceHex = "#0D0717",
            CardHex = "#150C24",
            AccentHex = "#A855F7",
            TextPrimaryHex = "#FAF5FF",
            TextSecondaryHex = "#B39CC9",
            BorderHex = "#3D2263",
            CardOpacity = 0.90,
            AmbientGlowOpacity = 0.16
        },
        new CustomThemeConfig
        {
            PresetId = "arctic-slate",
            Name = "Arctic Slate",
            BackgroundHex = "#0B0F14",
            SurfaceHex = "#121820",
            CardHex = "#18212C",
            AccentHex = "#38BDF8",
            TextPrimaryHex = "#F8FAFC",
            TextSecondaryHex = "#94A3B8",
            BorderHex = "#29384A",
            CardOpacity = 0.92,
            AmbientGlowOpacity = 0.12
        }
    ];

    internal static CustomThemeConfig DefaultTheme => GetPresets()[0];

    internal static bool TryParseHexColor(string? hex, out Color color)
    {
        color = default;
        if (string.IsNullOrWhiteSpace(hex))
            return false;

        var raw = hex.Trim().TrimStart('#');
        if (raw.Length == 6 && uint.TryParse(raw, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var rgb))
        {
            color = Color.FromRgb(
                (byte)((rgb >> 16) & 0xFF),
                (byte)((rgb >> 8) & 0xFF),
                (byte)(rgb & 0xFF));
            return true;
        }
        if (raw.Length == 8 && uint.TryParse(raw, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var argb))
        {
            color = Color.FromRgb(
                (byte)((argb >> 16) & 0xFF),
                (byte)((argb >> 8) & 0xFF),
                (byte)(argb & 0xFF));
            return true;
        }
        return false;
    }

    internal static string NormalizeHex(string? hex, string fallback) =>
        TryParseHexColor(hex, out var c)
            ? $"#{c.R:X2}{c.G:X2}{c.B:X2}"
            : fallback;

    internal static Color ParseOrDefault(string? hex, Color fallback) =>
        TryParseHexColor(hex, out var c) ? c : fallback;

    internal static Color GetContrastingForeground(Color bg)
    {
        // Relative luminance threshold for crisp button text readability.
        var lum = (0.299 * bg.R + 0.587 * bg.G + 0.114 * bg.B) / 255.0;
        return lum >= 0.54
            ? Color.FromRgb(0x09, 0x09, 0x0B)
            : Color.FromRgb(0xFF, 0xFF, 0xFF);
    }

    internal static CustomThemeConfig Normalize(CustomThemeConfig? config)
    {
        var def = DefaultTheme;
        if (config is null) return def;

        return config with
        {
            PresetId = string.IsNullOrWhiteSpace(config.PresetId) ? "custom" : config.PresetId.Trim(),
            Name = string.IsNullOrWhiteSpace(config.Name) ? "Custom Theme" : config.Name.Trim(),
            BackgroundHex = NormalizeHex(config.BackgroundHex, def.BackgroundHex),
            SurfaceHex = NormalizeHex(config.SurfaceHex, def.SurfaceHex),
            CardHex = NormalizeHex(config.CardHex, def.CardHex),
            AccentHex = NormalizeHex(config.AccentHex, def.AccentHex),
            TextPrimaryHex = NormalizeHex(config.TextPrimaryHex, def.TextPrimaryHex),
            TextSecondaryHex = NormalizeHex(config.TextSecondaryHex, def.TextSecondaryHex),
            BorderHex = NormalizeHex(config.BorderHex, def.BorderHex),
            CardOpacity = Math.Round(Math.Clamp(double.IsNaN(config.CardOpacity) ? def.CardOpacity : config.CardOpacity, 0.65, 1.0), 2),
            AmbientGlowOpacity = Math.Round(Math.Clamp(double.IsNaN(config.AmbientGlowOpacity) ? def.AmbientGlowOpacity : config.AmbientGlowOpacity, 0.0, 0.30), 2)
        };
    }

    internal CustomThemeConfig Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return DefaultTheme;
            using var stream = File.OpenRead(FilePath);
            var parsed = JsonSerializer.Deserialize<CustomThemeConfig>(stream, JsonOptions);
            return Normalize(parsed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return DefaultTheme;
        }
    }

    internal CustomThemeConfig Save(CustomThemeConfig config)
    {
        var normalized = Normalize(config);
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(normalized, JsonOptions);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, FilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
        return normalized;
    }

    internal CustomThemeConfig ResetToDefault() => Save(DefaultTheme);

    internal void ExportToFile(CustomThemeConfig config, string exportPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exportPath);
        var normalized = Normalize(config);
        var dir = Path.GetDirectoryName(exportPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.WriteAllBytes(exportPath, JsonSerializer.SerializeToUtf8Bytes(normalized, JsonOptions));
    }

    internal CustomThemeConfig ImportFromFile(string importPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(importPath);
        using var stream = File.OpenRead(importPath);
        var parsed = JsonSerializer.Deserialize<CustomThemeConfig>(stream, JsonOptions)
            ?? throw new InvalidDataException("Invalid theme JSON.");
        return Save(parsed);
    }

    internal static void ApplyToResources(CustomThemeConfig config, ResourceDictionary resources)
    {
        ArgumentNullException.ThrowIfNull(resources);
        var c = Normalize(config);

        var bgDeep = ParseOrDefault(c.BackgroundHex, Color.FromRgb(0x02, 0x02, 0x02));
        var surface = ParseOrDefault(c.SurfaceHex, Color.FromRgb(0x08, 0x08, 0x08));
        var card = ParseOrDefault(c.CardHex, Color.FromRgb(0x10, 0x10, 0x12));
        var accent = ParseOrDefault(c.AccentHex, Color.FromRgb(0xF4, 0xF4, 0xF5));
        var textPrimary = ParseOrDefault(c.TextPrimaryHex, Color.FromRgb(0xE4, 0xE4, 0xE7));
        var textSecondary = ParseOrDefault(c.TextSecondaryHex, Color.FromRgb(0xA3, 0xA3, 0xA3));
        var border = ParseOrDefault(c.BorderHex, Color.FromRgb(0x32, 0x32, 0x36));
        var buttonFg = GetContrastingForeground(accent);

        var cardAlpha = (byte)Math.Round(c.CardOpacity * 255);
        var topAlpha = (byte)Math.Round(Math.Clamp(c.CardOpacity + 0.04, 0.72, 0.96) * 255);
        var sideAlpha = (byte)Math.Round(Math.Clamp(c.CardOpacity, 0.70, 0.94) * 255);
        var glowAlpha = (byte)Math.Round(c.AmbientGlowOpacity * 255);
        var glowMidAlpha = (byte)Math.Round(c.AmbientGlowOpacity * 0.35 * 255);

        resources["BgDeepBrush"] = CreateFrozenBrush(bgDeep);
        resources["BgSurfaceBrush"] = CreateFrozenBrush(surface);
        resources["BgSidebarBrush"] = CreateFrozenBrush(ShiftColor(surface, -2));
        resources["BgCardBrush"] = CreateFrozenBrush(card);
        resources["BgElevatedBrush"] = CreateFrozenBrush(ShiftColor(card, 7));
        resources["BgHoverBrush"] = CreateFrozenBrush(ShiftColor(card, 14));
        resources["BgSelectedBrush"] = CreateFrozenBrush(ShiftColor(card, 22));

        resources["BorderSubtleBrush"] = CreateFrozenBrush(ShiftColor(border, -10));
        resources["BorderDefaultBrush"] = CreateFrozenBrush(border);
        resources["BorderStrongBrush"] = CreateFrozenBrush(ShiftColor(border, 18));

        resources["TextPrimaryBrush"] = CreateFrozenBrush(textPrimary);
        resources["TextSecondaryBrush"] = CreateFrozenBrush(textSecondary);
        resources["AccentMetallicBrush"] = CreateFrozenBrush(Blend(accent, textSecondary, 0.25));
        resources["AccentBrightBrush"] = CreateFrozenBrush(accent);
        resources["PrimaryButtonFgBrush"] = CreateFrozenBrush(buttonFg);

        resources["TopBarBgBrush"] = CreateFrozenBrush(Color.FromArgb(topAlpha, surface.R, surface.G, surface.B));
        resources["SidebarBgBrush"] = CreateFrozenBrush(Color.FromArgb(sideAlpha, surface.R, surface.G, surface.B));
        resources["GlassCardBorderBrush"] = CreateFrozenBrush(Color.FromArgb(0x88, border.R, border.G, border.B));

        resources["GlassCardBgBrush"] = CreateFrozenGradient(
            Color.FromArgb(cardAlpha, card.R, card.G, card.B),
            Color.FromArgb(cardAlpha, ShiftByte(card.R, 4), ShiftByte(card.G, 4), ShiftByte(card.B, 4)),
            new Point(0, 0), new Point(0.4, 1));

        resources["HeroGlassCardBgBrush"] = CreateFrozenGradient(
            Color.FromArgb(cardAlpha, card.R, card.G, card.B),
            Color.FromArgb((byte)Math.Max(140, cardAlpha - 16), bgDeep.R, bgDeep.G, bgDeep.B),
            new Point(0, 0), new Point(1, 1));

        resources["CardBackgroundGradient"] = CreateFrozenGradient(
            ShiftColor(card, 4),
            bgDeep,
            new Point(0, 0), new Point(0.8, 1));

        resources["PrimaryButtonGradient"] = CreateFrozenGradient(
            ShiftColor(accent, 12),
            Blend(accent, bgDeep, 0.14),
            new Point(0, 0), new Point(1, 1));

        resources["PrimaryButtonHoverGradient"] = CreateFrozenGradient(
            ShiftColor(accent, 24),
            accent,
            new Point(0, 0), new Point(1, 1));

        resources["AmbientGlowBrush1"] = CreateFrozenRadial(
            Color.FromArgb(glowAlpha, accent.R, accent.G, accent.B),
            Color.FromArgb(glowMidAlpha, accent.R, accent.G, accent.B),
            Color.FromArgb(0, accent.R, accent.G, accent.B));

        resources["AmbientGlowBrush2"] = CreateFrozenRadial(
            Color.FromArgb((byte)Math.Round(glowAlpha * 0.72), textPrimary.R, textPrimary.G, textPrimary.B),
            Color.FromArgb((byte)Math.Round(glowMidAlpha * 0.72), textPrimary.R, textPrimary.G, textPrimary.B),
            Color.FromArgb(0, textPrimary.R, textPrimary.G, textPrimary.B));
    }

    private static SolidColorBrush CreateFrozenBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }

    private static LinearGradientBrush CreateFrozenGradient(Color start, Color end, Point p1, Point p2)
    {
        var g = new LinearGradientBrush(start, end, p1, p2);
        g.Freeze();
        return g;
    }

    private static RadialGradientBrush CreateFrozenRadial(Color c0, Color c1, Color c2)
    {
        var r = new RadialGradientBrush
        {
            GradientStops =
            {
                new GradientStop(c0, 0.0),
                new GradientStop(c1, 0.48),
                new GradientStop(c2, 1.0)
            }
        };
        r.Freeze();
        return r;
    }

    private static Color ShiftColor(Color c, int delta) =>
        Color.FromRgb(ShiftByte(c.R, delta), ShiftByte(c.G, delta), ShiftByte(c.B, delta));

    private static byte ShiftByte(byte value, int delta) =>
        (byte)Math.Clamp(value + delta, 0, 255);

    private static Color Blend(Color a, Color b, double weightB) =>
        Color.FromRgb(
            (byte)Math.Clamp(a.R * (1 - weightB) + b.R * weightB, 0, 255),
            (byte)Math.Clamp(a.G * (1 - weightB) + b.G * weightB, 0, 255),
            (byte)Math.Clamp(a.B * (1 - weightB) + b.B * weightB, 0, 255));
}
