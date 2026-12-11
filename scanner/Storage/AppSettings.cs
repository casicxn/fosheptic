using System.IO;
using System.Text.Json;

namespace Fosheptic.Scanner.Storage;

internal sealed record AppSettingsData
{
    public string Language { get; init; } = "en";
    public bool MinimizeToTray { get; init; } = true;
    public bool AutoRamCleanEnabled { get; init; } = false;
    public int AutoRamThresholdPercent { get; init; } = 75;
    public int AutoRamIntervalMinutes { get; init; } = 15;
    public bool AutoTempCleanOnStartup { get; init; } = false;
    public bool AutoTrimIdleProcesses { get; init; } = false;
    public bool SimpleMode { get; init; } = true;
    public bool CheckUpdatesOnStartup { get; set; } = false;
    public bool StartWithWindowsInTray { get; init; } = false;
    public bool ProtectGameShaderCaches { get; init; } = true;
    public bool EnableCommandDock { get; init; } = true;
    public IReadOnlyList<string> ExcludedCacheEntries { get; init; } = [];

    public AppSettingsData() { }

    internal AppSettingsData(string language)
    {
        Language = language;
    }

    public bool Equals(AppSettingsData? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return string.Equals(Language, other.Language, StringComparison.Ordinal) &&
               MinimizeToTray == other.MinimizeToTray &&
               AutoRamCleanEnabled == other.AutoRamCleanEnabled &&
               AutoRamThresholdPercent == other.AutoRamThresholdPercent &&
               AutoRamIntervalMinutes == other.AutoRamIntervalMinutes &&
               AutoTempCleanOnStartup == other.AutoTempCleanOnStartup &&
               AutoTrimIdleProcesses == other.AutoTrimIdleProcesses &&
               SimpleMode == other.SimpleMode &&
               CheckUpdatesOnStartup == other.CheckUpdatesOnStartup &&
               StartWithWindowsInTray == other.StartWithWindowsInTray &&
               ProtectGameShaderCaches == other.ProtectGameShaderCaches &&
               EnableCommandDock == other.EnableCommandDock &&
               (ExcludedCacheEntries ?? []).SequenceEqual(other.ExcludedCacheEntries ?? [], StringComparer.Ordinal);
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Language);
        hash.Add(MinimizeToTray);
        hash.Add(AutoRamCleanEnabled);
        hash.Add(AutoRamThresholdPercent);
        hash.Add(AutoRamIntervalMinutes);
        hash.Add(AutoTempCleanOnStartup);
        hash.Add(AutoTrimIdleProcesses);
        hash.Add(SimpleMode);
        hash.Add(CheckUpdatesOnStartup);
        hash.Add(StartWithWindowsInTray);
        hash.Add(ProtectGameShaderCaches);
        hash.Add(EnableCommandDock);
        foreach (var entry in ExcludedCacheEntries ?? [])
            hash.Add(entry, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}

internal sealed class AppSettings
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    internal string FilePath { get; }

    internal AppSettings(string? filePath = null)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "settings.json")
            : filePath;
    }

    internal AppSettingsData Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return new AppSettingsData();
            using var stream = File.OpenRead(FilePath);
            var data = JsonSerializer.Deserialize<AppSettingsData>(stream, JsonOptions);
            return Normalize(data);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new AppSettingsData();
        }
    }

    internal AppSettingsData Save(AppSettingsData settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var normalized = Normalize(settings);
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

    internal AppSettingsData Update(Func<AppSettingsData, AppSettingsData> updater)
    {
        ArgumentNullException.ThrowIfNull(updater);
        return Save(updater(Load()));
    }

    internal string GetLanguage() => Load().Language;

    internal void SetLanguage(string language) => Save(Load() with { Language = NormalizeLanguage(language) });

    private static AppSettingsData Normalize(AppSettingsData? data)
    {
        if (data is null) return new AppSettingsData();
        return data with
        {
            Language = NormalizeLanguage(data.Language),
            AutoRamThresholdPercent = Math.Clamp(data.AutoRamThresholdPercent is > 0 ? data.AutoRamThresholdPercent : 75, 50, 95),
            AutoRamIntervalMinutes = Math.Clamp(data.AutoRamIntervalMinutes is > 0 ? data.AutoRamIntervalMinutes : 15, 5, 120),
            ExcludedCacheEntries = SystemTools.CacheExclusionPolicy.NormalizeExclusions(data.ExcludedCacheEntries)
        };
    }

    private static string NormalizeLanguage(string? lang) =>
        string.Equals(lang?.Trim(), "tr", StringComparison.OrdinalIgnoreCase) ? "tr" : "en";
}
