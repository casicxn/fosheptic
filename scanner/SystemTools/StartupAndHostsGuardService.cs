using System.IO;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record StartupGuardItem(
    string Hive,
    string SubKeyPath,
    string ValueName,
    string Command);

internal sealed record GuardBaselineSnapshot(
    DateTimeOffset CapturedAtUtc,
    IReadOnlyList<StartupGuardItem> StartupEntries,
    IReadOnlyList<string> HostsLines,
    string RawHostsContent);

internal sealed record GuardChangeReport(
    bool HasBaseline,
    IReadOnlyList<StartupGuardItem> NewStartupEntries,
    bool HostsModified,
    IReadOnlyList<string> AddedHostsLines,
    IReadOnlyList<string> RemovedHostsLines);

internal sealed record GuardActionResult(
    bool Success,
    string Message);

internal interface IGuardRegistryStore
{
    IReadOnlyList<(string ValueName, string Command)> ReadRunValues(bool localMachine, string subKeyPath);
    bool TryDeleteValue(bool localMachine, string subKeyPath, string valueName, out string? error);
}

internal sealed class WindowsGuardRegistryStore : IGuardRegistryStore
{
    internal static readonly WindowsGuardRegistryStore Instance = new();

    public IReadOnlyList<(string ValueName, string Command)> ReadRunValues(bool localMachine, string subKeyPath)
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var list = new List<(string, string)>();
        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKeyPath);
            if (key is null)
                return list;

            foreach (var name in key.GetValueNames())
            {
                if (string.IsNullOrWhiteSpace(name))
                    continue;

                var val = key.GetValue(name)?.ToString() ?? string.Empty;
                list.Add((name, val));
            }
        }
        catch
        {
            // Ignore restricted registry reads
        }

        return list;
    }

    public bool TryDeleteValue(bool localMachine, string subKeyPath, string valueName, out string? error)
    {
        error = null;
        if (!OperatingSystem.IsWindows())
        {
            error = "Supported on Windows only.";
            return false;
        }

        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKeyPath, writable: true);
            if (key is null)
                return true;

            if (key.GetValue(valueName) is not null)
                key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}

internal sealed class StartupAndHostsGuardService
{
    internal const string RunSubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    internal const string HklmRunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private readonly IGuardRegistryStore _registry;
    private readonly string _baselinePath;
    private readonly string _hostsPath;
    private readonly string _hostsBackupPath;

    internal StartupAndHostsGuardService(
        IGuardRegistryStore? registryStore = null,
        string? baselinePath = null,
        string? hostsPath = null,
        string? hostsBackupPath = null)
    {
        _registry = registryStore ?? WindowsGuardRegistryStore.Instance;

        var foshepticAppData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FOSHEPTIC");

        _baselinePath = string.IsNullOrWhiteSpace(baselinePath)
            ? Path.Combine(foshepticAppData, "startup-hosts-baseline.json")
            : Path.GetFullPath(baselinePath);

        _hostsPath = string.IsNullOrWhiteSpace(hostsPath)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "drivers",
                "etc",
                "hosts")
            : Path.GetFullPath(hostsPath);

        _hostsBackupPath = string.IsNullOrWhiteSpace(hostsBackupPath)
            ? Path.Combine(foshepticAppData, "hosts-guard-backup.txt")
            : Path.GetFullPath(hostsBackupPath);
    }

    internal GuardBaselineSnapshot CaptureBaseline()
    {
        var entries = ReadCurrentStartupEntries();
        var rawHosts = ReadRawHosts();
        var hostsLines = ParseNonCommentHostsLines(rawHosts);

        var snapshot = new GuardBaselineSnapshot(
            CapturedAtUtc: DateTimeOffset.UtcNow,
            StartupEntries: entries,
            HostsLines: hostsLines,
            RawHostsContent: rawHosts);

        var baselineDir = Path.GetDirectoryName(_baselinePath);
        if (!string.IsNullOrEmpty(baselineDir))
            Directory.CreateDirectory(baselineDir);
        File.WriteAllText(_baselinePath, JsonSerializer.Serialize(snapshot, JsonOptions));

        var backupDir = Path.GetDirectoryName(_hostsBackupPath);
        if (!string.IsNullOrEmpty(backupDir))
            Directory.CreateDirectory(backupDir);
        File.WriteAllText(_hostsBackupPath, rawHosts);

        return snapshot;
    }

    internal GuardBaselineSnapshot? LoadBaseline()
    {
        if (!File.Exists(_baselinePath))
            return null;

        try
        {
            var json = File.ReadAllText(_baselinePath);
            return JsonSerializer.Deserialize<GuardBaselineSnapshot>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    internal GuardChangeReport CheckForChanges()
    {
        var baseline = LoadBaseline();
        if (baseline is null)
            return new GuardChangeReport(false, [], false, [], []);

        var currentEntries = ReadCurrentStartupEntries();
        var baselineSet = new HashSet<string>(
            baseline.StartupEntries.Select(BuildEntryKey),
            StringComparer.OrdinalIgnoreCase);

        var newEntries = currentEntries
            .Where(e => !baselineSet.Contains(BuildEntryKey(e)))
            .ToList();

        var currentHostsLines = ParseNonCommentHostsLines(ReadRawHosts());
        var baselineHostsSet = new HashSet<string>(baseline.HostsLines, StringComparer.OrdinalIgnoreCase);
        var currentHostsSet = new HashSet<string>(currentHostsLines, StringComparer.OrdinalIgnoreCase);

        var addedHosts = currentHostsLines
            .Where(l => !baselineHostsSet.Contains(l))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var removedHosts = baseline.HostsLines
            .Where(l => !currentHostsSet.Contains(l))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var hostsModified = addedHosts.Count > 0 || removedHosts.Count > 0;
        return new GuardChangeReport(true, newEntries, hostsModified, addedHosts, removedHosts);
    }

    internal GuardActionResult BlockStartupEntry(StartupGuardItem item)
    {
        ArgumentNullException.ThrowIfNull(item);

        var isHklm = item.Hive.Equals("HKLM", StringComparison.OrdinalIgnoreCase);
        var subKey = string.IsNullOrWhiteSpace(item.SubKeyPath)
            ? (isHklm ? HklmRunSubKey : RunSubKey)
            : item.SubKeyPath;

        if (!_registry.TryDeleteValue(isHklm, subKey, item.ValueName, out var err))
        {
            return new GuardActionResult(false, $"Failed to remove startup entry '{item.ValueName}': {err}");
        }

        return new GuardActionResult(true, $"Removed unauthorized startup entry '{item.ValueName}' from {item.Hive}.");
    }

    internal GuardActionResult RestoreHostsBackup()
    {
        string? backupContent = null;
        if (File.Exists(_hostsBackupPath))
        {
            backupContent = File.ReadAllText(_hostsBackupPath);
        }
        else
        {
            backupContent = LoadBaseline()?.RawHostsContent;
        }

        if (backupContent is null)
            return new GuardActionResult(false, "No hosts baseline backup was found.");

        try
        {
            var dir = Path.GetDirectoryName(_hostsPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            File.WriteAllText(_hostsPath, backupContent);
            return new GuardActionResult(true, "Restored hosts file from guard backup.");
        }
        catch (Exception ex)
        {
            return new GuardActionResult(false, $"Failed to restore hosts file: {ex.Message}");
        }
    }

    internal static IReadOnlyList<string> ParseNonCommentHostsLines(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
            return [];

        var result = new List<string>();
        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var hashIdx = line.IndexOf('#');
            var stripped = (hashIdx >= 0 ? line[..hashIdx] : line).Trim();
            if (stripped.Length == 0)
                continue;

            var normalized = string.Join(' ', stripped.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            if (normalized.Length > 0)
                result.Add(normalized);
        }

        return result;
    }

    private IReadOnlyList<StartupGuardItem> ReadCurrentStartupEntries()
    {
        var items = new List<StartupGuardItem>();

        foreach (var (name, cmd) in _registry.ReadRunValues(false, RunSubKey))
            items.Add(new StartupGuardItem("HKCU", RunSubKey, name, cmd));

        foreach (var (name, cmd) in _registry.ReadRunValues(true, HklmRunSubKey))
            items.Add(new StartupGuardItem("HKLM", HklmRunSubKey, name, cmd));

        return items;
    }

    private string ReadRawHosts()
    {
        try
        {
            return File.Exists(_hostsPath) ? File.ReadAllText(_hostsPath) : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string BuildEntryKey(StartupGuardItem item) =>
        $"{item.Hive}|{item.SubKeyPath}|{item.ValueName}|{item.Command}";
}
