using System.IO;
using System.Net;
using System.Text;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record PrivacyBackupState(
    int? PreviousAllowTelemetry,
    bool AllowTelemetryExisted,
    int? PreviousAdvertisingIdEnabled,
    bool AdvertisingIdExisted,
    int? PreviousDiagTrackStart,
    bool DiagTrackExisted);

internal sealed record HostsEntry(
    int LineNumber,
    string IpAddress,
    string Hostname,
    string? Comment,
    bool IsEnabled,
    string RawLine);

internal sealed record HostsSaveResult(bool Success, string Message, string? BackupPath);

internal sealed record PrivacyStatusSnapshot(
    bool? TelemetryDisabled,
    bool? AdvertisingIdDisabled,
    bool? DiagTrackDisabled,
    bool HasBackup,
    PerfBackupState? Backup);

internal interface IPrivacyRegistryStore
{
    (bool Exists, int? Value) ReadDword(bool localMachine, string subKey, string valueName);
    bool TryWriteDword(bool localMachine, string subKey, string valueName, int value, out string? error);
    bool TryDeleteValue(bool localMachine, string subKey, string valueName, out string? error);
}

internal sealed class WindowsPrivacyRegistryStore : IPrivacyRegistryStore
{
    internal static readonly WindowsPrivacyRegistryStore Instance = new();

    public (bool Exists, int? Value) ReadDword(bool localMachine, string subKey, string valueName)
    {
        if (!OperatingSystem.IsWindows())
            return (false, null);

        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey);
            if (key is null) return (false, null);
            var raw = key.GetValue(valueName);
            if (raw is null) return (false, null);
            return raw is int i ? (true, i) : (true, Convert.ToInt32(raw));
        }
        catch
        {
            return (false, null);
        }
    }

    public bool TryWriteDword(bool localMachine, string subKey, string valueName, int value, out string? error)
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
            using var key = root.OpenSubKey(subKey, writable: true) ?? root.CreateSubKey(subKey, writable: true);
            key.SetValue(valueName, value, RegistryValueKind.DWord);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            error = localMachine
                ? "Administrator privileges are required to modify HKLM system settings."
                : $"Unable to update registry value: {ex.Message}";
            return false;
        }
    }

    public bool TryDeleteValue(bool localMachine, string subKey, string valueName, out string? error)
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
            using var key = root.OpenSubKey(subKey, writable: true);
            if (key is null) return true;
            if (key.GetValue(valueName) is not null)
                key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            error = localMachine
                ? "Administrator privileges are required to restore HKLM system settings."
                : $"Unable to delete registry value: {ex.Message}";
            return false;
        }
    }
}

internal sealed class PrivacyAndHostsManager
{
    internal const string DataCollectionSubKey = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
    internal const string AllowTelemetryValue = "AllowTelemetry";

    internal const string AdvertisingSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo";
    internal const string AdvertisingValue = "Enabled";

    internal const string DiagTrackSubKey = @"SYSTEM\CurrentControlSet\Services\DiagTrack";
    internal const string DiagTrackStartValue = "Start";

    private readonly PerformanceOptimizer _optimizer;
    private readonly IPrivacyRegistryStore _registry;
    private readonly string _hostsPath;
    private readonly string _backupDir;

    internal PrivacyAndHostsManager(
        PerformanceOptimizer? optimizer = null,
        IPrivacyRegistryStore? registryStore = null,
        string? hostsPath = null,
        string? backupDir = null)
    {
        _optimizer = optimizer ?? new PerformanceOptimizer();
        _registry = registryStore ?? WindowsPrivacyRegistryStore.Instance;
        _hostsPath = string.IsNullOrWhiteSpace(hostsPath) ? GetDefaultHostsPath() : hostsPath;
        _backupDir = string.IsNullOrWhiteSpace(backupDir) ? GetDefaultBackupDir() : backupDir;
    }

    internal static string GetDefaultHostsPath()
    {
        var sysDir = Environment.SystemDirectory;
        if (string.IsNullOrWhiteSpace(sysDir))
            sysDir = @"C:\Windows\System32";
        return Path.Combine(sysDir, "drivers", "etc", "hosts");
    }

    internal static string GetDefaultBackupDir() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "backups");

    internal PrivacyStatusSnapshot GetPrivacyStatus()
    {
        var (telExists, telVal) = _registry.ReadDword(localMachine: true, DataCollectionSubKey, AllowTelemetryValue);
        var (adExists, adVal) = _registry.ReadDword(localMachine: false, AdvertisingSubKey, AdvertisingValue);
        var (diagExists, diagVal) = _registry.ReadDword(localMachine: true, DiagTrackSubKey, DiagTrackStartValue);
        var backup = _optimizer.ReadBackup();

        return new PrivacyStatusSnapshot(
            TelemetryDisabled: telExists ? telVal == 0 : null,
            AdvertisingIdDisabled: adExists ? adVal == 0 : null,
            DiagTrackDisabled: diagExists ? diagVal == 4 : null,
            HasBackup: backup?.PrivacyBackup is not null || backup is not null,
            Backup: backup);
    }

    internal PerfOperationOutcome DisableWindowsTelemetry(bool disable = true)
    {
        EnsurePrivacyBackupSaved();
        var target = disable ? 0 : 1;
        if (!_registry.TryWriteDword(localMachine: true, DataCollectionSubKey, AllowTelemetryValue, target, out var err))
            return new(false, err ?? "Failed to update Windows Telemetry setting.");

        return new(true, disable
            ? "Windows Telemetry policy set to Security/Off (AllowTelemetry = 0)."
            : "Windows Telemetry policy set to Basic (AllowTelemetry = 1).");
    }

    internal PerfOperationOutcome DisableAdvertisingId(bool disable = true)
    {
        EnsurePrivacyBackupSaved();
        var target = disable ? 0 : 1;
        if (!_registry.TryWriteDword(localMachine: false, AdvertisingSubKey, AdvertisingValue, target, out var err))
            return new(false, err ?? "Failed to update Advertising ID setting.");

        return new(true, disable
            ? "Windows Advertising ID disabled (Enabled = 0)."
            : "Windows Advertising ID enabled (Enabled = 1).");
    }

    internal PerfOperationOutcome DisableDiagTrackService(bool disable = true)
    {
        EnsurePrivacyBackupSaved();
        var target = disable ? 4 : 2;
        if (!_registry.TryWriteDword(localMachine: true, DiagTrackSubKey, DiagTrackStartValue, target, out var err))
            return new(false, err ?? "Failed to update DiagTrack service startup mode.");

        return new(true, disable
            ? "Connected User Experiences and Telemetry (DiagTrack) service set to Disabled (Start = 4)."
            : "Connected User Experiences and Telemetry (DiagTrack) service set to Automatic (Start = 2).");
    }

    internal PerfOperationOutcome RestorePrivacyDefaults()
    {
        var backup = _optimizer.ReadBackup();
        if (backup?.PrivacyBackup is null)
            return new(false, "No saved privacy baseline found in perf-backup.json.");

        var (ok, notes) = RestorePrivacyState(backup.PrivacyBackup, _registry);
        return new(ok, notes.Count > 0
            ? $"Privacy & telemetry settings restored ({string.Join(", ", notes)})."
            : "Could not restore saved privacy settings.");
    }

    internal static PrivacyBackupState CaptureCurrentPrivacyState(IPrivacyRegistryStore? store = null)
    {
        var reg = store ?? WindowsPrivacyRegistryStore.Instance;
        var (telExists, telVal) = reg.ReadDword(localMachine: true, DataCollectionSubKey, AllowTelemetryValue);
        var (adExists, adVal) = reg.ReadDword(localMachine: false, AdvertisingSubKey, AdvertisingValue);
        var (diagExists, diagVal) = reg.ReadDword(localMachine: true, DiagTrackSubKey, DiagTrackStartValue);

        return new PrivacyBackupState(
            PreviousAllowTelemetry: telVal,
            AllowTelemetryExisted: telExists,
            PreviousAdvertisingIdEnabled: adVal,
            AdvertisingIdExisted: adExists,
            PreviousDiagTrackStart: diagVal,
            DiagTrackExisted: diagExists);
    }

    internal static (bool Success, List<string> RestoredItems) RestorePrivacyState(
        PrivacyBackupState backup,
        IPrivacyRegistryStore? store = null)
    {
        ArgumentNullException.ThrowIfNull(backup);
        var reg = store ?? WindowsPrivacyRegistryStore.Instance;
        var restored = new List<string>();
        var okAll = true;

        if (backup.AllowTelemetryExisted && backup.PreviousAllowTelemetry is int prevTel)
        {
            if (reg.TryWriteDword(localMachine: true, DataCollectionSubKey, AllowTelemetryValue, prevTel, out _))
                restored.Add("AllowTelemetry");
            else
                okAll = false;
        }
        else if (!backup.AllowTelemetryExisted)
        {
            if (reg.TryDeleteValue(localMachine: true, DataCollectionSubKey, AllowTelemetryValue, out _))
                restored.Add("AllowTelemetry");
            else
                okAll = false;
        }

        if (backup.AdvertisingIdExisted && backup.PreviousAdvertisingIdEnabled is int prevAd)
        {
            if (reg.TryWriteDword(localMachine: false, AdvertisingSubKey, AdvertisingValue, prevAd, out _))
                restored.Add("AdvertisingId");
            else
                okAll = false;
        }
        else if (!backup.AdvertisingIdExisted)
        {
            if (reg.TryDeleteValue(localMachine: false, AdvertisingSubKey, AdvertisingValue, out _))
                restored.Add("AdvertisingId");
            else
                okAll = false;
        }

        if (backup.DiagTrackExisted && backup.PreviousDiagTrackStart is int prevDiag)
        {
            if (reg.TryWriteDword(localMachine: true, DiagTrackSubKey, DiagTrackStartValue, prevDiag, out _))
                restored.Add("DiagTrack");
            else
                okAll = false;
        }
        else if (!backup.DiagTrackExisted)
        {
            if (reg.TryDeleteValue(localMachine: true, DiagTrackSubKey, DiagTrackStartValue, out _))
                restored.Add("DiagTrack");
            else
                okAll = false;
        }

        return (okAll, restored);
    }

    internal List<HostsEntry> ReadHostsEntries() => ReadHostsEntries(_hostsPath);

    internal static List<HostsEntry> ReadHostsEntries(string? hostsPath)
    {
        var path = string.IsNullOrWhiteSpace(hostsPath) ? GetDefaultHostsPath() : hostsPath;
        if (!File.Exists(path))
            return [];

        string[] lines;
        try
        {
            lines = File.ReadAllLines(path, Encoding.UTF8);
        }
        catch
        {
            return [];
        }

        var entries = new List<HostsEntry>();
        for (var i = 0; i < lines.Length; i++)
        {
            var raw = lines[i];
            var trimmed = raw.Trim();
            if (string.IsNullOrEmpty(trimmed))
                continue;

            var isEnabled = true;
            var body = trimmed;
            if (trimmed.StartsWith('#'))
            {
                isEnabled = false;
                body = trimmed.TrimStart('#').TrimStart();
            }

            if (string.IsNullOrWhiteSpace(body))
                continue;

            string? comment = null;
            var commentIdx = body.IndexOf('#');
            if (commentIdx >= 0)
            {
                comment = body[(commentIdx + 1)..].Trim();
                if (comment.Length == 0) comment = null;
                body = body[..commentIdx].Trim();
            }

            var tokens = body.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2)
                continue;

            if (!IPAddress.TryParse(tokens[0], out var ip))
                continue;

            var ipText = ip.ToString();
            for (var h = 1; h < tokens.Length; h++)
            {
                var host = tokens[h].Trim();
                if (!IsValidHostnameToken(host))
                    continue;

                entries.Add(new HostsEntry(
                    LineNumber: i + 1,
                    IpAddress: ipText,
                    Hostname: host,
                    Comment: comment,
                    IsEnabled: isEnabled,
                    RawLine: raw));
            }
        }

        return entries;
    }

    internal HostsSaveResult SaveHostsWithBackup(IEnumerable<HostsEntry> entries) =>
        SaveHostsWithBackup(entries, _hostsPath, _backupDir);

    internal static HostsSaveResult SaveHostsWithBackup(
        IEnumerable<HostsEntry> entries,
        string? hostsPath,
        string? backupDir)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var targetHosts = string.IsNullOrWhiteSpace(hostsPath) ? GetDefaultHostsPath() : hostsPath;
        var targetBackupDir = string.IsNullOrWhiteSpace(backupDir) ? GetDefaultBackupDir() : backupDir;

        var entryList = entries.ToList();
        foreach (var entry in entryList)
        {
            if (string.IsNullOrWhiteSpace(entry.IpAddress) || !IPAddress.TryParse(entry.IpAddress.Trim(), out _))
                return new(false, $"Invalid IP address in HOSTS entry: '{entry.IpAddress}'.", null);

            if (!IsValidHostnameToken(entry.Hostname))
                return new(false, $"Invalid hostname in HOSTS entry: '{entry.Hostname}'.", null);
        }

        if (IsExistingReparsePoint(targetHosts) ||
            IsExistingReparsePoint(Path.GetDirectoryName(targetHosts)) ||
            IsExistingReparsePoint(targetBackupDir))
        {
            return new(false, "Refusing to modify HOSTS or backup directory because a symbolic link or junction was detected.", null);
        }

        string? backupPath = null;
        try
        {
            Directory.CreateDirectory(targetBackupDir);
            backupPath = Path.Combine(
                targetBackupDir,
                $"hosts-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss-fff}-{Guid.NewGuid().ToString("N")[..6]}.bak");

            var existingContent = File.Exists(targetHosts)
                ? File.ReadAllText(targetHosts, Encoding.UTF8)
                : string.Empty;

            File.WriteAllText(backupPath, existingContent, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(false, $"Could not create HOSTS backup before editing: {ex.Message}", null);
        }

        var sb = new StringBuilder();
        sb.AppendLine("# Copyright (c) Fosheptic Local Hosts Manager");
        sb.AppendLine($"# Last updated: {DateTimeOffset.UtcNow:O}");
        foreach (var entry in entryList)
        {
            var ip = entry.IpAddress.Trim();
            var host = entry.Hostname.Trim();
            var comment = string.IsNullOrWhiteSpace(entry.Comment)
                ? string.Empty
                : " # " + entry.Comment.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal).Trim();
            var prefix = entry.IsEnabled ? string.Empty : "# ";
            sb.AppendLine($"{prefix}{ip}\t{host}{comment}");
        }

        try
        {
            var parent = Path.GetDirectoryName(targetHosts);
            if (!string.IsNullOrWhiteSpace(parent))
                Directory.CreateDirectory(parent);

            var tmp = targetHosts + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.Move(tmp, targetHosts, overwrite: true);
            }
            finally
            {
                if (File.Exists(tmp))
                {
                    try { File.Delete(tmp); } catch { }
                }
            }

            return new(true, $"HOSTS saved ({entryList.Count} entries). Backup created.", backupPath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new(false, $"Administrator privileges are required to update HOSTS ({ex.Message}).", backupPath);
        }
    }

    internal static bool IsExistingReparsePoint(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        try
        {
            if (!File.Exists(path) && !Directory.Exists(path))
                return false;
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return true;
        }
    }

    internal static bool IsValidHostnameToken(string? hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname))
            return false;

        var s = hostname.Trim();
        if (s.Length > 253 || s.Contains('\r') || s.Contains('\n') || s.Contains(' ') || s.Contains('\t') || s.Contains('#'))
            return false;

        foreach (var ch in s)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_'))
                return false;
        }
        return true;
    }

    private void EnsurePrivacyBackupSaved()
    {
        var existing = _optimizer.ReadBackup();
        if (existing is null)
        {
            var backup = _optimizer.CaptureAndSaveBackup(overwrite: false);
            if (backup.PrivacyBackup is null)
            {
                var updated = backup with { PrivacyBackup = CaptureCurrentPrivacyState(_registry) };
                _optimizer.WriteBackup(updated);
            }
            else if (!ReferenceEquals(_registry, WindowsPrivacyRegistryStore.Instance))
            {
                var updated = backup with { PrivacyBackup = CaptureCurrentPrivacyState(_registry) };
                _optimizer.WriteBackup(updated);
            }
            return;
        }

        if (existing.PrivacyBackup is null)
        {
            var updated = existing with { PrivacyBackup = CaptureCurrentPrivacyState(_registry) };
            _optimizer.WriteBackup(updated);
        }
    }
}
