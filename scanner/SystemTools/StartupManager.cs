using System.IO;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record StartupEntry(
    string Id,
    string Name,
    string Command,
    string ExecutablePath,
    string RegistryRoot,
    string RegistrySubKey,
    bool Enabled,
    string SignatureStatus);

internal static class StartupManager
{
    private const string RunSubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedRunSubKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

    internal static IReadOnlyList<StartupEntry> ListEntries()
    {
        if (!OperatingSystem.IsWindows()) return [];
        var list = new List<StartupEntry>();
        ReadHive(Registry.CurrentUser, "HKCU", list);
        ReadHive(Registry.LocalMachine, "HKLM", list);
        return list.OrderBy(e => e.RegistryRoot, StringComparer.Ordinal).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    internal static bool SetEnabled(StartupEntry entry, bool enabled)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(entry.Name)) return false;

        var hive = string.Equals(entry.RegistryRoot, "HKLM", StringComparison.OrdinalIgnoreCase)
            ? Registry.LocalMachine
            : Registry.CurrentUser;

        try
        {
            using var approved = hive.CreateSubKey(ApprovedRunSubKey, writable: true);
            approved.SetValue(entry.Name, BuildStartupApprovedBytes(enabled), RegistryValueKind.Binary);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return false;
        }
    }

    internal static bool ParseStartupApprovedEnabled(byte[]? bytes)
    {
        if (bytes is null || bytes.Length == 0) return true;
        // Standard Windows StartupApproved flags: 0x02 / 0x06 = enabled, odd (0x03 / 0x05 / 0x01) = disabled.
        return (bytes[0] & 0x01) == 0;
    }

    internal static byte[] BuildStartupApprovedBytes(bool enabled)
    {
        var bytes = new byte[12];
        bytes[0] = enabled ? (byte)0x02 : (byte)0x03;
        return bytes;
    }

    internal static string ExtractExecutablePath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return string.Empty;
        var expanded = Environment.ExpandEnvironmentVariables(command.Trim());
        if (expanded.StartsWith('"'))
        {
            var end = expanded.IndexOf('"', 1);
            if (end > 1) return expanded[1..end].Trim();
        }
        var exeIdx = expanded.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
            return expanded[..(exeIdx + 4)].Trim('"', ' ');
        var space = expanded.IndexOf(' ');
        return (space > 0 ? expanded[..space] : expanded).Trim('"', ' ');
    }

    private static void ReadHive(RegistryKey root, string rootName, List<StartupEntry> output)
    {
        try
        {
            using var runKey = root.OpenSubKey(RunSubKey);
            if (runKey is null) return;
            using var approvedKey = root.OpenSubKey(ApprovedRunSubKey);

            foreach (var name in runKey.GetValueNames())
            {
                if (string.IsNullOrWhiteSpace(name)) continue;
                var cmd = runKey.GetValue(name)?.ToString();
                if (string.IsNullOrWhiteSpace(cmd)) continue;
                var exe = ExtractExecutablePath(cmd);
                var approvedBytes = approvedKey?.GetValue(name) as byte[];
                var enabled = ParseStartupApprovedEnabled(approvedBytes);
                var sig = File.Exists(exe) ? FileTrust.Check(exe) : "unavailable";
                output.Add(new($"{rootName}:{name}", name, cmd, exe, rootName, RunSubKey, enabled, sig));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
    }
}
