using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal static class WindowsAutoStartService
{
    private const string RunSubKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "Fosheptic";

    private static readonly HashSet<string> CliFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--scan",
        "--diff-baseline",
        "--help",
        "-h",
        "/?",
        "--export-json",
        "--redact"
    };

    public static string BuildStartupCommand(string exePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);
        return $"\"{exePath.Trim().Trim('"')}\" --tray";
    }

    public static bool HasTrayArgument(string[]? args)
    {
        if (args is null || args.Length == 0)
            return false;

        var hasTray = false;
        foreach (var raw in args)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var trimmed = raw.Trim();
            if (CliFlags.Contains(trimmed))
                return false;
            if (string.Equals(trimmed, "--tray", StringComparison.OrdinalIgnoreCase))
                hasTray = true;
        }
        return hasTray;
    }

    public static bool IsEnabled()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunSubKeyPath, writable: false);
            var val = key?.GetValue(ValueName) as string;
            return !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static bool SetEnabled(bool enabled, string? exePath = null)
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunSubKeyPath, writable: true);
            if (key is null)
                return false;

            if (!enabled)
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
                return true;
            }

            var targetExe = string.IsNullOrWhiteSpace(exePath) ? Environment.ProcessPath : exePath;
            if (string.IsNullOrWhiteSpace(targetExe))
                return false;

            key.SetValue(ValueName, BuildStartupCommand(targetExe), RegistryValueKind.String);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
