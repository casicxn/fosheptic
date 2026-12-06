using System.Buffers.Binary;
using System.IO;
using System.Management;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record IfeoHijackEntry(
    string RegistryHive,
    string SubKeyPath,
    string ExecutableName,
    string HijackType,
    string ValueName,
    string ValueData);

internal sealed record WmiSubscriptionEntry(
    string ClassName,
    string Name,
    string RelativePath,
    string Detail,
    bool IsSuspicious,
    string Reason);

internal sealed record WinlogonHijackEntry(
    string ValueName,
    string CurrentValue,
    string ExpectedDefault,
    string Reason);

internal sealed record AppInitDllEntry(
    string SubKeyPath,
    string DllList,
    int? LoadAppInitDlls,
    string Reason);

internal sealed record BrowserShortcutHijackEntry(
    string ShortcutPath,
    string BrowserName,
    string TargetPath,
    string Arguments,
    IReadOnlyList<string> DetectedFlags);

internal sealed record BrowserPolicyHijackEntry(
    string Hive,
    string BrowserName,
    string SubKeyPath,
    string ValueName,
    string ValueData,
    string Reason);

internal sealed record PersistenceAuditReport(
    IReadOnlyList<IfeoHijackEntry> IfeoHijacks,
    IReadOnlyList<WmiSubscriptionEntry> WmiSubscriptions,
    IReadOnlyList<WinlogonHijackEntry> WinlogonHijacks,
    IReadOnlyList<AppInitDllEntry> AppInitDlls,
    IReadOnlyList<BrowserShortcutHijackEntry> BrowserShortcutHijacks,
    IReadOnlyList<BrowserPolicyHijackEntry> BrowserPolicyHijacks)
{
    internal int TotalFindings =>
        IfeoHijacks.Count +
        WmiSubscriptions.Count(static w => w.IsSuspicious) +
        WinlogonHijacks.Count +
        AppInitDlls.Count +
        BrowserShortcutHijacks.Count +
        BrowserPolicyHijacks.Count;
}

internal sealed record PersistenceRestoreResult(
    bool Success,
    int RestoredCount,
    string Message,
    string? BackupPath);

internal interface IPersistenceRegistryStore
{
    IReadOnlyList<string> GetSubKeyNames(bool localMachine, string subKeyPath);
    IReadOnlyList<string> GetValueNames(bool localMachine, string subKeyPath);
    string? ReadString(bool localMachine, string subKeyPath, string valueName);
    int? ReadDword(bool localMachine, string subKeyPath, string valueName);
    bool TrySetString(bool localMachine, string subKeyPath, string valueName, string value, out string? error);
    bool TrySetDword(bool localMachine, string subKeyPath, string valueName, int value, out string? error);
    bool TryDeleteValue(bool localMachine, string subKeyPath, string valueName, out string? error);
}

internal sealed class WindowsPersistenceRegistryStore : IPersistenceRegistryStore
{
    internal static readonly WindowsPersistenceRegistryStore Instance = new();

    public IReadOnlyList<string> GetSubKeyNames(bool localMachine, string subKeyPath)
    {
        if (!OperatingSystem.IsWindows()) return [];
        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKeyPath);
            return key?.GetSubKeyNames() ?? [];
        }
        catch
        {
            return [];
        }
    }

    public IReadOnlyList<string> GetValueNames(bool localMachine, string subKeyPath)
    {
        if (!OperatingSystem.IsWindows()) return [];
        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKeyPath);
            return key?.GetValueNames() ?? [];
        }
        catch
        {
            return [];
        }
    }

    public string? ReadString(bool localMachine, string subKeyPath, string valueName)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKeyPath);
            return key?.GetValue(valueName)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    public int? ReadDword(bool localMachine, string subKeyPath, string valueName)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKeyPath);
            var raw = key?.GetValue(valueName);
            return raw is null ? null : Convert.ToInt32(raw);
        }
        catch
        {
            return null;
        }
    }

    public bool TrySetString(bool localMachine, string subKeyPath, string valueName, string value, out string? error)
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
            using var key = root.OpenSubKey(subKeyPath, writable: true) ?? root.CreateSubKey(subKeyPath, writable: true);
            key.SetValue(valueName, value, RegistryValueKind.String);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public bool TrySetDword(bool localMachine, string subKeyPath, string valueName, int value, out string? error)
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
            using var key = root.OpenSubKey(subKeyPath, writable: true) ?? root.CreateSubKey(subKeyPath, writable: true);
            key.SetValue(valueName, value, RegistryValueKind.DWord);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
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
            if (key is null) return true;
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

internal sealed class PersistenceAndHijackCleaner
{
    internal const string IfeoSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    internal const string IfeoWow64SubKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    internal const string SilentProcessExitSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
    internal const string WinlogonSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    internal const string AppInitSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    internal const string AppInitWow64SubKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows";

    internal const string DefaultWinlogonShell = "explorer.exe";
    internal const string DefaultWinlogonUserinit = @"C:\Windows\system32\userinit.exe,";

    private static readonly (string BrowserName, string PolicySubKey)[] BrowserPolicyTargets =
    [
        ("Chrome", @"SOFTWARE\Policies\Google\Chrome"),
        ("Edge", @"SOFTWARE\Policies\Microsoft\Edge"),
        ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave")
    ];

    private static readonly string[] SuspiciousPolicyValues =
    [
        "ExtensionInstallForcelist",
        "ProxyMode",
        "ProxyServer",
        "ProxyPacUrl",
        "HomepageLocation",
        "RestoreOnStartupURLs"
    ];

    private static readonly string[] SuspiciousBrowserFlags =
    [
        "--load-extension",
        "--proxy-server",
        "--proxy-pac-url",
        "--disable-web-security",
        "--ignore-certificate-errors",
        "--remote-debugging-port"
    ];

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private readonly IPersistenceRegistryStore _registry;
    private readonly string _backupDir;

    internal PersistenceAndHijackCleaner(
        IPersistenceRegistryStore? registryStore = null,
        string? backupDir = null)
    {
        _registry = registryStore ?? WindowsPersistenceRegistryStore.Instance;
        _backupDir = string.IsNullOrWhiteSpace(backupDir)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Fosheptic",
                "Backups")
            : Path.GetFullPath(backupDir);
    }

    internal PersistenceAuditReport ScanAll(IEnumerable<string>? shortcutDirectoriesOverride = null)
    {
        return new PersistenceAuditReport(
            IfeoHijacks: DetectIfeoHijacks(),
            WmiSubscriptions: DetectWmiSubscriptions(),
            WinlogonHijacks: DetectWinlogonHijacks(),
            AppInitDlls: DetectAppInitDlls(),
            BrowserShortcutHijacks: DetectBrowserShortcutHijacks(shortcutDirectoriesOverride),
            BrowserPolicyHijacks: DetectBrowserPolicyHijacks());
    }

    internal IReadOnlyList<IfeoHijackEntry> DetectIfeoHijacks()
    {
        var findings = new List<IfeoHijackEntry>();

        foreach (var baseSubKey in new[] { IfeoSubKey, IfeoWow64SubKey })
        {
            foreach (var exeName in _registry.GetSubKeyNames(true, baseSubKey))
            {
                var fullSubKey = $@"{baseSubKey}\{exeName}";
                var debugger = _registry.ReadString(true, fullSubKey, "Debugger");
                if (!string.IsNullOrWhiteSpace(debugger))
                {
                    findings.Add(new IfeoHijackEntry(
                        "HKLM",
                        fullSubKey,
                        exeName,
                        "IFEO Debugger",
                        "Debugger",
                        debugger.Trim()));
                }
            }
        }

        foreach (var exeName in _registry.GetSubKeyNames(true, SilentProcessExitSubKey))
        {
            var fullSubKey = $@"{SilentProcessExitSubKey}\{exeName}";
            var monitor = _registry.ReadString(true, fullSubKey, "MonitorProcess");
            if (!string.IsNullOrWhiteSpace(monitor))
            {
                findings.Add(new IfeoHijackEntry(
                    "HKLM",
                    fullSubKey,
                    exeName,
                    "SilentProcessExit",
                    "MonitorProcess",
                    monitor.Trim()));
            }
        }

        return findings;
    }

    internal PersistenceRestoreResult CleanIfeoHijacks(IReadOnlyList<IfeoHijackEntry> entries)
    {
        if (entries.Count == 0)
            return new PersistenceRestoreResult(true, 0, "No IFEO or SilentProcessExit hijacks to clean.", null);

        var backupPath = WriteBackup("ifeo-backup", entries);
        var cleaned = 0;
        var errors = new List<string>();

        foreach (var entry in entries)
        {
            if (_registry.TryDeleteValue(true, entry.SubKeyPath, entry.ValueName, out var err))
            {
                cleaned++;
                if (entry.HijackType == "SilentProcessExit")
                {
                    _registry.TryDeleteValue(true, entry.SubKeyPath, "ReportingMode", out _);
                }
            }
            else if (!string.IsNullOrWhiteSpace(err))
            {
                errors.Add($"{entry.ExecutableName}: {err}");
            }
        }

        return errors.Count == 0
            ? new PersistenceRestoreResult(true, cleaned, $"Cleaned {cleaned} IFEO/SilentProcessExit hijack(s).", backupPath)
            : new PersistenceRestoreResult(cleaned > 0, cleaned, $"Cleaned {cleaned}/{entries.Count}. Errors: {string.Join("; ", errors)}", backupPath);
    }

    internal IReadOnlyList<WmiSubscriptionEntry> DetectWmiSubscriptions()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var results = new List<WmiSubscriptionEntry>();
        try
        {
            var scope = new ManagementScope(@"\\.\root\subscription");
            scope.Connect();

            CollectWmiClass(scope, "__EventFilter", "Query", results);
            CollectWmiClass(scope, "CommandLineEventConsumer", "CommandLineTemplate", results);
            CollectWmiClass(scope, "ActiveScriptEventConsumer", "ScriptText", results);
            CollectWmiClass(scope, "__FilterToConsumerBinding", "Consumer", results);
        }
        catch
        {
            // WMI root\subscription may be unavailable or restricted
        }

        return results;
    }

    private static void CollectWmiClass(
        ManagementScope scope,
        string className,
        string detailProperty,
        List<WmiSubscriptionEntry> results)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery($"SELECT * FROM {className}"));
            foreach (ManagementObject obj in searcher.Get())
            {
                using (obj)
                {
                    var name = obj["Name"]?.ToString() ?? obj["__RELPATH"]?.ToString() ?? className;
                    var relPath = obj["__RELPATH"]?.ToString() ?? string.Empty;
                    var detail = obj[detailProperty]?.ToString() ?? string.Empty;
                    results.Add(ClassifyWmiSubscription(className, name, relPath, detail));
                }
            }
        }
        catch
        {
            // Ignore individual WMI class query failures
        }
    }

    internal static WmiSubscriptionEntry ClassifyWmiSubscription(
        string className,
        string name,
        string relativePath,
        string detail)
    {
        // Built-in Windows SCM event consumer is benign
        if (name.Equals("SCM Event Log Consumer", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("BVTFilter", StringComparison.OrdinalIgnoreCase) && detail.Length == 0)
        {
            return new WmiSubscriptionEntry(className, name, relativePath, detail, false, "Built-in Windows WMI subscription.");
        }

        var lower = detail.ToLowerInvariant();
        if (className is "CommandLineEventConsumer" or "ActiveScriptEventConsumer" ||
            lower.Contains("powershell", StringComparison.Ordinal) ||
            lower.Contains("cmd.exe", StringComparison.Ordinal) ||
            lower.Contains("wscript", StringComparison.Ordinal) ||
            lower.Contains("mshta", StringComparison.Ordinal) ||
            lower.Contains("rundll32", StringComparison.Ordinal) ||
            lower.Contains("-enc", StringComparison.Ordinal) ||
            lower.Contains("frombase64string", StringComparison.Ordinal))
        {
            return new WmiSubscriptionEntry(
                className,
                name,
                relativePath,
                detail,
                true,
                $"Persistent WMI {className} executes commands or scripts.");
        }

        return new WmiSubscriptionEntry(
            className,
            name,
            relativePath,
            detail,
            true,
            $"Non-standard WMI {className} persistence entry.");
    }

    internal PersistenceRestoreResult CleanWmiSubscriptions(IReadOnlyList<WmiSubscriptionEntry> entries)
    {
        if (entries.Count == 0)
            return new PersistenceRestoreResult(true, 0, "No WMI subscriptions to clean.", null);

        var backupPath = WriteBackup("wmi-subscription-backup", entries);
        if (!OperatingSystem.IsWindows())
            return new PersistenceRestoreResult(false, 0, "WMI cleanup is supported on Windows only.", backupPath);

        var cleaned = 0;
        var errors = new List<string>();
        try
        {
            var scope = new ManagementScope(@"\\.\root\subscription");
            scope.Connect();

            foreach (var entry in entries)
            {
                if (string.IsNullOrWhiteSpace(entry.RelativePath))
                    continue;

                try
                {
                    using var obj = new ManagementObject(scope, new ManagementPath(entry.RelativePath), new ObjectGetOptions());
                    obj.Delete();
                    cleaned++;
                }
                catch (Exception ex)
                {
                    errors.Add($"{entry.Name}: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            return new PersistenceRestoreResult(false, cleaned, $"Failed to connect to root\\subscription: {ex.Message}", backupPath);
        }

        return errors.Count == 0
            ? new PersistenceRestoreResult(true, cleaned, $"Removed {cleaned} WMI subscription object(s).", backupPath)
            : new PersistenceRestoreResult(cleaned > 0, cleaned, $"Removed {cleaned}/{entries.Count}. Errors: {string.Join("; ", errors)}", backupPath);
    }

    internal IReadOnlyList<WinlogonHijackEntry> DetectWinlogonHijacks()
    {
        var findings = new List<WinlogonHijackEntry>();

        var shell = _registry.ReadString(true, WinlogonSubKey, "Shell");
        if (!string.IsNullOrWhiteSpace(shell) && !IsDefaultWinlogonShell(shell))
        {
            findings.Add(new WinlogonHijackEntry(
                "Shell",
                shell.Trim(),
                DefaultWinlogonShell,
                "Winlogon Shell was modified from explorer.exe."));
        }

        var userinit = _registry.ReadString(true, WinlogonSubKey, "Userinit");
        if (!string.IsNullOrWhiteSpace(userinit) && !IsDefaultWinlogonUserinit(userinit))
        {
            findings.Add(new WinlogonHijackEntry(
                "Userinit",
                userinit.Trim(),
                DefaultWinlogonUserinit,
                "Winlogon Userinit contains extra or non-standard executables."));
        }

        return findings;
    }

    internal static bool IsDefaultWinlogonShell(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        var norm = value.Trim().Trim('"');
        return norm.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals(@"C:\Windows\explorer.exe", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsDefaultWinlogonUserinit(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        var parts = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length != 1) return false;
        var p = parts[0].Trim().Trim('"');
        return p.Equals(@"C:\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase) ||
               p.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase);
    }

    internal IReadOnlyList<AppInitDllEntry> DetectAppInitDlls()
    {
        var findings = new List<AppInitDllEntry>();

        foreach (var subKey in new[] { AppInitSubKey, AppInitWow64SubKey })
        {
            var dlls = _registry.ReadString(true, subKey, "AppInit_DLLs");
            var loadFlag = _registry.ReadDword(true, subKey, "LoadAppInit_DLLs");
            if (!string.IsNullOrWhiteSpace(dlls) || loadFlag == 1)
            {
                findings.Add(new AppInitDllEntry(
                    subKey,
                    dlls?.Trim() ?? string.Empty,
                    loadFlag,
                    "AppInit_DLLs injection vector is configured."));
            }
        }

        return findings;
    }

    internal IReadOnlyList<BrowserPolicyHijackEntry> DetectBrowserPolicyHijacks()
    {
        var findings = new List<BrowserPolicyHijackEntry>();

        foreach (var isLocalMachine in new[] { true, false })
        {
            var hive = isLocalMachine ? "HKLM" : "HKCU";
            foreach (var (browser, baseSubKey) in BrowserPolicyTargets)
            {
                foreach (var valueName in SuspiciousPolicyValues)
                {
                    var val = _registry.ReadString(isLocalMachine, baseSubKey, valueName);
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        findings.Add(new BrowserPolicyHijackEntry(
                            hive,
                            browser,
                            baseSubKey,
                            valueName,
                            val.Trim(),
                            $"{browser} policy '{valueName}' is set and may enforce unwanted extensions, proxy, or startup URL."));
                    }
                }

                // Also check list subkeys like ExtensionInstallForcelist\1 or RestoreOnStartupURLs\1
                foreach (var listKeyName in new[] { "ExtensionInstallForcelist", "RestoreOnStartupURLs" })
                {
                    var listSubKey = $@"{baseSubKey}\{listKeyName}";
                    foreach (var valName in _registry.GetValueNames(isLocalMachine, listSubKey))
                    {
                        var val = _registry.ReadString(isLocalMachine, listSubKey, valName);
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            findings.Add(new BrowserPolicyHijackEntry(
                                hive,
                                browser,
                                listSubKey,
                                valName,
                                val.Trim(),
                                $"{browser} policy list '{listKeyName}' contains forced entry '{valName}'."));
                        }
                    }
                }
            }
        }

        return findings;
    }

    internal IReadOnlyList<BrowserShortcutHijackEntry> DetectBrowserShortcutHijacks(
        IEnumerable<string>? directoriesOverride = null)
    {
        var dirs = directoriesOverride?.ToList() ?? GetDefaultShortcutDirectories();
        var findings = new List<BrowserShortcutHijackEntry>();

        foreach (var dir in dirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
                continue;

            var enumOptions = new System.IO.EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System
            };

            try
            {
                foreach (var lnkPath in Directory.EnumerateFiles(dir, "*.lnk", enumOptions))
                {
                    try
                    {
                        var bytes = File.ReadAllBytes(lnkPath);
                        var (targetPath, _) = LnkTargetParser.Parse(bytes);
                        var args = ExtractLnkArguments(bytes);
                        var finding = InspectBrowserShortcutArguments(targetPath, args, lnkPath);
                        if (finding is not null)
                            findings.Add(finding);
                    }
                    catch
                    {
                        // Skip unreadable .lnk files
                    }
                }
            }
            catch
            {
                // Skip inaccessible directories or localized junctions (e.g. Start Menu\Programlar)
            }
        }

        return findings;
    }

    internal static BrowserShortcutHijackEntry? InspectBrowserShortcutArguments(
        string? targetPath,
        string? arguments,
        string? shortcutPath = null)
    {
        if (string.IsNullOrWhiteSpace(targetPath) || string.IsNullOrWhiteSpace(arguments))
            return null;

        var exeName = Path.GetFileName(targetPath.Trim().Trim('"'));
        var browserName = exeName.ToLowerInvariant() switch
        {
            "chrome.exe" => "Chrome",
            "msedge.exe" => "Edge",
            "brave.exe" => "Brave",
            _ => null
        };

        if (browserName is null)
            return null;

        var detected = new List<string>();
        var lowerArgs = arguments.ToLowerInvariant();
        foreach (var flag in SuspiciousBrowserFlags)
        {
            if (lowerArgs.Contains(flag, StringComparison.Ordinal))
                detected.Add(flag);
        }

        if (lowerArgs.Contains("http://", StringComparison.Ordinal) ||
            lowerArgs.Contains("https://", StringComparison.Ordinal))
        {
            // Only flag external URLs when not a standard --app= or when combined with hijack flags
            if (detected.Count > 0 || !lowerArgs.Contains("--profile-directory=", StringComparison.Ordinal))
                detected.Add("hijacked-startup-url");
        }

        if (detected.Count == 0)
            return null;

        return new BrowserShortcutHijackEntry(
            shortcutPath ?? string.Empty,
            browserName,
            targetPath,
            arguments.Trim(),
            detected);
    }

    internal PersistenceRestoreResult RestoreWinlogonAndAppInitDefaults()
    {
        var winlogon = DetectWinlogonHijacks();
        var appInit = DetectAppInitDlls();
        var policies = DetectBrowserPolicyHijacks();

        var backupPayload = new
        {
            CapturedAtUtc = DateTimeOffset.UtcNow,
            Winlogon = winlogon,
            AppInit = appInit,
            BrowserPolicies = policies
        };

        var backupPath = WriteBackup("winlogon-appinit-policy-backup", backupPayload);
        var restored = 0;
        var errors = new List<string>();

        foreach (var w in winlogon)
        {
            if (_registry.TrySetString(true, WinlogonSubKey, w.ValueName, w.ExpectedDefault, out var err))
                restored++;
            else if (!string.IsNullOrWhiteSpace(err))
                errors.Add($"Winlogon.{w.ValueName}: {err}");
        }

        foreach (var a in appInit)
        {
            var ok1 = _registry.TrySetString(true, a.SubKeyPath, "AppInit_DLLs", string.Empty, out var err1);
            var ok2 = _registry.TrySetDword(true, a.SubKeyPath, "LoadAppInit_DLLs", 0, out var err2);
            if (ok1 && ok2)
                restored++;
            else
                errors.Add($"{a.SubKeyPath}: {err1 ?? err2}");
        }

        foreach (var p in policies)
        {
            var isHklm = p.Hive.Equals("HKLM", StringComparison.OrdinalIgnoreCase);
            if (_registry.TryDeleteValue(isHklm, p.SubKeyPath, p.ValueName, out var err))
                restored++;
            else if (!string.IsNullOrWhiteSpace(err))
                errors.Add($"{p.Hive}\\{p.SubKeyPath}\\{p.ValueName}: {err}");
        }

        return errors.Count == 0
            ? new PersistenceRestoreResult(true, restored, $"Restored {restored} default Winlogon/AppInit/browser policy setting(s).", backupPath)
            : new PersistenceRestoreResult(restored > 0, restored, $"Restored {restored} item(s). Errors: {string.Join("; ", errors)}", backupPath);
    }

    private string WriteBackup(string prefix, object payload)
    {
        Directory.CreateDirectory(_backupDir);
        var path = Path.Combine(_backupDir, $"{prefix}-{DateTimeOffset.UtcNow:yyyyMMddHHmmssfff}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(payload, JsonOptions));
        return path;
    }

    private static List<string> GetDefaultShortcutDirectories()
    {
        var dirs = new List<string>();
        void AddIfSet(Environment.SpecialFolder folder)
        {
            var p = Environment.GetFolderPath(folder);
            if (!string.IsNullOrWhiteSpace(p)) dirs.Add(p);
        }

        AddIfSet(Environment.SpecialFolder.DesktopDirectory);
        AddIfSet(Environment.SpecialFolder.CommonDesktopDirectory);
        AddIfSet(Environment.SpecialFolder.StartMenu);
        AddIfSet(Environment.SpecialFolder.CommonStartMenu);

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (!string.IsNullOrWhiteSpace(appData))
            dirs.Add(Path.Combine(appData, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar"));

        return dirs;
    }

    /// <summary>
    /// Extracts the COMMAND_LINE_ARGUMENTS StringData field from a Shell Link (.lnk) binary if present.
    /// </summary>
    internal static string? ExtractLnkArguments(ReadOnlySpan<byte> data)
    {
        if (data.Length < 76 || BinaryPrimitives.ReadUInt32LittleEndian(data) != 0x4C)
            return null;

        var flags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x14, 4));
        const uint HasLinkTargetIdList = 0x01;
        const uint HasLinkInfo = 0x02;
        const uint HasName = 0x04;
        const uint HasRelativePath = 0x08;
        const uint HasWorkingDir = 0x10;
        const uint HasArguments = 0x20;
        const uint IsUnicode = 0x80;

        if ((flags & HasArguments) == 0)
            return null;

        var pos = 76;
        if ((flags & HasLinkTargetIdList) != 0)
        {
            if (pos + 2 > data.Length) return null;
            var idListSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2));
            pos += 2 + idListSize;
        }

        if ((flags & HasLinkInfo) != 0)
        {
            if (pos + 4 > data.Length) return null;
            var infoSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
            if (infoSize < 4 || pos + infoSize > data.Length) return null;
            pos += infoSize;
        }

        var unicode = (flags & IsUnicode) != 0;
        static bool SkipStringData(ReadOnlySpan<byte> buf, ref int offset, bool isUnicode)
        {
            if (offset + 2 > buf.Length) return false;
            var charCount = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(offset, 2));
            offset += 2;
            var byteCount = isUnicode ? charCount * 2 : charCount;
            if (offset + byteCount > buf.Length) return false;
            offset += byteCount;
            return true;
        }

        if ((flags & HasName) != 0 && !SkipStringData(data, ref pos, unicode)) return null;
        if ((flags & HasRelativePath) != 0 && !SkipStringData(data, ref pos, unicode)) return null;
        if ((flags & HasWorkingDir) != 0 && !SkipStringData(data, ref pos, unicode)) return null;

        if (pos + 2 > data.Length) return null;
        var argChars = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2));
        pos += 2;
        var argBytes = unicode ? argChars * 2 : argChars;
        if (argBytes <= 0 || pos + argBytes > data.Length) return null;

        var slice = data.Slice(pos, argBytes);
        return unicode
            ? Encoding.Unicode.GetString(slice)
            : Encoding.Latin1.GetString(slice);
    }
}
