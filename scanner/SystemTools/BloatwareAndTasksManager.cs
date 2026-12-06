using System.Diagnostics;
using System.IO;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record AppxPackageEntry(
    string Name,
    string PackageFullName,
    string Publisher,
    string Version,
    bool IsProtectedSystem,
    string? ProtectionReason,
    bool IsFramework,
    bool NonRemovable = false,
    string? SignatureKind = null);

internal sealed record AppxRemoveResult(
    bool Success,
    string PackageFullName,
    string Message);

internal sealed record ScheduledTaskEntry(
    string TaskName,
    string TaskPath,
    string FullName,
    string State,
    bool IsEnabled,
    string? Author,
    string? ActionCommand);

internal sealed record ContextMenuExtensionEntry(
    string Id,
    string Name,
    string Clsid,
    string RegistryRoot,
    string SubKeyPath,
    string? DllPath,
    bool IsEnabled,
    bool IsMicrosoft);

internal sealed record ScheduledTaskBackupItem(
    string FullName,
    bool WasEnabled,
    DateTimeOffset CapturedAtUtc);

internal sealed record ContextMenuBackupItem(
    string Id,
    string Clsid,
    string RegistryRoot,
    bool WasEnabled,
    DateTimeOffset CapturedAtUtc);

internal sealed record TasksAndContextBackup(
    DateTimeOffset SavedAtUtc,
    List<ScheduledTaskBackupItem> Tasks,
    List<ContextMenuBackupItem> ContextMenuExtensions);

internal sealed record ManagerActionResult(
    bool Success,
    string Message,
    string? BackupPath = null);

internal sealed class BloatwareAndTasksManager
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private static readonly HashSet<string> ProtectedExactNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft.WindowsStore",
        "Microsoft.StorePurchaseApp",
        "Microsoft.WindowsCalculator",
        "Microsoft.SecHealthUI",
        "Microsoft.Windows.SecHealthUI",
        "Microsoft.Win32WebViewHost",
        "Microsoft.Windows.ShellExperienceHost",
        "Microsoft.Windows.StartMenuExperienceHost",
        "Microsoft.Windows.Search",
        "Microsoft.Windows.CloudExperienceHost",
        "Microsoft.Windows.ContentDeliveryManager",
        "Microsoft.Windows.Apprep.ChxApp",
        "Microsoft.Windows.AssignedAccessLockApp",
        "Microsoft.Windows.CapturePicker",
        "Microsoft.Windows.OOBENetworkCaptivePortal",
        "Microsoft.Windows.OOBENetworkConnectionFlow",
        "Microsoft.Windows.ParentalControls",
        "Microsoft.Windows.PeopleExperienceHost",
        "Microsoft.Windows.PinningConfirmationDialog",
        "Microsoft.Windows.XGpuEjectDialog",
        "Microsoft.LockApp",
        "Microsoft.AccountsControl",
        "Microsoft.CredDialogHost",
        "Microsoft.BioEnrollment",
        "Microsoft.AsyncTextService",
        "Microsoft.ECApp",
        "Microsoft.DesktopAppInstaller",
        "Microsoft.MicrosoftEdge.Stable",
        "Microsoft.MicrosoftEdgeDevToolsClient",
        "Windows.immersivecontrolpanel"
    };

    private static readonly string[] ProtectedPrefixes =
    [
        "Windows.",
        "Microsoft.Windows.",
        "MicrosoftWindows.",
        "Microsoft.AAD.",
        "Microsoft.Bio",
        "Microsoft.Cred",
        "Microsoft.Accounts",
        "Microsoft.LockApp",
        "Microsoft.UI.",
        "Microsoft.VCLibs",
        "Microsoft.NET.",
        "Microsoft.Services.Store",
        "Microsoft.DesktopAppInstaller",
        "Microsoft.SecHealth",
        "Microsoft.Win32WebViewHost",
        "Microsoft.XboxIdentityProvider",
        "Microsoft.GamingServices",
        "Microsoft.Defender",
        "Windows.Defender",
        "Microsoft.WebView2",
        "Microsoft.EdgeWebView",
        "Microsoft.WindowsStore",
        "Microsoft.WindowsCalculator",
        "Microsoft.WindowsAppRuntime"
    ];

    private static readonly HashSet<string> ProtectedShellExtensionDllNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "shell32.dll",
        "explorerframe.dll",
        "windows.storage.dll",
        "twext.dll",
        "zipfldr.dll",
        "ieframe.dll"
    };

    private static readonly string[] ContextMenuTargets =
    [
        @"Software\Classes\*\shellex\ContextMenuHandlers",
        @"Software\Classes\Directory\shellex\ContextMenuHandlers",
        @"Software\Classes\Directory\Background\shellex\ContextMenuHandlers",
        @"Software\Classes\Folder\shellex\ContextMenuHandlers"
    ];

    private const string ShellExtensionsBlockedSubKey =
        @"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

    private readonly string _backupFilePath;

    internal BloatwareAndTasksManager(string? backupFilePathOverride = null)
    {
        _backupFilePath = string.IsNullOrWhiteSpace(backupFilePathOverride)
            ? DefaultBackupFilePath
            : backupFilePathOverride;
    }

    internal static string DefaultBackupFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FOSHEPTIC",
        "tasks-context-backup.json");

    internal static bool IsProtectedSystemAppx(string? packageNameOrFullName, out string reason) =>
        IsProtectedSystemAppx(packageNameOrFullName, publisher: null, isFramework: false, nonRemovable: false, signatureKind: null, out reason);

    internal static bool IsProtectedSystemAppx(
        string? packageNameOrFullName,
        string? publisher,
        bool isFramework,
        bool nonRemovable,
        string? signatureKind,
        out string reason)
    {
        if (nonRemovable)
        {
            reason = "ProtectedSystem guard: NonRemovable system package cannot be removed.";
            return true;
        }

        if (string.Equals(signatureKind?.Trim(), "System", StringComparison.OrdinalIgnoreCase))
        {
            reason = "ProtectedSystem guard: System-signed package cannot be removed.";
            return true;
        }

        if (isFramework)
        {
            reason = "ProtectedSystem guard: AppX framework dependency cannot be removed directly.";
            return true;
        }

        if (!string.IsNullOrWhiteSpace(publisher) &&
            publisher.Contains("CN=Microsoft Windows", StringComparison.OrdinalIgnoreCase))
        {
            reason = "ProtectedSystem guard: Package published by 'CN=Microsoft Windows' is a core OS component.";
            return true;
        }

        if (string.IsNullOrWhiteSpace(packageNameOrFullName))
        {
            reason = "Empty package identifier is blocked.";
            return true;
        }

        var trimmed = packageNameOrFullName.Trim();
        // Extract short package name if PackageFullName (Name_Version_Arch_PublisherId) was passed.
        var underscoreIdx = trimmed.IndexOf('_');
        var shortName = underscoreIdx > 0 ? trimmed[..underscoreIdx] : trimmed;

        if (Guid.TryParse(shortName, out _))
        {
            reason = $"ProtectedSystem guard: GUID-named system package '{shortName}' cannot be removed.";
            return true;
        }

        if (ProtectedExactNames.Contains(shortName) || ProtectedExactNames.Contains(trimmed))
        {
            reason = $"ProtectedSystem guard: '{shortName}' is a core Windows component (Store/Defender/WebView2/Shell/Calculator) and cannot be removed.";
            return true;
        }

        foreach (var prefix in ProtectedPrefixes)
        {
            if (shortName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                reason = $"ProtectedSystem guard: '{shortName}' matches protected prefix '{prefix}' and cannot be removed.";
                return true;
            }
        }

        if (shortName.Contains("Defender", StringComparison.OrdinalIgnoreCase) ||
            shortName.Contains("SecHealth", StringComparison.OrdinalIgnoreCase) ||
            shortName.Contains("WebView2", StringComparison.OrdinalIgnoreCase) ||
            shortName.Contains("ShellExperience", StringComparison.OrdinalIgnoreCase) ||
            shortName.Contains("WindowsStore", StringComparison.OrdinalIgnoreCase) ||
            shortName.Contains("WindowsCalculator", StringComparison.OrdinalIgnoreCase))
        {
            reason = $"ProtectedSystem guard: '{shortName}' is protected by system safety policy.";
            return true;
        }

        reason = string.Empty;
        return false;
    }

    internal async Task<IReadOnlyList<AppxPackageEntry>> GetInstalledAppxPackagesAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return [];

        const string script =
            "Get-AppxPackage | Select-Object Name,PackageFullName,Publisher,Version,IsFramework,NonRemovable,SignatureKind | ConvertTo-Json -Compress";

        var (exitCode, stdout, _) = await RunPowerShellAsync(script, cancellationToken).ConfigureAwait(false);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdout))
            return [];

        return ParseAppxJson(stdout);
    }

    internal static IReadOnlyList<AppxPackageEntry> ParseAppxJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];

        try
        {
            using var doc = JsonDocument.Parse(json);
            var list = new List<AppxPackageEntry>();

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    if (TryParseAppxElement(el, out var entry))
                        list.Add(entry);
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (TryParseAppxElement(doc.RootElement, out var entry))
                    list.Add(entry);
            }

            return list
                .OrderBy(p => p.IsProtectedSystem)
                .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    private static bool TryParseAppxElement(JsonElement el, out AppxPackageEntry entry)
    {
        var name = el.TryGetProperty("Name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
        var fullName = el.TryGetProperty("PackageFullName", out var f) ? f.GetString() ?? string.Empty : string.Empty;
        var publisher = el.TryGetProperty("Publisher", out var p) ? p.GetString() ?? string.Empty : string.Empty;
        var version = el.TryGetProperty("Version", out var v) ? v.GetString() ?? string.Empty : string.Empty;
        var isFramework = el.TryGetProperty("IsFramework", out var fw) && fw.ValueKind == JsonValueKind.True;
        var nonRemovable = el.TryGetProperty("NonRemovable", out var nr) && nr.ValueKind == JsonValueKind.True;
        var signatureKind = el.TryGetProperty("SignatureKind", out var sk)
            ? (sk.ValueKind == JsonValueKind.String ? sk.GetString() : sk.ToString())
            : null;

        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(fullName))
        {
            entry = null!;
            return false;
        }

        var isProtected =
            IsProtectedSystemAppx(name, publisher, isFramework, nonRemovable, signatureKind, out var reason) ||
            IsProtectedSystemAppx(fullName, publisher, isFramework, nonRemovable, signatureKind, out reason);

        entry = new AppxPackageEntry(
            name,
            fullName,
            publisher,
            version,
            isProtected,
            isProtected ? reason : null,
            isFramework,
            nonRemovable,
            signatureKind);
        return true;
    }

    internal async Task<AppxRemoveResult> RemoveAppxPackageAsync(
        string packageFullName,
        string? packageName = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(packageFullName))
            return new AppxRemoveResult(false, string.Empty, "PackageFullName is required.");

        if (IsProtectedSystemAppx(packageName ?? packageFullName, out var reason) ||
            IsProtectedSystemAppx(packageFullName, out reason))
        {
            return new AppxRemoveResult(false, packageFullName, reason);
        }

        if (!OperatingSystem.IsWindows())
            return new AppxRemoveResult(false, packageFullName, "Appx removal is supported on Windows only.");

        var safeLiteral = packageFullName.Trim().Replace("'", "''");
        var script = $"Remove-AppxPackage -Package '{safeLiteral}' -ErrorAction Stop";
        var (exitCode, _, stderr) = await RunPowerShellAsync(script, cancellationToken).ConfigureAwait(false);

        if (exitCode == 0)
            return new AppxRemoveResult(true, packageFullName, $"Removed Appx package '{packageFullName}'.");

        var err = string.IsNullOrWhiteSpace(stderr) ? $"PowerShell exited with code {exitCode}." : stderr.Trim();
        return new AppxRemoveResult(false, packageFullName, $"Failed to remove '{packageFullName}': {err}");
    }

    internal async Task<IReadOnlyList<ScheduledTaskEntry>> ListScheduledTasksAsync(
        bool includeMicrosoftSystemTasks = false,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return [];

        const string script =
            "Get-ScheduledTask | Select-Object TaskName,TaskPath,@{N='State';E={$_.State.ToString()}},Author,@{N='ActionCommand';E={($_.Actions | Select-Object -First 1 -ExpandProperty Execute)}} | ConvertTo-Json -Compress";

        var (exitCode, stdout, _) = await RunPowerShellAsync(script, cancellationToken).ConfigureAwait(false);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdout))
            return [];

        var all = ParseScheduledTasksJson(stdout);
        if (includeMicrosoftSystemTasks)
            return all;

        return all
            .Where(t => !t.TaskPath.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    internal static IReadOnlyList<ScheduledTaskEntry> ParseScheduledTasksJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];

        try
        {
            using var doc = JsonDocument.Parse(json);
            var list = new List<ScheduledTaskEntry>();

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    if (TryParseTaskElement(el, out var entry))
                        list.Add(entry);
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (TryParseTaskElement(doc.RootElement, out var entry))
                    list.Add(entry);
            }

            return list
                .OrderBy(t => t.FullName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    private static bool TryParseTaskElement(JsonElement el, out ScheduledTaskEntry entry)
    {
        var taskName = el.TryGetProperty("TaskName", out var tn) ? tn.GetString() ?? string.Empty : string.Empty;
        var taskPath = el.TryGetProperty("TaskPath", out var tp) ? tp.GetString() ?? "\\" : "\\";
        var state = el.TryGetProperty("State", out var st) ? st.GetString() ?? "Unknown" : "Unknown";
        var author = el.TryGetProperty("Author", out var au) ? au.GetString() : null;
        var action = el.TryGetProperty("ActionCommand", out var ac) ? ac.GetString() : null;

        if (string.IsNullOrWhiteSpace(taskName))
        {
            entry = null!;
            return false;
        }

        if (!taskPath.EndsWith('\\'))
            taskPath += "\\";

        var fullName = taskPath + taskName;
        var isEnabled = !state.Equals("Disabled", StringComparison.OrdinalIgnoreCase);

        entry = new ScheduledTaskEntry(taskName, taskPath, fullName, state, isEnabled, author, action);
        return true;
    }

    internal async Task<ManagerActionResult> SetScheduledTaskEnabledAsync(
        ScheduledTaskEntry task,
        bool enable,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(task);
        if (string.IsNullOrWhiteSpace(task.FullName))
            return new ManagerActionResult(false, "Scheduled task path is required.");

        if (!OperatingSystem.IsWindows())
            return new ManagerActionResult(false, "Scheduled tasks are supported on Windows only.");

        // Record original state to JSON backup before changing.
        RecordTaskBackup(task.FullName, task.IsEnabled);

        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var schtasks = Path.Combine(string.IsNullOrWhiteSpace(sys32) ? @"C:\Windows\System32" : sys32, "schtasks.exe");
        var modeArg = enable ? "/ENABLE" : "/DISABLE";

        var psi = new ProcessStartInfo
        {
            FileName = schtasks,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("/Change");
        psi.ArgumentList.Add("/TN");
        psi.ArgumentList.Add(task.FullName);
        psi.ArgumentList.Add(modeArg);

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
                return new ManagerActionResult(false, "Unable to launch schtasks.exe.", _backupFilePath);

            var stderr = await proc.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            if (proc.ExitCode == 0)
            {
                var verb = enable ? "enabled" : "disabled";
                return new ManagerActionResult(true, $"Scheduled task '{task.FullName}' {verb}.", _backupFilePath);
            }

            return new ManagerActionResult(
                false,
                string.IsNullOrWhiteSpace(stderr)
                    ? $"schtasks.exe exited with code {proc.ExitCode}."
                    : stderr.Trim(),
                _backupFilePath);
        }
        catch (Exception ex)
        {
            return new ManagerActionResult(false, $"Failed to update scheduled task: {ex.Message}", _backupFilePath);
        }
    }

    internal IReadOnlyList<ContextMenuExtensionEntry> ListContextMenuExtensions()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var blockedClsids = ReadBlockedShellClsids();
        var results = new List<ContextMenuExtensionEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (rootKey, rootName) in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
        {
            foreach (var targetSubKey in ContextMenuTargets)
            {
                try
                {
                    using var parent = rootKey.OpenSubKey(targetSubKey);
                    if (parent is null) continue;

                    foreach (var name in parent.GetSubKeyNames())
                    {
                        using var sub = parent.OpenSubKey(name);
                        var rawDefault = sub?.GetValue(null)?.ToString()?.Trim();
                        var clsid = NormalizeClsid(rawDefault) ?? NormalizeClsid(name);
                        if (string.IsNullOrEmpty(clsid))
                            continue;

                        var fullSubKey = $"{targetSubKey}\\{name}";
                        var id = $"{rootName}:{fullSubKey}";
                        if (!seen.Add(id))
                            continue;

                        var dllPath = ResolveClsidInprocServer(clsid);
                        var isEnabled = !blockedClsids.Contains(clsid);
                        var isMicrosoft = IsMicrosoftExtension(name, dllPath);

                        results.Add(new ContextMenuExtensionEntry(
                            id,
                            name,
                            clsid,
                            rootName,
                            fullSubKey,
                            dllPath,
                            isEnabled,
                            isMicrosoft));
                    }
                }
                catch
                {
                    // Skip unreadable registry branches.
                }
            }
        }

        return results
            .OrderBy(e => e.IsMicrosoft)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static bool IsProtectedContextMenuExtension(ContextMenuExtensionEntry? entry, out string reason)
    {
        if (entry is null)
        {
            reason = "Shell extension entry is required.";
            return true;
        }

        var dllPath = entry.DllPath?.Trim().Trim('"') ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(dllPath))
        {
            var dllName = Path.GetFileName(dllPath);
            if (ProtectedShellExtensionDllNames.Contains(dllName))
            {
                reason = $"ProtectedSystem guard: Core Windows shell DLL '{dllName}' cannot be disabled.";
                return true;
            }

            if (entry.IsMicrosoft)
            {
                var norm = dllPath.Replace('/', '\\');
                if (norm.StartsWith(@"C:\Windows\System32\", StringComparison.OrdinalIgnoreCase) ||
                    norm.StartsWith(@"C:\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase))
                {
                    reason = $"ProtectedSystem guard: Microsoft Windows system shell extension '{dllName}' cannot be disabled.";
                    return true;
                }
            }
        }

        reason = string.Empty;
        return false;
    }

    internal ManagerActionResult SetContextMenuExtensionEnabled(ContextMenuExtensionEntry entry, bool enable)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (string.IsNullOrWhiteSpace(entry.Clsid))
            return new ManagerActionResult(false, "Shell extension CLSID is required.");

        if (!enable && IsProtectedContextMenuExtension(entry, out var reason))
            return new ManagerActionResult(false, reason);

        if (!OperatingSystem.IsWindows())
            return new ManagerActionResult(false, "Explorer shell extensions are supported on Windows only.");

        RecordContextMenuBackup(entry.Id, entry.Clsid, entry.RegistryRoot, entry.IsEnabled);

        try
        {
            using var blockedKey = Registry.CurrentUser.CreateSubKey(ShellExtensionsBlockedSubKey, writable: true);
            if (blockedKey is null)
                return new ManagerActionResult(false, "Unable to open Shell Extensions Blocked key.", _backupFilePath);

            if (enable)
            {
                blockedKey.DeleteValue(entry.Clsid, throwOnMissingValue: false);
                // Also try HKLM if present and writable; ignore if not elevated.
                try
                {
                    using var hklmBlocked = Registry.LocalMachine.OpenSubKey(ShellExtensionsBlockedSubKey, writable: true);
                    hklmBlocked?.DeleteValue(entry.Clsid, throwOnMissingValue: false);
                }
                catch
                {
                    // HKCU unblock is sufficient for user scope.
                }
                return new ManagerActionResult(true, $"Enabled Explorer context menu extension '{entry.Name}'.", _backupFilePath);
            }
            else
            {
                blockedKey.SetValue(entry.Clsid, entry.Name, RegistryValueKind.String);
                return new ManagerActionResult(true, $"Disabled Explorer context menu extension '{entry.Name}' via Blocked policy.", _backupFilePath);
            }
        }
        catch (Exception ex)
        {
            return new ManagerActionResult(false, $"Failed to update shell extension '{entry.Name}': {ex.Message}", _backupFilePath);
        }
    }

    internal TasksAndContextBackup LoadBackup()
    {
        try
        {
            if (!File.Exists(_backupFilePath))
                return new TasksAndContextBackup(DateTimeOffset.UtcNow, [], []);

            var json = File.ReadAllText(_backupFilePath);
            var parsed = JsonSerializer.Deserialize<TasksAndContextBackup>(json, JsonOptions);
            return parsed ?? new TasksAndContextBackup(DateTimeOffset.UtcNow, [], []);
        }
        catch
        {
            return new TasksAndContextBackup(DateTimeOffset.UtcNow, [], []);
        }
    }

    internal void RecordTaskBackup(string fullName, bool wasEnabled)
    {
        var current = LoadBackup();
        var tasks = current.Tasks.ToList();
        if (!tasks.Any(t => t.FullName.Equals(fullName, StringComparison.OrdinalIgnoreCase)))
        {
            tasks.Add(new ScheduledTaskBackupItem(fullName, wasEnabled, DateTimeOffset.UtcNow));
            SaveBackup(current with { SavedAtUtc = DateTimeOffset.UtcNow, Tasks = tasks });
        }
    }

    internal void RecordContextMenuBackup(string id, string clsid, string registryRoot, bool wasEnabled)
    {
        var current = LoadBackup();
        var items = current.ContextMenuExtensions.ToList();
        if (!items.Any(c => c.Id.Equals(id, StringComparison.OrdinalIgnoreCase)))
        {
            items.Add(new ContextMenuBackupItem(id, clsid, registryRoot, wasEnabled, DateTimeOffset.UtcNow));
            SaveBackup(current with { SavedAtUtc = DateTimeOffset.UtcNow, ContextMenuExtensions = items });
        }
    }

    private void SaveBackup(TasksAndContextBackup backup)
    {
        var dir = Path.GetDirectoryName(_backupFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(backup, JsonOptions);
        File.WriteAllText(_backupFilePath, json);
    }

    private static HashSet<string> ReadBlockedShellClsids()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            try
            {
                using var key = root.OpenSubKey(ShellExtensionsBlockedSubKey);
                if (key is null) continue;
                foreach (var valName in key.GetValueNames())
                {
                    var norm = NormalizeClsid(valName);
                    if (!string.IsNullOrEmpty(norm))
                        set.Add(norm);
                }
            }
            catch
            {
                // Ignore unreadable key.
            }
        }
        return set;
    }

    private static string? ResolveClsidInprocServer(string clsid)
    {
        try
        {
            using var key = Registry.ClassesRoot.OpenSubKey($@"CLSID\{clsid}\InprocServer32");
            return key?.GetValue(null)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static string? NormalizeClsid(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
            return null;

        var trimmed = candidate.Trim();
        return Guid.TryParse(trimmed, out var guid)
            ? guid.ToString("B").ToUpperInvariant()
            : null;
    }

    private static bool IsMicrosoftExtension(string name, string? dllPath)
    {
        if (name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("Windows", StringComparison.OrdinalIgnoreCase))
            return true;

        if (!string.IsNullOrWhiteSpace(dllPath))
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(winDir) &&
                dllPath.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunPowerShellAsync(
        string script,
        CancellationToken cancellationToken)
    {
        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var psExe = Path.Combine(
            string.IsNullOrWhiteSpace(sys32) ? @"C:\Windows\System32" : sys32,
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        var psi = new ProcessStartInfo
        {
            FileName = psExe,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(script);

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
                return (-1, string.Empty, "Unable to launch powershell.exe.");

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            return (proc.ExitCode, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false));
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, ex.Message);
        }
    }
}
