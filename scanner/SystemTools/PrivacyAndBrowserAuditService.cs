using System.IO;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record PrivacyDeviceAccessEntry(
    string DeviceType,
    string AppIdentifier,
    bool IsPackaged,
    bool IsActiveNow,
    DateTimeOffset? LastUsedStartUtc,
    DateTimeOffset? LastUsedStopUtc);

internal sealed record BrowserExtensionEntry(
    string Browser,
    string ExtensionId,
    string Name,
    string Version,
    string FolderPath,
    IReadOnlyList<string> Permissions,
    bool IsHighRisk,
    string RiskReason);

internal sealed record PrivacyToggleState(
    bool TelemetryDisabled,
    bool AdvertisingIdDisabled,
    bool ActivityHistoryDisabled,
    bool TailoredExperiencesDisabled,
    bool BingWebSearchDisabled);

internal sealed record PrivacyShieldBackupItem(
    bool LocalMachine,
    string SubKeyPath,
    string ValueName,
    bool Existed,
    int? PreviousValue);

internal sealed record PrivacyShieldBackup(
    DateTimeOffset SavedAtUtc,
    IReadOnlyList<PrivacyShieldBackupItem> Entries);

internal sealed record PrivacyShieldActionResult(
    bool Success,
    string Message,
    string? BackupPath);

internal sealed record UsbThreatFinding(
    string FilePath,
    string FileName,
    string Category,
    bool IsHidden,
    string Reason);

internal interface IPrivacyShieldRegistryStore
{
    (bool Exists, int? Value) ReadDword(bool localMachine, string subKey, string valueName);
    bool TryWriteDword(bool localMachine, string subKey, string valueName, int value, out string? error);
    bool TryDeleteValue(bool localMachine, string subKey, string valueName, out string? error);
}

internal sealed class WindowsPrivacyShieldRegistryStore : IPrivacyShieldRegistryStore
{
    internal static readonly WindowsPrivacyShieldRegistryStore Instance = new();

    public (bool Exists, int? Value) ReadDword(bool localMachine, string subKey, string valueName)
    {
        if (!OperatingSystem.IsWindows())
            return (false, null);

        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey);
            var raw = key?.GetValue(valueName);
            if (raw is null)
                return (false, null);
            return (true, Convert.ToInt32(raw));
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
        catch (Exception ex)
        {
            error = ex.Message;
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

internal sealed class PrivacyAndBrowserAuditService
{
    private const string ConsentStoreBase = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    internal const string TelemetrySubKey = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
    internal const string AdvertisingSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo";
    internal const string ActivitySubKey = @"SOFTWARE\Policies\Microsoft\Windows\System";
    internal const string TailoredSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy";
    internal const string ExplorerPolicySubKey = @"SOFTWARE\Policies\Microsoft\Windows\Explorer";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private static readonly HashSet<string> HighRiskExtensionPermissions = new(StringComparer.OrdinalIgnoreCase)
    {
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "webRequestBlocking",
        "debugger",
        "proxy",
        "nativeMessaging",
        "management",
        "cookies",
        "clipboardRead"
    };

    private static readonly HashSet<string> SuspiciousUsbScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vbs", ".vbe", ".bat", ".cmd", ".hta", ".ps1", ".jse", ".scr", ".pif"
    };

    private static readonly HashSet<string> ExecutableTailExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".ps1", ".com", ".pif"
    };

    private static readonly HashSet<string> DecoyFirstExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt", ".mp3", ".mp4", ".zip"
    };

    private readonly IPrivacyShieldRegistryStore _registry;
    private readonly string _backupPath;

    internal PrivacyAndBrowserAuditService(
        IPrivacyShieldRegistryStore? registryStore = null,
        string? backupPath = null)
    {
        _registry = registryStore ?? WindowsPrivacyShieldRegistryStore.Instance;
        _backupPath = string.IsNullOrWhiteSpace(backupPath)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FOSHEPTIC",
                "privacy-shield-backup.json")
            : Path.GetFullPath(backupPath);
    }

    internal IReadOnlyList<PrivacyDeviceAccessEntry> GetCameraAndMicUsage()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var results = new List<PrivacyDeviceAccessEntry>();
        foreach (var device in new[] { "webcam", "microphone" })
        {
            foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                ReadConsentSubtree(root, $@"{ConsentStoreBase}\{device}", device, isPackaged: true, results);
                ReadConsentSubtree(root, $@"{ConsentStoreBase}\{device}\NonPackaged", device, isPackaged: false, results);
            }
        }

        return results
            .OrderByDescending(static r => r.IsActiveNow)
            .ThenByDescending(static r => r.LastUsedStartUtc ?? DateTimeOffset.MinValue)
            .ToList();
    }

    private static void ReadConsentSubtree(
        RegistryKey root,
        string subKeyPath,
        string deviceType,
        bool isPackaged,
        List<PrivacyDeviceAccessEntry> results)
    {
        try
        {
            using var parent = root.OpenSubKey(subKeyPath);
            if (parent is null)
                return;

            foreach (var childName in parent.GetSubKeyNames())
            {
                if (childName.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                    continue;

                using var appKey = parent.OpenSubKey(childName);
                if (appKey is null)
                    continue;

                var startRaw = appKey.GetValue("LastUsedTimeStart");
                var stopRaw = appKey.GetValue("LastUsedTimeStop");
                if (startRaw is null && stopRaw is null)
                    continue;

                var startFileTime = startRaw is null ? 0L : Convert.ToInt64(startRaw);
                var stopFileTime = stopRaw is null ? 0L : Convert.ToInt64(stopRaw);
                if (startFileTime <= 0)
                    continue;

                var isActive = stopFileTime == 0;
                var appId = isPackaged ? childName : childName.Replace('#', '\\');
                results.Add(new PrivacyDeviceAccessEntry(
                    DeviceType: deviceType,
                    AppIdentifier: appId,
                    IsPackaged: isPackaged,
                    IsActiveNow: isActive,
                    LastUsedStartUtc: SafeFromFileTimeUtc(startFileTime),
                    LastUsedStopUtc: stopFileTime > 0 ? SafeFromFileTimeUtc(stopFileTime) : null));
            }
        }
        catch
        {
            // Ignore restricted consent store keys
        }
    }

    private static DateTimeOffset? SafeFromFileTimeUtc(long fileTime)
    {
        try
        {
            return fileTime > 0 ? DateTimeOffset.FromFileTime(fileTime).ToUniversalTime() : null;
        }
        catch
        {
            return null;
        }
    }

    internal IReadOnlyList<BrowserExtensionEntry> ScanBrowserExtensions(
        IReadOnlyList<(string BrowserName, string UserDataRoot)>? browserRootsOverride = null)
    {
        var roots = browserRootsOverride ?? GetDefaultBrowserUserDataRoots();
        var findings = new List<BrowserExtensionEntry>();

        foreach (var (browser, userDataRoot) in roots)
        {
            if (string.IsNullOrWhiteSpace(userDataRoot) || !Directory.Exists(userDataRoot))
                continue;

            IEnumerable<string> profiles;
            try
            {
                profiles = Directory.EnumerateDirectories(userDataRoot);
            }
            catch
            {
                continue;
            }

            foreach (var profileDir in profiles)
            {
                var extRoot = Path.Combine(profileDir, "Extensions");
                if (!Directory.Exists(extRoot))
                    continue;

                IEnumerable<string> extDirs;
                try
                {
                    extDirs = Directory.EnumerateDirectories(extRoot);
                }
                catch
                {
                    continue;
                }

                foreach (var extDir in extDirs)
                {
                    var extId = Path.GetFileName(extDir);
                    IEnumerable<string> versionDirs;
                    try
                    {
                        versionDirs = Directory.EnumerateDirectories(extDir);
                    }
                    catch
                    {
                        continue;
                    }

                    foreach (var verDir in versionDirs)
                    {
                        var manifestPath = Path.Combine(verDir, "manifest.json");
                        if (!File.Exists(manifestPath))
                            continue;

                        try
                        {
                            var json = File.ReadAllText(manifestPath);
                            findings.Add(ParseExtensionManifest(browser, extId, verDir, json));
                        }
                        catch
                        {
                            // Skip malformed extension manifests
                        }
                    }
                }
            }
        }

        return findings
            .OrderByDescending(static f => f.IsHighRisk)
            .ThenBy(static f => f.Browser, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static f => f.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static BrowserExtensionEntry ParseExtensionManifest(
        string browser,
        string extensionId,
        string folderPath,
        string manifestJson)
    {
        using var doc = JsonDocument.Parse(manifestJson);
        var root = doc.RootElement;

        var name = root.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
            ? nEl.GetString() ?? extensionId
            : extensionId;
        var version = root.TryGetProperty("version", out var vEl) && vEl.ValueKind == JsonValueKind.String
            ? vEl.GetString() ?? "0.0"
            : "0.0";

        var perms = new List<string>();
        void CollectStringArray(string propName)
        {
            if (!root.TryGetProperty(propName, out var arr) || arr.ValueKind != JsonValueKind.Array)
                return;

            foreach (var item in arr.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var val = item.GetString();
                    if (!string.IsNullOrWhiteSpace(val))
                        perms.Add(val);
                }
            }
        }

        CollectStringArray("permissions");
        CollectStringArray("host_permissions");
        CollectStringArray("optional_permissions");

        var risky = perms.Where(p => HighRiskExtensionPermissions.Contains(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var isHighRisk = risky.Count > 0;
        var reason = isHighRisk
            ? $"Requests high-risk permissions: {string.Join(", ", risky)}"
            : "Standard extension permissions.";

        return new BrowserExtensionEntry(
            Browser: browser,
            ExtensionId: extensionId,
            Name: name,
            Version: version,
            FolderPath: folderPath,
            Permissions: perms,
            IsHighRisk: isHighRisk,
            RiskReason: reason);
    }

    internal static FindingCleanResult RemoveExtensionToRecycleBin(string folderPath) =>
        FindingCleaner.MoveFindingToRecycleBin(folderPath);

    internal PrivacyToggleState GetPrivacyToggles()
    {
        var (_, allowTelemetry) = _registry.ReadDword(true, TelemetrySubKey, "AllowTelemetry");
        var (_, adEnabled) = _registry.ReadDword(false, AdvertisingSubKey, "Enabled");
        var (_, activityFeed) = _registry.ReadDword(true, ActivitySubKey, "EnableActivityFeed");
        var (_, tailored) = _registry.ReadDword(false, TailoredSubKey, "TailoredExperiencesWithDiagnosticDataEnabled");
        var (_, disableBing) = _registry.ReadDword(false, ExplorerPolicySubKey, "DisableSearchBoxSuggestions");

        return new PrivacyToggleState(
            TelemetryDisabled: allowTelemetry == 0,
            AdvertisingIdDisabled: adEnabled == 0,
            ActivityHistoryDisabled: activityFeed == 0,
            TailoredExperiencesDisabled: tailored == 0,
            BingWebSearchDisabled: disableBing == 1);
    }

    internal PrivacyShieldActionResult ApplyPrivacyToggles(PrivacyToggleState desired)
    {
        var targets = new (bool LocalMachine, string SubKey, string ValueName, int DesiredValue)[]
        {
            (true, TelemetrySubKey, "AllowTelemetry", desired.TelemetryDisabled ? 0 : 1),
            (false, AdvertisingSubKey, "Enabled", desired.AdvertisingIdDisabled ? 0 : 1),
            (true, ActivitySubKey, "EnableActivityFeed", desired.ActivityHistoryDisabled ? 0 : 1),
            (true, ActivitySubKey, "PublishUserActivities", desired.ActivityHistoryDisabled ? 0 : 1),
            (false, TailoredSubKey, "TailoredExperiencesWithDiagnosticDataEnabled", desired.TailoredExperiencesDisabled ? 0 : 1),
            (false, ExplorerPolicySubKey, "DisableSearchBoxSuggestions", desired.BingWebSearchDisabled ? 1 : 0)
        };

        if (!File.Exists(_backupPath))
        {
            var backupItems = new List<PrivacyShieldBackupItem>(targets.Length);
            foreach (var (lm, subKey, valName, _) in targets)
            {
                var (exists, prev) = _registry.ReadDword(lm, subKey, valName);
                backupItems.Add(new PrivacyShieldBackupItem(lm, subKey, valName, exists, prev));
            }

            try
            {
                var dir = Path.GetDirectoryName(_backupPath);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);
                File.WriteAllText(_backupPath, JsonSerializer.Serialize(new PrivacyShieldBackup(DateTimeOffset.UtcNow, backupItems), JsonOptions));
            }
            catch (Exception ex)
            {
                return new PrivacyShieldActionResult(false, $"Failed to write privacy backup: {ex.Message}", null);
            }
        }

        var errors = new List<string>();
        foreach (var (lm, subKey, valName, val) in targets)
        {
            if (!_registry.TryWriteDword(lm, subKey, valName, val, out var err) && !string.IsNullOrWhiteSpace(err))
                errors.Add($"{valName}: {err}");
        }

        return errors.Count == 0
            ? new PrivacyShieldActionResult(true, "Applied Windows privacy shield settings.", _backupPath)
            : new PrivacyShieldActionResult(false, $"Partial apply. Errors: {string.Join("; ", errors)}", _backupPath);
    }

    internal PrivacyShieldActionResult RestorePrivacyDefaults()
    {
        if (!File.Exists(_backupPath))
            return new PrivacyShieldActionResult(false, "No privacy shield backup found.", null);

        PrivacyShieldBackup? backup;
        try
        {
            backup = JsonSerializer.Deserialize<PrivacyShieldBackup>(File.ReadAllText(_backupPath), JsonOptions);
        }
        catch (Exception ex)
        {
            return new PrivacyShieldActionResult(false, $"Failed to read privacy backup: {ex.Message}", _backupPath);
        }

        if (backup is null)
            return new PrivacyShieldActionResult(false, "Privacy backup file is empty.", _backupPath);

        var errors = new List<string>();
        foreach (var item in backup.Entries)
        {
            if (item.Existed && item.PreviousValue.HasValue)
            {
                if (!_registry.TryWriteDword(item.LocalMachine, item.SubKeyPath, item.ValueName, item.PreviousValue.Value, out var err) &&
                    !string.IsNullOrWhiteSpace(err))
                {
                    errors.Add($"{item.ValueName}: {err}");
                }
            }
            else
            {
                if (!_registry.TryDeleteValue(item.LocalMachine, item.SubKeyPath, item.ValueName, out var err) &&
                    !string.IsNullOrWhiteSpace(err))
                {
                    errors.Add($"{item.ValueName}: {err}");
                }
            }
        }

        return errors.Count == 0
            ? new PrivacyShieldActionResult(true, "Restored Windows privacy settings from backup.", _backupPath)
            : new PrivacyShieldActionResult(false, $"Partial restore. Errors: {string.Join("; ", errors)}", _backupPath);
    }

    internal static IReadOnlyList<UsbThreatFinding> ScanRemovableDrive(string rootPath)
    {
        if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
            return [];

        var findings = new List<UsbThreatFinding>();
        var dirsToScan = new List<string> { Path.GetFullPath(rootPath) };
        try
        {
            dirsToScan.AddRange(Directory.EnumerateDirectories(dirsToScan[0]).Take(64));
        }
        catch
        {
            // Ignore restricted directories
        }

        foreach (var dir in dirsToScan)
        {
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir).Take(512);
            }
            catch
            {
                continue;
            }

            foreach (var file in files)
            {
                try
                {
                    var name = Path.GetFileName(file);
                    var attrs = File.GetAttributes(file);
                    var isHidden = (attrs & FileAttributes.Hidden) != 0 || (attrs & FileAttributes.System) != 0;

                    if (name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new UsbThreatFinding(file, name, "autorun-inf", isHidden, "USB autorun.inf auto-execution configuration found."));
                        continue;
                    }

                    if (HasDoubleExtensionExecutable(name))
                    {
                        findings.Add(new UsbThreatFinding(file, name, "double-extension", isHidden, $"Masquerading double-extension executable ({name})."));
                        continue;
                    }

                    var ext = Path.GetExtension(name);
                    if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase) && isHidden)
                    {
                        findings.Add(new UsbThreatFinding(file, name, "hidden-lnk", true, "Hidden shortcut (.lnk) on removable drive."));
                    }
                    else if (SuspiciousUsbScriptExtensions.Contains(ext))
                    {
                        findings.Add(new UsbThreatFinding(file, name, "script-dropper", isHidden, $"Potentially dangerous script/executable ({ext}) on removable drive."));
                    }
                }
                catch
                {
                    // Skip unreadable file entries
                }
            }
        }

        return findings;
    }

    internal static bool HasDoubleExtensionExecutable(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
            return false;

        var ext1 = Path.GetExtension(fileName);
        if (!ExecutableTailExtensions.Contains(ext1))
            return false;

        var withoutLast = Path.GetFileNameWithoutExtension(fileName);
        var ext2 = Path.GetExtension(withoutLast);
        return DecoyFirstExtensions.Contains(ext2);
    }

    private static IReadOnlyList<(string BrowserName, string UserDataRoot)> GetDefaultBrowserUserDataRoots()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
            return [];

        return
        [
            ("Chrome", Path.Combine(localAppData, "Google", "Chrome", "User Data")),
            ("Edge", Path.Combine(localAppData, "Microsoft", "Edge", "User Data")),
            ("Brave", Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data"))
        ];
    }
}
