using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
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

internal sealed partial class PrivacyAndBrowserAuditService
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

        var (activeNames, activePaths) = GetActiveAudioCaptureProcesses();
        return DeduplicateAndSortDeviceEntries(results, activeNames, activePaths);
    }

    internal static bool IsConsentEntryActive(long startFileTime, long stopFileTime) =>
        startFileTime > 0 && (stopFileTime == 0 || stopFileTime < startFileTime);

    internal static IReadOnlyList<PrivacyDeviceAccessEntry> DeduplicateAndSortDeviceEntries(
        IEnumerable<PrivacyDeviceAccessEntry> entries,
        IReadOnlySet<string>? activeProcessNames = null,
        IReadOnlySet<string>? activeProcessPaths = null)
    {
        var enriched = new List<PrivacyDeviceAccessEntry>();
        var matchedActiveNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in entries)
        {
            var isActive = entry.IsActiveNow;
            if (!isActive &&
                entry.DeviceType.Equals("microphone", StringComparison.OrdinalIgnoreCase) &&
                MatchesActiveAudioCapture(entry.AppIdentifier, activeProcessNames, activeProcessPaths, out var matchedName))
            {
                isActive = true;
                if (!string.IsNullOrWhiteSpace(matchedName))
                    matchedActiveNames.Add(matchedName);
            }
            else if (isActive &&
                     entry.DeviceType.Equals("microphone", StringComparison.OrdinalIgnoreCase) &&
                     MatchesActiveAudioCapture(entry.AppIdentifier, activeProcessNames, activeProcessPaths, out var mName) &&
                     !string.IsNullOrWhiteSpace(mName))
            {
                matchedActiveNames.Add(mName);
            }

            enriched.Add(isActive == entry.IsActiveNow ? entry : entry with { IsActiveNow = isActive });
        }

        // Add any live WASAPI capture processes that were not present in ConsentStore
        if (activeProcessPaths is not null)
        {
            foreach (var procPath in activeProcessPaths)
            {
                var procStem = Path.GetFileNameWithoutExtension(procPath);
                if (!string.IsNullOrWhiteSpace(procStem) && !matchedActiveNames.Contains(procStem))
                {
                    enriched.Add(new PrivacyDeviceAccessEntry(
                        DeviceType: "microphone",
                        AppIdentifier: procPath,
                        IsPackaged: false,
                        IsActiveNow: true,
                        LastUsedStartUtc: DateTimeOffset.UtcNow,
                        LastUsedStopUtc: null));
                    matchedActiveNames.Add(procStem);
                }
            }
        }

        if (activeProcessNames is not null)
        {
            foreach (var procName in activeProcessNames)
            {
                if (!string.IsNullOrWhiteSpace(procName) && !matchedActiveNames.Contains(procName))
                {
                    enriched.Add(new PrivacyDeviceAccessEntry(
                        DeviceType: "microphone",
                        AppIdentifier: $"{procName}.exe",
                        IsPackaged: false,
                        IsActiveNow: true,
                        LastUsedStartUtc: DateTimeOffset.UtcNow,
                        LastUsedStopUtc: null));
                    matchedActiveNames.Add(procName);
                }
            }
        }

        var deduped = new Dictionary<string, PrivacyDeviceAccessEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in enriched)
        {
            var key = NormalizeDeviceAppKey(entry.DeviceType, entry.AppIdentifier);
            if (!deduped.TryGetValue(key, out var existing) || IsBetterDeviceEntry(entry, existing))
                deduped[key] = entry;
        }

        return deduped.Values
            .OrderByDescending(static r => r.IsActiveNow)
            .ThenByDescending(static r => r.LastUsedStartUtc ?? DateTimeOffset.MinValue)
            .ThenBy(static r => r.AppIdentifier, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static string NormalizeDeviceAppKey(string deviceType, string appIdentifier)
    {
        var norm = (appIdentifier ?? string.Empty).Trim().Replace('/', '\\');
        norm = VersionedAppFolderRegex().Replace(norm, "\\");
        return $"{deviceType.ToLowerInvariant()}|{norm.ToLowerInvariant()}";
    }

    private static bool IsBetterDeviceEntry(PrivacyDeviceAccessEntry candidate, PrivacyDeviceAccessEntry existing)
    {
        if (candidate.IsActiveNow != existing.IsActiveNow)
            return candidate.IsActiveNow;

        var candStart = candidate.LastUsedStartUtc ?? DateTimeOffset.MinValue;
        var existStart = existing.LastUsedStartUtc ?? DateTimeOffset.MinValue;
        if (candStart != existStart)
            return candStart > existStart;

        var candExists = File.Exists(candidate.AppIdentifier);
        var existExists = File.Exists(existing.AppIdentifier);
        if (candExists != existExists)
            return candExists;

        return string.Compare(candidate.AppIdentifier, existing.AppIdentifier, StringComparison.OrdinalIgnoreCase) > 0;
    }

    private static bool MatchesActiveAudioCapture(
        string appIdentifier,
        IReadOnlySet<string>? activeProcessNames,
        IReadOnlySet<string>? activeProcessPaths,
        out string? matchedProcessName)
    {
        matchedProcessName = null;
        if (string.IsNullOrWhiteSpace(appIdentifier))
            return false;

        var norm = appIdentifier.Trim().Replace('/', '\\');
        if (activeProcessPaths is not null && activeProcessPaths.Contains(norm))
        {
            matchedProcessName = Path.GetFileNameWithoutExtension(norm);
            return true;
        }

        if (activeProcessNames is null || activeProcessNames.Count == 0)
            return false;

        var fileStem = Path.GetFileNameWithoutExtension(norm);
        if (!string.IsNullOrWhiteSpace(fileStem) && activeProcessNames.Contains(fileStem))
        {
            matchedProcessName = fileStem;
            return true;
        }

        // Match Packaged AUMID or folder-based app family (e.g., Discord\app-1.0.9271\Discord.exe)
        foreach (var procName in activeProcessNames)
        {
            if (procName.Length >= 3 && norm.Contains(procName, StringComparison.OrdinalIgnoreCase))
            {
                matchedProcessName = procName;
                return true;
            }
        }

        return false;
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

                var isActive = IsConsentEntryActive(startFileTime, stopFileTime);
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

    internal static (HashSet<string> ProcessNames, HashSet<string> ProcessPaths) GetActiveAudioCaptureProcesses()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows())
            return (names, paths);

        try
        {
            var enumeratorType = Type.GetTypeFromCLSID(new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E"));
            if (enumeratorType is null)
                return (names, paths);

            var enumerator = (IMMDeviceEnumerator?)Activator.CreateInstance(enumeratorType);
            if (enumerator is null)
                return (names, paths);

            try
            {
                // EDataFlow.eCapture = 1, DEVICE_STATE_ACTIVE = 1
                if (enumerator.EnumAudioEndpoints(1, 1, out var collection) != 0 || collection is null)
                    return (names, paths);

                try
                {
                    if (collection.GetCount(out var deviceCount) != 0)
                        return (names, paths);

                    var iidSessionManager2 = new Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F");
                    for (uint i = 0; i < deviceCount; i++)
                    {
                        if (collection.Item(i, out var device) != 0 || device is null)
                            continue;

                        try
                        {
                            if (device.Activate(ref iidSessionManager2, 23 /* CLSCTX_ALL */, IntPtr.Zero, out var mgrObj) != 0 ||
                                mgrObj is not IAudioSessionManager2 sessionMgr)
                            {
                                continue;
                            }

                            try
                            {
                                if (sessionMgr.GetSessionEnumerator(out var sessionEnum) != 0 || sessionEnum is null)
                                    continue;

                                try
                                {
                                    if (sessionEnum.GetCount(out var sessionCount) != 0)
                                        continue;

                                    for (var s = 0; s < sessionCount; s++)
                                    {
                                        if (sessionEnum.GetSession(s, out var ctrl) != 0 || ctrl is null)
                                            continue;

                                        try
                                        {
                                            if (ctrl.GetState(out var state) != 0 || state != 1 /* AudioSessionStateActive */)
                                                continue;

                                            if (ctrl is IAudioSessionControl2 ctrl2 &&
                                                ctrl2.GetProcessId(out var pid) == 0 &&
                                                pid > 0)
                                            {
                                                TryRecordProcessIdentity((int)pid, names, paths);
                                            }
                                        }
                                        finally
                                        {
                                            Marshal.ReleaseComObject(ctrl);
                                        }
                                    }
                                }
                                finally
                                {
                                    Marshal.ReleaseComObject(sessionEnum);
                                }
                            }
                            finally
                            {
                                Marshal.ReleaseComObject(sessionMgr);
                            }
                        }
                        finally
                        {
                            Marshal.ReleaseComObject(device);
                        }
                    }
                }
                finally
                {
                    Marshal.ReleaseComObject(collection);
                }
            }
            finally
            {
                Marshal.ReleaseComObject(enumerator);
            }
        }
        catch
        {
            // Core Audio COM may be unavailable on headless/server environments
        }

        return (names, paths);
    }

    private static void TryRecordProcessIdentity(int pid, HashSet<string> names, HashSet<string> paths)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            if (!string.IsNullOrWhiteSpace(proc.ProcessName))
                names.Add(proc.ProcessName);

            try
            {
                var exe = proc.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(exe))
                    paths.Add(exe.Replace('/', '\\'));
            }
            catch
            {
                // MainModule can fail across integrity levels
            }
        }
        catch
        {
            // Process may have exited
        }
    }

    [GeneratedRegex(@"\\(?:app|version)-\d+(?:\.\d+)+\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VersionedAppFolderRegex();

    [ComImport]
    [Guid("A95664D2-9614-4F35-A746-DE8DB63617E6")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceEnumerator
    {
        [PreserveSig]
        int EnumAudioEndpoints(int dataFlow, uint dwStateMask, out IMMDeviceCollection ppDevices);
    }

    [ComImport]
    [Guid("0BD7A1BE-7A1A-44DB-8397-CC539238725E")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceCollection
    {
        [PreserveSig]
        int GetCount(out uint pcDevices);

        [PreserveSig]
        int Item(uint nDevice, out IMMDevice ppDevice);
    }

    [ComImport]
    [Guid("D666063F-1587-4E43-81F1-B948E807363F")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDevice
    {
        [PreserveSig]
        int Activate(ref Guid iid, uint dwClsCtx, IntPtr pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
    }

    [ComImport]
    [Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionManager2
    {
        [PreserveSig]
        int GetAudioSessionControl(IntPtr AudioSessionGuid, uint StreamFlags, out IntPtr SessionControl);

        [PreserveSig]
        int GetSimpleAudioVolume(IntPtr AudioSessionGuid, uint StreamFlags, out IntPtr AudioVolume);

        [PreserveSig]
        int GetSessionEnumerator(out IAudioSessionEnumerator SessionEnum);
    }

    [ComImport]
    [Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionEnumerator
    {
        [PreserveSig]
        int GetCount(out int SessionCount);

        [PreserveSig]
        int GetSession(int SessionCount, out IAudioSessionControl Session);
    }

    [ComImport]
    [Guid("F4B1A599-7266-4319-A8CA-E70ACB11E8CD")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionControl
    {
        [PreserveSig]
        int GetState(out int pRetVal);
    }

    [ComImport]
    [Guid("BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionControl2
    {
        [PreserveSig]
        int GetState(out int pRetVal);

        [PreserveSig]
        int GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);

        [PreserveSig]
        int SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string Value, ref Guid EventContext);

        [PreserveSig]
        int GetIconPath([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);

        [PreserveSig]
        int SetIconPath([MarshalAs(UnmanagedType.LPWStr)] string Value, ref Guid EventContext);

        [PreserveSig]
        int GetGroupingParam(out Guid pRetVal);

        [PreserveSig]
        int SetGroupingParam(ref Guid Override, ref Guid EventContext);

        [PreserveSig]
        int RegisterAudioSessionNotification(IntPtr NewNotifications);

        [PreserveSig]
        int UnregisterAudioSessionNotification(IntPtr NewNotifications);

        [PreserveSig]
        int GetSessionIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);

        [PreserveSig]
        int GetSessionInstanceIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);

        [PreserveSig]
        int GetProcessId(out uint pRetVal);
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
