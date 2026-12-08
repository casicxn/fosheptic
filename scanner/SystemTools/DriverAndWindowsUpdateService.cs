using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record InstalledDriverUpdateEntry(
    string DeviceName,
    string DeviceClass,
    string Manufacturer,
    string DriverVersion,
    string DriverDateText,
    int AgeDays,
    bool IsOutdated,
    string StatusLabel,
    string OfficialDownloadUrl);

internal sealed record PendingWindowsUpdateEntry(
    string Title,
    string KbArticle,
    double SizeMb,
    bool IsMandatory);

internal sealed record WindowsUpdateCheckResult(
    bool Success,
    int PendingCount,
    IReadOnlyList<PendingWindowsUpdateEntry> Updates,
    string Summary);

internal sealed class DriverAndWindowsUpdateService
{
    internal const string FallbackWindowsOptionalUpdatesUrl = "ms-settings:windowsupdate-optionalupdates";
    internal const string WindowsUpdateActionUrl = "ms-settings:windowsupdate-action";
    internal const int OutdatedDriverThresholdDays = 180;

    private static readonly HashSet<string> KeyDeviceClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Display",
        "Net",
        "MEDIA",
        "System",
        "SCSIAdapter",
        "USB",
        "Bluetooth",
        "HIDClass"
    };

    private static readonly (string Keyword, string Url)[] VendorDownloadUrls =
    [
        ("nvidia", "https://www.nvidia.com/Download/index.aspx"),
        ("geforce", "https://www.nvidia.com/Download/index.aspx"),
        ("amd", "https://www.amd.com/en/support/download/drivers.html"),
        ("radeon", "https://www.amd.com/en/support/download/drivers.html"),
        ("advanced micro devices", "https://www.amd.com/en/support/download/drivers.html"),
        ("intel", "https://www.intel.com/content/www/us/en/download-center/home.html"),
        ("realtek", "https://www.realtek.com/Download/Index"),
        ("asus", "https://www.asus.com/support/download-center/"),
        ("asustek", "https://www.asus.com/support/download-center/"),
        ("msi", "https://www.msi.com/support/download"),
        ("micro-star", "https://www.msi.com/support/download"),
        ("gigabyte", "https://www.gigabyte.com/Support/Consumer/Download"),
        ("lenovo", "https://pcsupport.lenovo.com/"),
        ("hp", "https://support.hp.com/drivers"),
        ("hewlett-packard", "https://support.hp.com/drivers"),
        ("dell", "https://www.dell.com/support/home/en-us?app=drivers"),
        ("logitech", "https://support.logi.com/"),
        ("razer", "https://www.razer.com/downloads"),
        ("steelseries", "https://steelseries.com/gg")
    ];

    internal Task<IReadOnlyList<InstalledDriverUpdateEntry>> ScanInstalledDriversAsync(CancellationToken ct = default) =>
        Task.Run(() => ScanInstalledDriversCore(ct), ct);

    internal static string GetOfficialVendorUrl(string? manufacturer, string? deviceName)
    {
        var combined = $"{manufacturer ?? string.Empty} {deviceName ?? string.Empty}".Trim();
        if (string.IsNullOrWhiteSpace(combined))
            return FallbackWindowsOptionalUpdatesUrl;

        foreach (var (keyword, url) in VendorDownloadUrls)
        {
            if (combined.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                return url;
        }

        return FallbackWindowsOptionalUpdatesUrl;
    }

    internal static (string DateText, int AgeDays, bool IsOutdated) ParseWmiDriverDate(string? wmiDate, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(wmiDate))
            return ("Unknown", 0, false);

        var trimmed = wmiDate.Trim();
        DateTimeOffset parsed;

        if (trimmed.Length >= 8 &&
            DateTime.TryParseExact(
                trimmed[..8],
                "yyyyMMdd",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var dt))
        {
            parsed = new DateTimeOffset(dt, TimeSpan.Zero);
        }
        else if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dto))
        {
            parsed = dto.ToUniversalTime();
        }
        else
        {
            return ("Unknown", 0, false);
        }

        var reference = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var ageDays = Math.Max(0, (int)Math.Floor((reference - parsed).TotalDays));
        var isOutdated = ageDays > OutdatedDriverThresholdDays;
        return (parsed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), ageDays, isOutdated);
    }

    internal static bool IsAllowedOfficialUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return false;

        var trimmed = url.Trim();
        if (trimmed.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase))
        {
            // Only allow safe Windows Settings URIs without whitespace/quotes/shell metacharacters.
            return !trimmed.Any(char.IsWhiteSpace) && !trimmed.Contains('"') && !trimmed.Contains('&');
        }

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                   !string.IsNullOrWhiteSpace(uri.Host);
        }

        return false;
    }

    internal static bool OpenOfficialUrl(string? url)
    {
        if (!IsAllowedOfficialUrl(url))
            return false;

        try
        {
            var psi = new ProcessStartInfo(url!.Trim())
            {
                UseShellExecute = true
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal Task<WindowsUpdateCheckResult> CheckWindowsUpdatesAsync(CancellationToken ct = default) =>
        Task.Run(() => CheckWindowsUpdatesCore(ct), ct);

    internal static bool StartWindowsUpdate(out string message)
    {
        if (!OperatingSystem.IsWindows())
        {
            message = "Windows Update is only supported on Windows.";
            return false;
        }

        var usoPath = Path.Combine(Environment.SystemDirectory, "UsoClient.exe");
        var scanStarted = false;

        if (File.Exists(usoPath))
        {
            try
            {
                var psi = new ProcessStartInfo(usoPath)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = Environment.SystemDirectory
                };
                psi.ArgumentList.Add("StartInteractiveScan");
                using var proc = Process.Start(psi);
                scanStarted = proc is not null;
            }
            catch (Exception ex) when (ex is Win32Exception or IOException)
            {
                scanStarted = false;
            }
        }

        var settingsOpened = OpenOfficialUrl(WindowsUpdateActionUrl);
        if (scanStarted || settingsOpened)
        {
            message = scanStarted
                ? "Windows Update scan triggered and Settings opened."
                : "Opened Windows Update Settings.";
            return true;
        }

        message = "Unable to launch Windows Update.";
        return false;
    }

    private static IReadOnlyList<InstalledDriverUpdateEntry> ScanInstalledDriversCore(CancellationToken ct)
    {
        var results = new List<InstalledDriverUpdateEntry>();
        if (!OperatingSystem.IsWindows())
            return results;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\cimv2",
                "SELECT DeviceName, DeviceClass, Manufacturer, DriverProviderName, DriverVersion, DriverDate, InfName FROM Win32_PnPSignedDriver");

            foreach (ManagementObject obj in searcher.Get())
            {
                ct.ThrowIfCancellationRequested();

                var deviceClass = obj["DeviceClass"]?.ToString()?.Trim() ?? string.Empty;
                if (!KeyDeviceClasses.Contains(deviceClass))
                    continue;

                var deviceName = obj["DeviceName"]?.ToString()?.Trim();
                if (string.IsNullOrWhiteSpace(deviceName))
                    continue;

                var infName = obj["InfName"]?.ToString()?.Trim() ?? string.Empty;
                var provider = obj["DriverProviderName"]?.ToString()?.Trim() ?? string.Empty;
                var manufacturer = obj["Manufacturer"]?.ToString()?.Trim() ?? string.Empty;

                // Skip generic inbox Microsoft drivers unless they are oem*.inf packages.
                var isInboxMicrosoft =
                    !infName.StartsWith("oem", StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(provider, "Microsoft", StringComparison.OrdinalIgnoreCase) ||
                     manufacturer.StartsWith("(Standard", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(manufacturer, "Microsoft", StringComparison.OrdinalIgnoreCase));

                if (isInboxMicrosoft)
                    continue;

                var version = obj["DriverVersion"]?.ToString()?.Trim() ?? "Unknown";
                var dedupKey = $"{deviceName}|{version}|{deviceClass}";
                if (!seen.Add(dedupKey))
                    continue;

                var effectiveMfr = !string.IsNullOrWhiteSpace(manufacturer)
                    ? manufacturer
                    : (!string.IsNullOrWhiteSpace(provider) ? provider : "Unknown");

                var (dateText, ageDays, isOutdated) = ParseWmiDriverDate(obj["DriverDate"]?.ToString());
                var statusLabel = dateText == "Unknown"
                    ? "Unknown Date"
                    : (isOutdated ? $"Older than 6 months ({ageDays}d)" : $"Recent ({ageDays}d)");

                var officialUrl = GetOfficialVendorUrl(effectiveMfr, deviceName);

                results.Add(new InstalledDriverUpdateEntry(
                    DeviceName: deviceName,
                    DeviceClass: deviceClass,
                    Manufacturer: effectiveMfr,
                    DriverVersion: version,
                    DriverDateText: dateText,
                    AgeDays: ageDays,
                    IsOutdated: isOutdated,
                    StatusLabel: statusLabel,
                    OfficialDownloadUrl: officialUrl));
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // Graceful fallback when WMI is unavailable.
        }

        return results
            .OrderByDescending(d => d.IsOutdated)
            .ThenByDescending(d => d.AgeDays)
            .ThenBy(d => d.DeviceName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static WindowsUpdateCheckResult CheckWindowsUpdatesCore(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return new WindowsUpdateCheckResult(false, 0, [], "Windows Update check is only supported on Windows.");

        object? session = null;
        object? searcher = null;
        object? searchResult = null;
        object? updatesCollection = null;

        try
        {
            ct.ThrowIfCancellationRequested();

            var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
            if (sessionType is null)
                return new WindowsUpdateCheckResult(false, 0, [], "Windows Update COM session is unavailable.");

            session = Activator.CreateInstance(sessionType);
            if (session is null)
                return new WindowsUpdateCheckResult(false, 0, [], "Failed to initialize Microsoft.Update.Session.");

            searcher = sessionType.InvokeMember("CreateUpdateSearcher", BindingFlags.InvokeMethod, null, session, null);
            if (searcher is null)
                return new WindowsUpdateCheckResult(false, 0, [], "Failed to create Windows Update searcher.");

            ct.ThrowIfCancellationRequested();
            searchResult = searcher.GetType().InvokeMember(
                "Search",
                BindingFlags.InvokeMethod,
                null,
                searcher,
                ["IsInstalled=0 and Type='Software' and IsHidden=0"]);

            if (searchResult is null)
                return new WindowsUpdateCheckResult(false, 0, [], "Windows Update search returned no result.");

            updatesCollection = searchResult.GetType().InvokeMember("Updates", BindingFlags.GetProperty, null, searchResult, null);
            if (updatesCollection is null)
                return new WindowsUpdateCheckResult(true, 0, [], "No pending Windows updates found.");

            var countObj = updatesCollection.GetType().InvokeMember("Count", BindingFlags.GetProperty, null, updatesCollection, null);
            var count = Convert.ToInt32(countObj ?? 0, CultureInfo.InvariantCulture);
            var list = new List<PendingWindowsUpdateEntry>(count);

            for (var i = 0; i < count; i++)
            {
                ct.ThrowIfCancellationRequested();
                object? upd = null;
                object? kbCollection = null;
                try
                {
                    upd = updatesCollection.GetType().InvokeMember("Item", BindingFlags.GetProperty, null, updatesCollection, [i]);
                    if (upd is null) continue;

                    var title = upd.GetType().InvokeMember("Title", BindingFlags.GetProperty, null, upd, null)?.ToString() ?? "Windows Update";
                    var maxBytesObj = upd.GetType().InvokeMember("MaxDownloadSize", BindingFlags.GetProperty, null, upd, null);
                    var sizeMb = Math.Round(Convert.ToDouble(maxBytesObj ?? 0, CultureInfo.InvariantCulture) / (1024.0 * 1024.0), 1);
                    var isMandatory = Convert.ToBoolean(
                        upd.GetType().InvokeMember("IsMandatory", BindingFlags.GetProperty, null, upd, null) ?? false,
                        CultureInfo.InvariantCulture);

                    var kbArticle = string.Empty;
                    kbCollection = upd.GetType().InvokeMember("KBArticleIDs", BindingFlags.GetProperty, null, upd, null);
                    if (kbCollection is not null)
                    {
                        var kbCount = Convert.ToInt32(
                            kbCollection.GetType().InvokeMember("Count", BindingFlags.GetProperty, null, kbCollection, null) ?? 0,
                            CultureInfo.InvariantCulture);
                        if (kbCount > 0)
                        {
                            var kbVal = kbCollection.GetType().InvokeMember("Item", BindingFlags.GetProperty, null, kbCollection, [0])?.ToString();
                            if (!string.IsNullOrWhiteSpace(kbVal))
                                kbArticle = kbVal.StartsWith("KB", StringComparison.OrdinalIgnoreCase) ? kbVal : $"KB{kbVal}";
                        }
                    }

                    list.Add(new PendingWindowsUpdateEntry(title, kbArticle, sizeMb, isMandatory));
                }
                finally
                {
                    ReleaseCom(kbCollection);
                    ReleaseCom(upd);
                }
            }

            var summary = list.Count == 0
                ? "Windows is up to date (0 pending software updates)."
                : $"Found {list.Count} pending Windows update(s).";
            return new WindowsUpdateCheckResult(true, list.Count, list, summary);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new WindowsUpdateCheckResult(false, 0, [], $"Windows Update check unavailable ({ex.Message}).");
        }
        finally
        {
            ReleaseCom(updatesCollection);
            ReleaseCom(searchResult);
            ReleaseCom(searcher);
            ReleaseCom(session);
        }
    }

    private static void ReleaseCom(object? comObject)
    {
        if (comObject is not null && OperatingSystem.IsWindows() && Marshal.IsComObject(comObject))
        {
            try { Marshal.FinalReleaseComObject(comObject); } catch { }
        }
    }
}
