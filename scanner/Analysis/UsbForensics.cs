using System.Text.RegularExpressions;
using Fosheptic.Wire;

namespace Fosheptic.Scanner.Analysis;

internal sealed record UsbVidPidInfo(
    string Vid,
    string Pid,
    string Vendor,
    bool IsKnownVendor,
    bool IsSuspiciousHid,
    bool IsDmaBridge);

internal sealed record UsbDeviceEntry(
    Evidence Item,
    UsbVidPidInfo? Parsed,
    string Vendor,
    string VidPidDisplay,
    bool IsSuspiciousHid,
    bool IsDmaBridge,
    string FirstSeenDisplay,
    string LastSeenDisplay,
    string Summary,
    string ProvenanceText);

internal sealed record ExternalDriveActivityEntry(
    Evidence Item,
    string TypeLabel,
    string NameOrDrive,
    string? Extension,
    string? FullPath,
    DateTimeOffset? ObservedAt);

internal sealed record UsbAnalysisResult(
    IReadOnlyList<UsbDeviceEntry> Devices,
    IReadOnlyList<ExternalDriveActivityEntry> ExternalActivity,
    IReadOnlyList<ExternalDriveActivityEntry> SetupInstalls,
    IReadOnlySet<string> VerifiedDrives);

internal static partial class UsbForensics
{
    private static readonly IReadOnlyDictionary<string, string> UsbVendors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["0951"] = "Kingston Technology",
        ["0781"] = "SanDisk Corp.",
        ["04E8"] = "Samsung Electronics",
        ["0930"] = "Toshiba Corp.",
        ["05DC"] = "Lexar Media",
        ["1B1C"] = "Corsair",
        ["125F"] = "ADATA Technology",
        ["8564"] = "Transcend Information",
        ["0BC2"] = "Seagate Technology",
        ["1058"] = "Western Digital",
        ["154B"] = "PNY Technologies",
        ["054C"] = "Sony Corp.",
        ["0634"] = "Crucial / Micron Technology",
        ["18A5"] = "Verbatim",
        ["8087"] = "Intel Corp.",
        ["0BDA"] = "Realtek Semiconductor",
        ["046D"] = "Logitech",
        ["1532"] = "Razer Inc.",
        ["090C"] = "Silicon Motion (Flash Controller)",
        ["13FE"] = "Phison Electronics (Flash Controller)",
        ["058F"] = "Alcor Micro Corp.",
        ["1F75"] = "Innostor Technology",
        ["1005"] = "Apacer Technology",
        ["045E"] = "Microsoft Corp.",
        ["05AC"] = "Apple Inc.",
        ["2109"] = "VIA Labs",
        ["174C"] = "ASMedia Technology",
        ["152D"] = "JMicron Technology",
        ["048D"] = "Integrated Technology Express",
        ["0718"] = "Imation Corp.",
        ["1307"] = "USBest / Silicon Power",
        ["0908"] = "Siemens / Flash",
        ["0E8D"] = "MediaTek Inc.",
        ["1516"] = "CompUSA / Skymedi",
        ["1A86"] = "QinHeng Electronics (CH340/CH341 USB-Serial)",
        ["10C4"] = "Silicon Labs (CP210x USB-UART Bridge)",
        ["0403"] = "FTDI (FT232R/FT601 USB-Serial/DMA Bridge)",
        ["2341"] = "Arduino LLC (HID Microcontroller)",
        ["2A03"] = "Arduino.org (HID Microcontroller)",
        ["1B4F"] = "SparkFun Electronics (Pro Micro HID)",
        ["2E8A"] = "Raspberry Pi (RP2040 / Pico HID)",
        ["04D8"] = "Microchip Technology (PIC/HID)",
        ["16C0"] = "Van Ooijen / Teensy (HID)",
        ["0483"] = "STMicroelectronics (STM32 HID/DFU)",
        ["10EE"] = "Xilinx Inc. (FPGA / DMA Card)",
        ["2008"] = "Collective Minds (Cronus Zen/Max)",
        ["303A"] = "Espressif Systems (ESP32-S2/S3 USB HID)",
        ["239A"] = "Adafruit Industries (HID/MCU)",
        ["09DA"] = "A4Tech / Bloody (Programmable Mouse)"
    };

    private static readonly HashSet<string> SuspiciousHidSerialVids = new(StringComparer.OrdinalIgnoreCase)
    {
        "1A86", "10C4", "0403", "2341", "2A03", "1B4F", "2E8A", "16C0", "303A", "10EE", "2008"
    };

    private static readonly HashSet<string> ExternalExecutionSources = new(StringComparer.OrdinalIgnoreCase)
    {
        "windows-bam-dam", "amcache-history", "shimcache-history", "userassist-history",
        "windows-prefetch", "windows-processes", "user-files", "download-history"
    };

    internal static IReadOnlyDictionary<string, string> VendorDictionary => UsbVendors;

    internal static UsbVidPidInfo? ParseVidPid(string? raw)
    {
        var str = (raw ?? string.Empty).Trim().ToUpperInvariant();
        if (str.Length == 0) return null;

        var vidMatch = VidRegex().Match(str);
        var pidMatch = PidRegex().Match(str);
        var vid = vidMatch.Success ? vidMatch.Groups[1].Value : null;
        var pid = pidMatch.Success ? pidMatch.Groups[1].Value : null;

        if (vid is null)
        {
            var pair = VidPidPairRegex().Match(str);
            if (pair.Success)
            {
                vid = pair.Groups[1].Value;
                pid = pair.Groups[2].Value;
            }
            else
            {
                var single = SingleHex4Regex().Match(str);
                if (single.Success) vid = single.Groups[1].Value;
            }
        }

        if (vid is null) return null;
        var known = UsbVendors.TryGetValue(vid, out var vendor);
        vendor ??= "Unknown Vendor";
        var isSuspiciousHid = SuspiciousHidSerialVids.Contains(vid);
        var isDmaBridge = (vid == "0403" && pid == "601F") || vid == "10EE";
        return new(vid, pid ?? "—", vendor, known, isSuspiciousHid, isDmaBridge);
    }

    internal static string? ExtractDriveLetter(Evidence? item)
    {
        if (item is null) return null;
        if (!string.IsNullOrWhiteSpace(item.LocationClass))
        {
            var lm = DriveClassRegex().Match(item.LocationClass.Trim());
            if (lm.Success) return lm.Groups[1].Value.ToUpperInvariant();
        }
        if (!string.IsNullOrWhiteSpace(item.FullPath))
        {
            var pm = DrivePathRegex().Match(item.FullPath.Trim());
            if (pm.Success) return pm.Groups[1].Value.ToUpperInvariant();
        }
        return null;
    }

    internal static HashSet<string> CollectVerifiedUsbDrives(IReadOnlyList<Evidence>? evidence)
    {
        var drives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (evidence is null) return drives;
        foreach (var item in evidence)
        {
            if (item.Source != "usb-file-activity") continue;
            if (item.Value is not ("usb-recent-link" or "usb-shellbag-navigation" or "usb-mount-point")) continue;
            var letter = ExtractDriveLetter(item);
            if (!string.IsNullOrEmpty(letter) && !string.Equals(letter, "C", StringComparison.OrdinalIgnoreCase))
                drives.Add(letter);
        }
        return drives;
    }

    internal static bool IsVerifiedUsbActivityItem(Evidence? item, IReadOnlySet<string>? verifiedDrives = null)
    {
        if (item is null) return false;
        if (item.Source == "usb-file-activity")
        {
            if (item.Value == "recent-doc-open")
            {
                var drv = ExtractDriveLetter(item);
                return !string.IsNullOrEmpty(drv) && !string.Equals(drv, "C", StringComparison.OrdinalIgnoreCase);
            }
            return true;
        }
        if (ExternalExecutionSources.Contains(item.Source) ||
            EvidenceAnalysis.IsProcessSource(item.Source) ||
            EvidenceAnalysis.IsUserFileSource(item.Source) ||
            EvidenceAnalysis.IsPrefetchSource(item.Source))
        {
            var drv = ExtractDriveLetter(item);
            if (string.IsNullOrEmpty(drv) || string.Equals(drv, "C", StringComparison.OrdinalIgnoreCase)) return false;
            if (string.Equals(drv, "D", StringComparison.OrdinalIgnoreCase))
                return verifiedDrives?.Contains("D") == true;
            if (verifiedDrives is { Count: > 0 } && verifiedDrives.Contains(drv))
                return true;
            return !string.IsNullOrWhiteSpace(item.FullPath) && NonPrimaryDriveRegex().IsMatch(item.FullPath.Trim());
        }
        return false;
    }

    internal static UsbAnalysisResult Analyze(ScanReport report)
    {
        var evidence = report.Evidence ?? [];
        var verifiedDrives = CollectVerifiedUsbDrives(evidence);

        var devices = new List<UsbDeviceEntry>();
        var externalActivity = new List<ExternalDriveActivityEntry>();
        var setupInstalls = new List<ExternalDriveActivityEntry>();

        foreach (var item in evidence)
        {
            if (item.Source == "windows-usb-history")
            {
                var parsed = ParseVidPid($"{item.Name} {item.FullPath}");
                var vendor = parsed?.Vendor ?? "Unknown Vendor";
                var vidPidDisplay = parsed is not null ? $"VID_{parsed.Vid} · PID_{parsed.Pid}" : (item.Name ?? "—");
                var firstSeen = item.ObservedAt is { } obs ? obs.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "Recorded (no timestamp)";
                var lastSeen = !string.IsNullOrWhiteSpace(item.RelatedName)
                    ? item.RelatedName!
                    : item.ObservedAt is { } obs2 ? obs2.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "Recorded (no timestamp)";
                devices.Add(new(
                    item,
                    parsed,
                    vendor,
                    vidPidDisplay,
                    parsed?.IsSuspiciousHid == true,
                    parsed?.IsDmaBridge == true,
                    firstSeen,
                    lastSeen,
                    item.FullPath ?? "",
                    SmartTriage.ProvenanceLabel(item)));
            }

            if (IsVerifiedUsbActivityItem(item, verifiedDrives))
            {
                var ext = SmartTriage.ExtractFileExtension(item);
                var typeLabel = item.Source == "usb-file-activity"
                    ? SmartTriage.ValueLabel(item.Value)
                    : $"External Drive ({EvidenceAnalysis.TitleFor(item.Source)})";
                var nameOrDrive = item.Name ?? item.LocationClass ?? "USB / External Activity";
                var entry = new ExternalDriveActivityEntry(item, typeLabel, nameOrDrive, ext, item.FullPath, item.ObservedAt);
                externalActivity.Add(entry);
                if (item.Value == "usb-storage-install")
                    setupInstalls.Add(entry);
            }
        }

        return new(devices, externalActivity, setupInstalls, verifiedDrives);
    }

    internal static IReadOnlyList<UsbDeviceEntry> SearchDevices(UsbAnalysisResult result, string? query, bool fuzzy = true)
    {
        if (string.IsNullOrWhiteSpace(query)) return result.Devices;
        var scored = new List<(UsbDeviceEntry Entry, int Score)>();
        foreach (var d in result.Devices)
        {
            var blob = string.Join(' ',
                d.Vendor, d.Parsed?.Vid, d.Parsed?.Pid, d.Item.Name, d.Item.FullPath,
                d.Item.RelatedName, d.ProvenanceText, d.FirstSeenDisplay, d.LastSeenDisplay,
                d.IsSuspiciousHid ? "hid serial bridge" : "",
                d.IsDmaBridge ? "dma fpga ft601" : "",
                "usb usbstor");
            var m = SmartTriage.FuzzyMatch(blob, query, fuzzy);
            if (m is not null) scored.Add((d, m.Score));
        }
        return scored.OrderByDescending(x => x.Score).Select(x => x.Entry).ToList();
    }

    internal static IReadOnlyList<ExternalDriveActivityEntry> SearchExternalActivity(UsbAnalysisResult result, string? query, bool fuzzy = true)
    {
        if (string.IsNullOrWhiteSpace(query)) return result.ExternalActivity;
        var scored = new List<(ExternalDriveActivityEntry Entry, int Score)>();
        foreach (var a in result.ExternalActivity)
        {
            var blob = string.Join(' ',
                a.TypeLabel, a.NameOrDrive, a.FullPath, a.Item.RelatedName, a.Item.LocationClass,
                a.Item.Provenance, a.Item.Source, EvidenceAnalysis.TitleFor(a.Item.Source),
                a.Item.Value, a.Extension, "usb removable external harici");
            var m = SmartTriage.FuzzyMatch(blob, query, fuzzy);
            if (m is not null) scored.Add((a, m.Score));
        }
        return scored.OrderByDescending(x => x.Score).Select(x => x.Entry).ToList();
    }

    [GeneratedRegex(@"VID[_:\s-]*([0-9A-F]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex VidRegex();
    [GeneratedRegex(@"PID[_:\s-]*([0-9A-F]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex PidRegex();
    [GeneratedRegex(@"\b([0-9A-F]{4})[:&_-]([0-9A-F]{4})\b", RegexOptions.CultureInvariant)]
    private static partial Regex VidPidPairRegex();
    [GeneratedRegex(@"\b([0-9A-F]{4})\b", RegexOptions.CultureInvariant)]
    private static partial Regex SingleHex4Regex();
    [GeneratedRegex(@"^drive-([a-z])$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DriveClassRegex();
    [GeneratedRegex(@"^([a-z]):\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DrivePathRegex();
    [GeneratedRegex(@"^[e-z]:\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NonPrimaryDriveRegex();
}
