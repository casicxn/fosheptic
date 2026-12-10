using System.Collections;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record SmartDiskSnapshot(
    string Model,
    string MediaType,
    string BusType,
    string HealthStatus,
    double? TemperatureC,
    int? WearPercent,
    long? PowerOnHours,
    long? ReadErrorsTotal,
    long? WriteErrorsTotal,
    string WarningSummary)
{
    public string DeviceId { get; init; } = string.Empty;
    public bool ReliabilityCountersAvailable { get; init; }
}

internal static class SmartDiskMonitor
{
    private const string StorageNamespace = @"root\Microsoft\Windows\Storage";

    internal static List<SmartDiskSnapshot> QueryDisks()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        object? locator = null;
        object? services = null;
        try
        {
            var locatorType = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (locatorType is null)
                return [];

            locator = Activator.CreateInstance(locatorType);
            if (locator is null)
                return [];

            services = locatorType.InvokeMember(
                "ConnectServer",
                BindingFlags.InvokeMethod,
                null,
                locator,
                [".", StorageNamespace]);

            if (services is null)
                return [];

            var reliabilityByDeviceId = TryQueryReliabilityCounters(services);
            var disks = QueryPhysicalDisks(services, reliabilityByDeviceId);
            return disks;
        }
        catch
        {
            return [];
        }
        finally
        {
            ReleaseCom(services);
            ReleaseCom(locator);
        }
    }

    internal static string MapMediaType(int? mediaType) => mediaType switch
    {
        3 => "HDD",
        4 => "SSD",
        5 => "SCM",
        _ => "Unspecified"
    };

    internal static string MapBusType(int? busType) => busType switch
    {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "1394",
        5 => "SSA",
        6 => "Fibre Channel",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "File Backed Virtual",
        16 => "Storage Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Unknown"
    };

    internal static string MapHealthStatus(int? healthStatus) => healthStatus switch
    {
        0 => "Healthy",
        1 => "Warning",
        2 => "Unhealthy",
        _ => "Unknown"
    };

    internal static string BuildWarningSummary(
        string healthStatus,
        double? temperatureC,
        int? wearPercent,
        long? readErrorsTotal,
        long? writeErrorsTotal,
        bool reliabilityAvailable)
    {
        var warnings = new List<string>();

        if (string.Equals(healthStatus, "Unhealthy", StringComparison.OrdinalIgnoreCase))
            warnings.Add("Disk reports Unhealthy status — back up data immediately");
        else if (string.Equals(healthStatus, "Warning", StringComparison.OrdinalIgnoreCase))
            warnings.Add("Disk reports Health Warning status");

        if (temperatureC is >= 75.0)
            warnings.Add($"Critical temperature ({temperatureC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C)");
        else if (temperatureC is >= 65.0)
            warnings.Add($"Elevated temperature ({temperatureC.Value.ToString("0.0", CultureInfo.InvariantCulture)} °C)");

        if (wearPercent is >= 90)
            warnings.Add($"Critical flash wear ({wearPercent.Value}%)");
        else if (wearPercent is >= 80)
            warnings.Add($"High flash wear ({wearPercent.Value}%)");

        if ((readErrorsTotal ?? 0) > 0)
            warnings.Add($"Read errors: {readErrorsTotal!.Value}");

        if ((writeErrorsTotal ?? 0) > 0)
            warnings.Add($"Write errors: {writeErrorsTotal!.Value}");

        if (warnings.Count > 0)
            return string.Join("; ", warnings);

        return reliabilityAvailable
            ? "No S.M.A.R.T. warnings"
            : "Healthy (detailed reliability counters require admin privileges)";
    }

    private static Dictionary<string, ReliabilityCounterRow> TryQueryReliabilityCounters(object services)
    {
        var map = new Dictionary<string, ReliabilityCounterRow>(StringComparer.OrdinalIgnoreCase);
        object? counterSet = null;
        try
        {
            counterSet = services.GetType().InvokeMember(
                "ExecQuery",
                BindingFlags.InvokeMethod,
                null,
                services,
                ["SELECT DeviceId, Temperature, Wear, PowerOnHours, ReadErrorsTotal, WriteErrorsTotal FROM MSFT_StorageReliabilityCounter"]);

            if (counterSet is not IEnumerable enumerable)
                return map;

            foreach (var item in enumerable)
            {
                if (item is null) continue;
                try
                {
                    var devId = ReadString(item, "DeviceId")?.Trim();
                    if (string.IsNullOrWhiteSpace(devId)) continue;

                    var tempRaw = ReadDouble(item, "Temperature");
                    var tempC = tempRaw is >= 1.0 and <= 130.0 ? Math.Round(tempRaw.Value, 1) : (double?)null;
                    var wearRaw = ReadInt(item, "Wear");
                    int? wearPct = wearRaw is >= 0 and <= 100 ? wearRaw : null;
                    var poh = ReadLong(item, "PowerOnHours");
                    var readErr = ReadLong(item, "ReadErrorsTotal");
                    var writeErr = ReadLong(item, "WriteErrorsTotal");

                    map[devId] = new ReliabilityCounterRow(tempC, wearPct, poh, readErr, writeErr);
                }
                catch
                {
                    // Skip unreadable counter entry.
                }
                finally
                {
                    ReleaseCom(item);
                }
            }
        }
        catch
        {
            // Non-admin or unsupported storage miniport: safe empty fallback.
        }
        finally
        {
            ReleaseCom(counterSet);
        }

        return map;
    }

    private static List<SmartDiskSnapshot> QueryPhysicalDisks(
        object services,
        Dictionary<string, ReliabilityCounterRow> reliabilityMap)
    {
        var results = new List<SmartDiskSnapshot>();
        object? diskSet = null;
        try
        {
            diskSet = services.GetType().InvokeMember(
                "ExecQuery",
                BindingFlags.InvokeMethod,
                null,
                services,
                ["SELECT DeviceId, FriendlyName, Model, MediaType, BusType, HealthStatus FROM MSFT_PhysicalDisk"]);

            if (diskSet is not IEnumerable enumerable)
                return results;

            foreach (var item in enumerable)
            {
                if (item is null) continue;
                try
                {
                    var devId = ReadString(item, "DeviceId")?.Trim() ?? string.Empty;
                    var model = ReadString(item, "Model")?.Trim();
                    if (string.IsNullOrWhiteSpace(model))
                        model = ReadString(item, "FriendlyName")?.Trim();
                    if (string.IsNullOrWhiteSpace(model))
                        model = string.IsNullOrWhiteSpace(devId) ? "Physical Disk" : $"Physical Disk #{devId}";

                    var mediaType = MapMediaType(ReadInt(item, "MediaType"));
                    var busType = MapBusType(ReadInt(item, "BusType"));
                    var healthStatus = MapHealthStatus(ReadInt(item, "HealthStatus"));

                    ReliabilityCounterRow rel = default;
                    var hasReliability = !string.IsNullOrEmpty(devId) && reliabilityMap.TryGetValue(devId, out rel);
                    double? tempC = (hasReliability ? rel.TemperatureC : null) ?? TryReadPhysicalDriveTemperature(devId);
                    int? wearPct = hasReliability ? rel.WearPercent : null;
                    long? poh = hasReliability ? rel.PowerOnHours : null;
                    long? readErr = hasReliability ? rel.ReadErrorsTotal : null;
                    long? writeErr = hasReliability ? rel.WriteErrorsTotal : null;

                    var warningSummary = BuildWarningSummary(
                        healthStatus,
                        tempC,
                        wearPct,
                        readErr,
                        writeErr,
                        hasReliability);

                    results.Add(new SmartDiskSnapshot(
                        model,
                        mediaType,
                        busType,
                        healthStatus,
                        tempC,
                        wearPct,
                        poh,
                        readErr,
                        writeErr,
                        warningSummary)
                    {
                        DeviceId = devId,
                        ReliabilityCountersAvailable = hasReliability
                    });
                }
                catch
                {
                    // Skip malformed disk instance.
                }
                finally
                {
                    ReleaseCom(item);
                }
            }
        }
        catch
        {
            return [];
        }
        finally
        {
            ReleaseCom(diskSet);
        }

        return results;
    }

    private static object? ReadWmiValue(object comObj, string propertyName)
    {
        try
        {
            var value = comObj.GetType().InvokeMember(
                propertyName,
                BindingFlags.GetProperty,
                null,
                comObj,
                null);
            return value is DBNull ? null : value;
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadString(object comObj, string propertyName) =>
        ReadWmiValue(comObj, propertyName)?.ToString();

    private static int? ReadInt(object comObj, string propertyName)
    {
        var val = ReadWmiValue(comObj, propertyName);
        if (val is null) return null;
        try { return Convert.ToInt32(val, CultureInfo.InvariantCulture); }
        catch { return null; }
    }

    private static long? ReadLong(object comObj, string propertyName)
    {
        var val = ReadWmiValue(comObj, propertyName);
        if (val is null) return null;
        try { return Convert.ToInt64(val, CultureInfo.InvariantCulture); }
        catch { return null; }
    }

    private static double? ReadDouble(object comObj, string propertyName)
    {
        var val = ReadWmiValue(comObj, propertyName);
        if (val is null) return null;
        try { return Convert.ToDouble(val, CultureInfo.InvariantCulture); }
        catch { return null; }
    }

    private static void ReleaseCom(object? obj)
    {
        if (obj is null) return;
        try
        {
            if (Marshal.IsComObject(obj))
                Marshal.FinalReleaseComObject(obj);
        }
        catch
        {
            // Ignore COM release failures.
        }
    }

    internal static double? ParseStorageTemperatureCelsius(short rawCelsius) =>
        rawCelsius is >= 5 and <= 115 ? rawCelsius : null;

    private static double? TryReadPhysicalDriveTemperature(string? deviceId)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(deviceId))
            return null;

        if (!int.TryParse(deviceId.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var driveIdx) || driveIdx < 0)
            return null;

        var drivePath = $@"\\.\PhysicalDrive{driveIdx}";
        var handle = CreateFileW(drivePath, 0, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (handle == IntPtr.Zero || handle == new IntPtr(-1))
            return null;

        try
        {
            var query = new StoragePropertyQuery
            {
                PropertyId = 49, // StorageDeviceTemperatureProperty
                QueryType = 0    // PropertyStandardQuery
            };
            var desc = default(StorageTemperatureDataDescriptor);
            if (!DeviceIoControl(
                    handle,
                    IoctlStorageQueryProperty,
                    ref query,
                    (uint)Marshal.SizeOf<StoragePropertyQuery>(),
                    ref desc,
                    (uint)Marshal.SizeOf<StorageTemperatureDataDescriptor>(),
                    out _,
                    IntPtr.Zero))
            {
                return null;
            }

            if (desc.InfoCount <= 0)
                return null;

            return ParseStorageTemperatureCelsius(desc.Temperature);
        }
        catch
        {
            return null;
        }
        finally
        {
            _ = CloseHandle(handle);
        }
    }

    private const uint IoctlStorageQueryProperty = 0x002D1400;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint OpenExisting = 3;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice,
        uint dwIoControlCode,
        ref StoragePropertyQuery lpInBuffer,
        uint nInBufferSize,
        ref StorageTemperatureDataDescriptor lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct StoragePropertyQuery
    {
        internal uint PropertyId;
        internal uint QueryType;
        internal byte AdditionalParameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StorageTemperatureDataDescriptor
    {
        internal uint Version;
        internal uint Size;
        internal short CriticalTemperature;
        internal short WarningTemperature;
        internal ushort InfoCount;
        private readonly ushort _reserved0;
        private readonly uint _reserved1;
        internal ushort Index;
        internal byte OverThreshold;
        internal byte UnderThreshold;
        internal short Temperature;
        private readonly short _reserved2;
        internal short OverThresholdCount;
        internal short UnderThresholdCount;
    }

    private readonly record struct ReliabilityCounterRow(
        double? TemperatureC,
        int? WearPercent,
        long? PowerOnHours,
        long? ReadErrorsTotal,
        long? WriteErrorsTotal);
}
