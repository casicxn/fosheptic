using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record DiskHealthInfo(
    string Name,
    string VolumeLabel,
    string DriveFormat,
    double TotalGb,
    double FreeGb,
    double UsedPercent);

internal sealed record SecurityPostureInfo(
    bool? SecureBootEnabled,
    bool? TpmPresent,
    string? TpmVersion,
    bool? HvciEnabled,
    bool? DefenderRealTimeEnabled);

internal sealed record SystemHealthSnapshot(
    DateTimeOffset CapturedAt,
    string MachineName,
    string OsVersion,
    TimeSpan Uptime,
    string CpuName,
    int LogicalCores,
    double CpuUsagePercent,
    double? CpuTempC,
    string CpuTempNote,
    double RamTotalGb,
    double RamUsedGb,
    double RamUsedPercent,
    IReadOnlyList<string> GpuNames,
    double? GpuTempC,
    string GpuTempNote,
    IReadOnlyList<DiskHealthInfo> Disks,
    SecurityPostureInfo Security)
{
    public IReadOnlyList<SmartDiskSnapshot> SmartDisks { get; init; } = [];
}

internal static class SystemHealthMonitor
{
    private const double MinValidTempC = 15.0;
    private const double MaxValidTempC = 115.0;
    private const uint PdhFmtDouble = 0x00000200;
    private const uint PdhMoreData = 0x800007D2;
    private static readonly TimeSpan SmartCacheDuration = TimeSpan.FromSeconds(60);
    private static readonly object SmartCacheLock = new();
    private static List<SmartDiskSnapshot>? _cachedSmartDisks;
    private static DateTimeOffset _lastSmartQueryUtc = DateTimeOffset.MinValue;

    internal static async Task<SystemHealthSnapshot> CaptureAsync(CancellationToken token = default, bool forceSmartRefresh = false)
    {
        var cpuUsage = await SampleCpuUsageAsync(token);
        var (ramTotalGb, ramUsedGb, ramPct) = ReadMemory();
        var disks = ReadDisks();
        var smartDisks = GetCachedSmartDisks(forceSmartRefresh);
        var cpuName = ReadCpuName();
        var gpus = ReadGpuNames();
        var security = ReadSecurityPosture();
        var thermal = CpuTemperatureSensor.ReadCpuAndGpu();
        var (cpuTempC, cpuTempNote) = ReadCpuTemperature(thermal.Cpu);
        var (gpuTempC, gpuTempNote) = ReadGpuTemperature(thermal.Gpu);
        var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
        var os = $"{Environment.OSVersion.VersionString} (Build {Environment.OSVersion.Version.Build})";

        return new(
            DateTimeOffset.UtcNow,
            Environment.MachineName,
            os,
            uptime,
            cpuName,
            Environment.ProcessorCount,
            cpuUsage,
            cpuTempC,
            cpuTempNote,
            ramTotalGb,
            ramUsedGb,
            ramPct,
            gpus,
            gpuTempC,
            gpuTempNote,
            disks,
            security)
        {
            SmartDisks = smartDisks
        };
    }

    private static List<SmartDiskSnapshot> GetCachedSmartDisks(bool forceRefresh)
    {
        lock (SmartCacheLock)
        {
            var now = DateTimeOffset.UtcNow;
            if (!forceRefresh && _cachedSmartDisks is not null && (now - _lastSmartQueryUtc) < SmartCacheDuration)
            {
                return _cachedSmartDisks;
            }
            _cachedSmartDisks = SmartDiskMonitor.QueryDisks();
            _lastSmartQueryUtc = now;
            return _cachedSmartDisks;
        }
    }

    internal static double? ClampTemperatureCelsius(double? celsius)
    {
        if (celsius is null || double.IsNaN(celsius.Value) || double.IsInfinity(celsius.Value))
            return null;
        if (celsius.Value < MinValidTempC || celsius.Value > MaxValidTempC)
            return null;
        return Math.Round(celsius.Value, 1);
    }

    internal static double? ParseAcpiKelvinTenths(double tenthsKelvin)
    {
        if (double.IsNaN(tenthsKelvin) || double.IsInfinity(tenthsKelvin) || tenthsKelvin <= 0)
            return null;
        return ClampTemperatureCelsius((tenthsKelvin - 2732.0) / 10.0);
    }

    internal static double? ParseThermalZoneKelvin(double kelvin)
    {
        if (double.IsNaN(kelvin) || double.IsInfinity(kelvin) || kelvin <= 0)
            return null;
        return ClampTemperatureCelsius(kelvin - 273.15);
    }

    private static (double? TempC, string Note) ReadCpuTemperature(ThermalReading lhmOrWmi)
    {
        if (!OperatingSystem.IsWindows())
            return (null, "Windows thermal counters unavailable");

        if (lhmOrWmi.TempC is not null)
            return (lhmOrWmi.TempC, lhmOrWmi.Note);

        // Fast in-process Windows PDH thermal zone counter (zero child process spawn).
        var highPrec = TryReadPdhThermalZones(@"\Thermal Zone Information(*)\High Precision Temperature", tenthsKelvin: true);
        if (highPrec is not null)
            return (highPrec, "Windows ACPI Thermal Zone");

        var kelvin = TryReadPdhThermalZones(@"\Thermal Zone Information(*)\Temperature", tenthsKelvin: false);
        if (kelvin is not null)
            return (kelvin, "Windows ACPI Thermal Zone");

        return (null, lhmOrWmi.Note);
    }

    private static double? TryReadPdhThermalZones(string wildcardPath, bool tenthsKelvin)
    {
        try
        {
            uint bufLen = 0;
            var expandStatus = PdhExpandWildCardPathW(null, wildcardPath, IntPtr.Zero, ref bufLen, 0);
            if (unchecked((uint)expandStatus) != PdhMoreData || bufLen == 0 || bufLen > 16384)
                return null;

            var bufPtr = Marshal.AllocHGlobal((int)(bufLen * sizeof(char)));
            try
            {
                if (PdhExpandWildCardPathW(null, wildcardPath, bufPtr, ref bufLen, 0) != 0)
                    return null;

                var paths = ParseMultiSz(bufPtr, (int)bufLen);
                if (paths.Count == 0) return null;

                if (PdhOpenQueryW(null, IntPtr.Zero, out var query) != 0 || query == IntPtr.Zero)
                    return null;

                try
                {
                    var counters = new List<IntPtr>(Math.Min(paths.Count, 12));
                    foreach (var p in paths.Take(12))
                    {
                        if (PdhAddEnglishCounterW(query, p, IntPtr.Zero, out var counter) == 0 && counter != IntPtr.Zero)
                            counters.Add(counter);
                    }

                    if (counters.Count == 0 || PdhCollectQueryData(query) != 0)
                        return null;

                    double? maxValid = null;
                    foreach (var c in counters)
                    {
                        if (PdhGetFormattedCounterValue(c, PdhFmtDouble, out _, out var val) != 0 || val.CStatus != 0)
                            continue;
                        var parsed = tenthsKelvin
                            ? ParseAcpiKelvinTenths(val.DoubleValue)
                            : ParseThermalZoneKelvin(val.DoubleValue);
                        if (parsed is not null && (maxValid is null || parsed.Value > maxValid.Value))
                            maxValid = parsed;
                    }
                    return maxValid;
                }
                finally
                {
                    _ = PdhCloseQuery(query);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(bufPtr);
            }
        }
        catch
        {
            return null;
        }
    }

    private static List<string> ParseMultiSz(IntPtr buffer, int charLen)
    {
        var result = new List<string>();
        var offset = 0;
        while (offset < charLen)
        {
            var str = Marshal.PtrToStringUni(IntPtr.Add(buffer, offset * sizeof(char)));
            if (string.IsNullOrEmpty(str)) break;
            result.Add(str);
            offset += str.Length + 1;
        }
        return result;
    }

    private static (double? TempC, string Note) ReadGpuTemperature(ThermalReading lhmGpu)
    {
        if (!OperatingSystem.IsWindows())
            return (null, "Windows GPU telemetry unavailable");

        if (lhmGpu.TempC is not null)
            return (lhmGpu.TempC, lhmGpu.Note);

        string[] candidates =
        [
            Path.Combine(Environment.SystemDirectory, "nvml.dll"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NVIDIA Corporation", "NVSMI", "nvml.dll")
        ];

        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate) || !File.Exists(candidate)) continue;
            if (!NativeLibrary.TryLoad(candidate, out var handle)) continue;

            var initialized = false;
            try
            {
                if (!NativeLibrary.TryGetExport(handle, "nvmlInit_v2", out var initPtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlShutdown", out var shutdownPtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlDeviceGetCount_v2", out var countPtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlDeviceGetHandleByIndex_v2", out var handlePtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlDeviceGetTemperature", out var tempPtr))
                    continue;

                var nvmlInit = Marshal.GetDelegateForFunctionPointer<NvmlNoArgFn>(initPtr);
                var nvmlShutdown = Marshal.GetDelegateForFunctionPointer<NvmlNoArgFn>(shutdownPtr);
                var nvmlGetCount = Marshal.GetDelegateForFunctionPointer<NvmlGetCountFn>(countPtr);
                var nvmlGetHandle = Marshal.GetDelegateForFunctionPointer<NvmlGetHandleFn>(handlePtr);
                var nvmlGetTemp = Marshal.GetDelegateForFunctionPointer<NvmlGetTempFn>(tempPtr);

                if (nvmlInit() != 0) continue;
                initialized = true;

                try
                {
                    if (nvmlGetCount(out var count) != 0 || count == 0)
                        return (null, "No NVML GPU device reported");

                    double? maxGpu = null;
                    for (uint idx = 0; idx < Math.Min(count, 4u); idx++)
                    {
                        if (nvmlGetHandle(idx, out var dev) != 0 || dev == IntPtr.Zero) continue;
                        if (nvmlGetTemp(dev, 0, out var rawTemp) != 0) continue;
                        var parsed = ClampTemperatureCelsius(rawTemp);
                        if (parsed is not null && (maxGpu is null || parsed.Value > maxGpu.Value))
                            maxGpu = parsed;
                    }

                    return maxGpu is not null
                        ? (maxGpu, "NVIDIA NVML Sensor")
                        : (null, "NVML temperature reading unavailable");
                }
                finally
                {
                    if (initialized)
                    {
                        try { _ = nvmlShutdown(); } catch { }
                    }
                }
            }
            catch
            {
                // Safe fallback if driver NVML fails.
            }
            finally
            {
                NativeLibrary.Free(handle);
            }
        }

        var extGpu = CpuTemperatureSensor.ReadGpuTemperatureFallback();
        if (extGpu.TempC is not null)
            return (extGpu.TempC, extGpu.Note);

        return (null, "NVML/Hardware GPU sensor not available");
    }

    private static async Task<double> SampleCpuUsageAsync(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return 0;
        if (!GetSystemTimes(out var idle1, out var kernel1, out var user1)) return 0;
        await Task.Delay(250, token);
        if (!GetSystemTimes(out var idle2, out var kernel2, out var user2)) return 0;

        var idleDelta = (long)(ToUInt64(idle2) - ToUInt64(idle1));
        var kernelDelta = (long)(ToUInt64(kernel2) - ToUInt64(kernel1));
        var userDelta = (long)(ToUInt64(user2) - ToUInt64(user1));
        var total = kernelDelta + userDelta;
        if (total <= 0) return 0;
        var busy = Math.Max(0, total - idleDelta);
        return Math.Round(Math.Clamp(busy * 100.0 / total, 0, 100), 1);
    }

    private static ulong ToUInt64(FILETIME ft) => ((ulong)ft.dwHighDateTime << 32) | ft.dwLowDateTime;

    private static (double TotalGb, double UsedGb, double UsedPercent) ReadMemory()
    {
        if (!OperatingSystem.IsWindows()) return (0, 0, 0);
        var status = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        if (!GlobalMemoryStatusEx(ref status) || status.ullTotalPhys == 0) return (0, 0, 0);

        const double gb = 1024.0 * 1024.0 * 1024.0;
        var total = Math.Round(status.ullTotalPhys / gb, 2);
        var usedBytes = status.ullTotalPhys > status.ullAvailPhys ? status.ullTotalPhys - status.ullAvailPhys : 0;
        var used = Math.Round(usedBytes / gb, 2);
        var pct = Math.Round(usedBytes * 100.0 / status.ullTotalPhys, 1);
        return (total, used, pct);
    }

    private static IReadOnlyList<DiskHealthInfo> ReadDisks()
    {
        var list = new List<DiskHealthInfo>();
        const double gb = 1024.0 * 1024.0 * 1024.0;
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady || d.TotalSize <= 0) continue;
                var total = Math.Round(d.TotalSize / gb, 1);
                var free = Math.Round(d.AvailableFreeSpace / gb, 1);
                var usedPct = Math.Round((d.TotalSize - d.AvailableFreeSpace) * 100.0 / d.TotalSize, 1);
                list.Add(new(d.Name, d.VolumeLabel ?? "", d.DriveFormat ?? "", total, free, usedPct));
            }
            catch { }
        }
        return list;
    }

    private static string ReadCpuName()
    {
        if (!OperatingSystem.IsWindows()) return Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? "CPU";
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            var name = key?.GetValue("ProcessorNameString")?.ToString()?.Trim();
            return string.IsNullOrWhiteSpace(name) ? "Unknown Processor" : name;
        }
        catch { return "Unknown Processor"; }
    }

    private static IReadOnlyList<string> ReadGpuNames()
    {
        if (!OperatingSystem.IsWindows()) return [];
        var gpus = new List<string>();
        try
        {
            using var classKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
            if (classKey is null) return gpus;
            foreach (var subName in classKey.GetSubKeyNames())
            {
                if (subName.Length != 4 || !subName.All(char.IsDigit)) continue;
                try
                {
                    using var sub = classKey.OpenSubKey(subName);
                    var desc = sub?.GetValue("DriverDesc")?.ToString()?.Trim();
                    if (!string.IsNullOrWhiteSpace(desc) && !gpus.Contains(desc, StringComparer.OrdinalIgnoreCase))
                        gpus.Add(desc);
                }
                catch { }
            }
        }
        catch { }
        return gpus;
    }

    private static SecurityPostureInfo ReadSecurityPosture()
    {
        if (!OperatingSystem.IsWindows()) return new(null, null, null, null, null);

        bool? secureBoot = null;
        try
        {
            using var sbKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            if (sbKey?.GetValue("UEFISecureBootEnabled") is int sbVal) secureBoot = sbVal == 1;
        }
        catch { }

        bool? hvci = null;
        try
        {
            using var hvKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity");
            if (hvKey?.GetValue("Enabled") is int hvVal) hvci = hvVal == 1;
        }
        catch { }

        bool? tpmPresent = null;
        string? tpmVersion = null;
        try
        {
            using var tpmKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TPM\WMI");
            if (tpmKey is not null)
            {
                var spec = tpmKey.GetValue("SpecVersion")?.ToString()?.Trim();
                if (!string.IsNullOrWhiteSpace(spec))
                {
                    tpmPresent = true;
                    tpmVersion = spec;
                }
            }
            if (tpmPresent is null)
            {
                using var tpmSvc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TPM");
                if (tpmSvc?.GetValue("Start") is int st) tpmPresent = st != 4;
            }
        }
        catch { }

        bool? defenderRtp = null;
        try
        {
            using var defKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            if (defKey?.GetValue("DisableRealtimeMonitoring") is int dis)
                defenderRtp = dis == 0;
            else if (Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender") is not null)
                defenderRtp = true;
        }
        catch { }

        return new(secureBoot, tpmPresent, tpmVersion, hvci, defenderRtp);
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlNoArgFn();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetCountFn(out uint count);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetHandleFn(uint index, out IntPtr device);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetTempFn(IntPtr device, uint sensorType, out uint temp);

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        internal uint dwLowDateTime;
        internal uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        internal uint dwLength;
        internal uint dwMemoryLoad;
        internal ulong ullTotalPhys;
        internal ulong ullAvailPhys;
        internal ulong ullTotalPageFile;
        internal ulong ullAvailPageFile;
        internal ulong ullTotalVirtual;
        internal ulong ullAvailVirtual;
        internal ulong ullAvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PdhFmtCounterValueDouble
    {
        internal uint CStatus;
        internal double DoubleValue;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(out FILETIME lpIdleTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhOpenQueryW(string? dataSource, IntPtr userData, out IntPtr query);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhAddEnglishCounterW(IntPtr query, string fullCounterPath, IntPtr userData, out IntPtr counter);

    [DllImport("pdh.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhCollectQueryData(IntPtr query);

    [DllImport("pdh.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhGetFormattedCounterValue(IntPtr counter, uint dwFormat, out uint lpdwType, out PdhFmtCounterValueDouble pValue);

    [DllImport("pdh.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhCloseQuery(IntPtr query);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhExpandWildCardPathW(string? dataSource, string wildCardPath, IntPtr expandedPathList, ref uint pathListLength, uint flags);
}
