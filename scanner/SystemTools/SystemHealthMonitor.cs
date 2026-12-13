using System.Diagnostics;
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
    public double? CpuFrequencyGhz { get; init; }
    public double? GpuUsagePercent { get; init; }
    public int? GpuFanPercent { get; init; }
    public double? DiskActivePercent { get; init; }
    public double? DiskReadMBps { get; init; }
    public double? DiskWriteMBps { get; init; }
    public double? PrimaryDiskTempC { get; init; }
    public string DiskAndThermalSummary { get; init; } = string.Empty;
    public int ProcessCount { get; init; }
    public long SampleSequence { get; init; }
}

internal static class SystemHealthMonitor
{
    private const double MinValidTempC = 15.0;
    private const double MaxValidTempC = 115.0;
    private const uint PdhFmtDouble = 0x00000200;
    private const uint PdhMoreData = 0x800007D2;
    private static readonly TimeSpan SmartCacheDuration = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan DisksCacheDuration = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan SecurityCacheDuration = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ThermalCacheDuration = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ThermalUnavailableBackoff = TimeSpan.FromMinutes(5);
    private static readonly object SmartCacheLock = new();
    private static readonly object PdhLock = new();
    private static readonly object NvmlLock = new();
    private const long MinLiveSampleIntervalMs = 950;
    private static readonly SemaphoreSlim LiveSampleGate = new(1, 1);
    private static List<SmartDiskSnapshot>? _cachedSmartDisks;
    private static DateTimeOffset _lastSmartQueryUtc = DateTimeOffset.MinValue;
    private static IReadOnlyList<DiskHealthInfo>? _cachedDisks;
    private static DateTimeOffset _lastDisksQueryUtc = DateTimeOffset.MinValue;
    private static SecurityPostureInfo? _cachedSecurity;
    private static DateTimeOffset _lastSecurityQueryUtc = DateTimeOffset.MinValue;
    private static string? _cachedCpuName;
    private static IReadOnlyList<string>? _cachedGpuNames;
    private static string? _cachedOsVersion;
    private static CpuAndGpuThermalSnapshot? _cachedThermal;
    private static DateTimeOffset _lastThermalQueryUtc = DateTimeOffset.MinValue;
    private static bool _nvmlProbed;
    private static IntPtr _nvmlLibrary;
    private static NvmlGetCountFn? _nvmlGetCount;
    private static NvmlGetHandleFn? _nvmlGetHandle;
    private static NvmlGetTempFn? _nvmlGetTemp;
    private static NvmlGetUtilizationFn? _nvmlGetUtil;
    private static NvmlGetFanSpeedV2Fn? _nvmlGetFanSpeedV2;
    private static NvmlGetFanSpeedFn? _nvmlGetFanSpeed;
    private static IntPtr _pdhQuery;
    private static IntPtr _cpuUtilityCounter;
    private static IntPtr _cpuUtilCounter;
    private static IntPtr _cpuPerfCounter;
    private static IntPtr _diskIdleTimeCounter;
    private static IntPtr _diskTimeCounter;
    private static IntPtr _diskReadBytesCounter;
    private static IntPtr _diskWriteBytesCounter;
    private static IntPtr _memModifiedBytesCounter;
    private static IntPtr _gpuWildcardCounter;
    private static long _pdhCollectCount;
    private static long _lastPdhCollectTicks;
    private static bool _wddmGpuSupported;
    private static double? _lastValidWddmGpuUtil;
    private static int _cachedBaseClockMhz = -1;
    private static FILETIME _prevIdleTime;
    private static FILETIME _prevKernelTime;
    private static FILETIME _prevUserTime;
    private static bool _hasPrevSystemTimes;
    private static long _prevNtIdle;
    private static long _prevNtKernel;
    private static long _prevNtUser;
    private static bool _hasPrevNtProcessor;

    internal static event Action? LiveSampleUpdated;

    private sealed record LiveTelemetrySample(
        long Sequence,
        DateTimeOffset CapturedAt,
        double CpuUsagePercent,
        double? CpuFrequencyGhz,
        double? DiskActivePercent,
        double? DiskReadMBps,
        double? DiskWriteMBps,
        double RamTotalGb,
        double RamUsedGb,
        double RamUsedPercent,
        double? GpuTempC,
        string GpuTempNote,
        double? GpuUsagePercent,
        int? GpuFanPercent);

    private static readonly object SamplerLifecycleLock = new();
    private static int _samplerRefCount;
    private static CancellationTokenSource? _samplerCts;
    private static Task? _samplerTask;
    private static TaskCompletionSource<bool>? _firstSampleTcs;
    private static LiveTelemetrySample? _latestLiveSample;
    private static long _sampleSequence;
    private static long _lastAdHocSampleTicks;

    internal static void StartLiveSampling()
    {
        lock (SamplerLifecycleLock)
        {
            _samplerRefCount++;
            if (_samplerRefCount == 1)
            {
                if (Volatile.Read(ref _latestLiveSample) is null)
                {
                    _firstSampleTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                }
                _samplerCts?.Dispose();
                _samplerCts = new CancellationTokenSource();
                var ct = _samplerCts.Token;
                _samplerTask = Task.Run(() => RunSamplerLoopAsync(ct), ct);
            }
        }
    }

    internal static void StopLiveSampling()
    {
        CancellationTokenSource? ctsToDispose = null;
        lock (SamplerLifecycleLock)
        {
            if (_samplerRefCount > 0)
                _samplerRefCount--;

            if (_samplerRefCount == 0 && _samplerCts is not null)
            {
                ctsToDispose = _samplerCts;
                _samplerCts = null;
                _samplerTask = null;
            }
        }

        if (ctsToDispose is not null)
        {
            try { ctsToDispose.Cancel(); } catch { }
            ctsToDispose.Dispose();
        }
    }

    internal static async Task<SystemHealthSnapshot> CaptureAsync(CancellationToken token = default, bool forceSmartRefresh = false)
    {
        var live = await GetOrSampleLiveTelemetryAsync(token);
        var slowTask = Task.Run(() =>
        {
            var disks = GetCachedDisks(forceSmartRefresh);
            var smartDisks = GetCachedSmartDisks(forceSmartRefresh);
            var cpuName = _cachedCpuName ??= ReadCpuName();
            var gpus = _cachedGpuNames ??= ReadGpuNames();
            var security = GetCachedSecurityPosture(forceSmartRefresh);
            var thermal = GetCachedThermal(forceSmartRefresh);
            var (cpuTempC, cpuTempNote) = ReadCpuTemperature(thermal.Cpu);
            var primaryDiskTempC = ExtractPrimaryDiskTempC(smartDisks);
            return (disks, smartDisks, cpuName, gpus, security, cpuTempC, cpuTempNote, primaryDiskTempC);
        }, token);
        var (disks, smartDisks, cpuName, gpus, security, cpuTempC, cpuTempNote, primaryDiskTempC) = await slowTask;

        var diskThermalSummary = FormatDiskAndThermalSummary(
            live.DiskActivePercent,
            live.DiskReadMBps,
            live.DiskWriteMBps,
            primaryDiskTempC,
            cpuTempC);
        var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
        var os = _cachedOsVersion ??= $"{Environment.OSVersion.VersionString} (Build {Environment.OSVersion.Version.Build})";
        var procCount = SafeReadProcessCount();

        return new(
            live.CapturedAt,
            Environment.MachineName,
            os,
            uptime,
            cpuName,
            Environment.ProcessorCount,
            live.CpuUsagePercent,
            cpuTempC,
            cpuTempNote,
            live.RamTotalGb,
            live.RamUsedGb,
            live.RamUsedPercent,
            gpus,
            live.GpuTempC,
            live.GpuTempNote,
            disks,
            security)
        {
            SmartDisks = smartDisks,
            CpuFrequencyGhz = live.CpuFrequencyGhz,
            GpuUsagePercent = live.GpuUsagePercent,
            GpuFanPercent = live.GpuFanPercent,
            DiskActivePercent = live.DiskActivePercent,
            DiskReadMBps = live.DiskReadMBps,
            DiskWriteMBps = live.DiskWriteMBps,
            PrimaryDiskTempC = primaryDiskTempC,
            DiskAndThermalSummary = diskThermalSummary,
            ProcessCount = procCount,
            SampleSequence = live.Sequence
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

    private static IReadOnlyList<DiskHealthInfo> GetCachedDisks(bool forceRefresh)
    {
        lock (SmartCacheLock)
        {
            var now = DateTimeOffset.UtcNow;
            if (!forceRefresh && _cachedDisks is not null && (now - _lastDisksQueryUtc) < DisksCacheDuration)
            {
                return _cachedDisks;
            }
            _cachedDisks = ReadDisks();
            _lastDisksQueryUtc = now;
            return _cachedDisks;
        }
    }

    private static SecurityPostureInfo GetCachedSecurityPosture(bool forceRefresh)
    {
        lock (SmartCacheLock)
        {
            var now = DateTimeOffset.UtcNow;
            if (!forceRefresh && _cachedSecurity is not null && (now - _lastSecurityQueryUtc) < SecurityCacheDuration)
            {
                return _cachedSecurity;
            }
            _cachedSecurity = ReadSecurityPosture();
            _lastSecurityQueryUtc = now;
            return _cachedSecurity;
        }
    }

    private static CpuAndGpuThermalSnapshot GetCachedThermal(bool forceRefresh)
    {
        lock (SmartCacheLock)
        {
            var now = DateTimeOffset.UtcNow;
            if (!forceRefresh && _cachedThermal is not null)
            {
                var ttl = _cachedThermal.Cpu.TempC is null ? ThermalUnavailableBackoff : ThermalCacheDuration;
                if ((now - _lastThermalQueryUtc) < ttl)
                {
                    return _cachedThermal;
                }
            }
            _cachedThermal = CpuTemperatureSensor.ReadCpuAndGpu();
            _lastThermalQueryUtc = now;
            return _cachedThermal;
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

    private static void EnsureNvmlInitialized()
    {
        if (_nvmlProbed) return;
        _nvmlProbed = true;

        string[] candidates =
        [
            Path.Combine(Environment.SystemDirectory, "nvml.dll"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NVIDIA Corporation", "NVSMI", "nvml.dll")
        ];

        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate) || !File.Exists(candidate)) continue;
            if (!NativeLibrary.TryLoad(candidate, out var handle)) continue;

            try
            {
                if (!NativeLibrary.TryGetExport(handle, "nvmlInit_v2", out var initPtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlDeviceGetCount_v2", out var countPtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlDeviceGetHandleByIndex_v2", out var handlePtr) ||
                    !NativeLibrary.TryGetExport(handle, "nvmlDeviceGetTemperature", out var tempPtr))
                {
                    NativeLibrary.Free(handle);
                    continue;
                }

                var nvmlInit = Marshal.GetDelegateForFunctionPointer<NvmlNoArgFn>(initPtr);
                if (nvmlInit() != 0)
                {
                    NativeLibrary.Free(handle);
                    continue;
                }

                _nvmlLibrary = handle;
                _nvmlGetCount = Marshal.GetDelegateForFunctionPointer<NvmlGetCountFn>(countPtr);
                _nvmlGetHandle = Marshal.GetDelegateForFunctionPointer<NvmlGetHandleFn>(handlePtr);
                _nvmlGetTemp = Marshal.GetDelegateForFunctionPointer<NvmlGetTempFn>(tempPtr);
                _nvmlGetUtil = NativeLibrary.TryGetExport(handle, "nvmlDeviceGetUtilizationRates", out var utilPtr)
                    ? Marshal.GetDelegateForFunctionPointer<NvmlGetUtilizationFn>(utilPtr)
                    : null;
                _nvmlGetFanSpeedV2 = NativeLibrary.TryGetExport(handle, "nvmlDeviceGetFanSpeed_v2", out var fanV2Ptr)
                    ? Marshal.GetDelegateForFunctionPointer<NvmlGetFanSpeedV2Fn>(fanV2Ptr)
                    : null;
                _nvmlGetFanSpeed = NativeLibrary.TryGetExport(handle, "nvmlDeviceGetFanSpeed", out var fanPtr)
                    ? Marshal.GetDelegateForFunctionPointer<NvmlGetFanSpeedFn>(fanPtr)
                    : null;
                return;
            }
            catch
            {
                NativeLibrary.Free(handle);
            }
        }
    }

    private static (double? TempC, string Note, double? UsagePercent, int? FanPercent) ReadGpuTelemetryLiveFast(double? wddmGpuUtil)
    {
        if (!OperatingSystem.IsWindows())
            return (null, "Windows GPU telemetry unavailable", null, null);

        double? nvmlTemp = null;
        string? nvmlNote = null;
        double? nvmlUtil = null;
        int? nvmlFan = null;

        lock (NvmlLock)
        {
            EnsureNvmlInitialized();
            if (_nvmlLibrary != IntPtr.Zero && _nvmlGetCount is not null && _nvmlGetHandle is not null && _nvmlGetTemp is not null)
            {
                try
                {
                    if (_nvmlGetCount(out var count) == 0 && count > 0)
                    {
                        double? maxGpu = null;
                        double? maxUtil = null;
                        int? maxFan = null;
                        for (uint idx = 0; idx < Math.Min(count, 4u); idx++)
                        {
                            if (_nvmlGetHandle(idx, out var dev) != 0 || dev == IntPtr.Zero) continue;
                            if (_nvmlGetTemp(dev, 0, out var rawTemp) == 0)
                            {
                                var parsed = ClampTemperatureCelsius(rawTemp);
                                if (parsed is not null && (maxGpu is null || parsed.Value > maxGpu.Value))
                                    maxGpu = parsed;
                            }
                            if (_nvmlGetUtil is not null && _nvmlGetUtil(dev, out var utilRates) == 0)
                            {
                                var u = ClampPercent(utilRates.Gpu);
                                if (maxUtil is null || u > maxUtil.Value)
                                    maxUtil = u;
                            }
                            if (_nvmlGetFanSpeedV2 is not null && _nvmlGetFanSpeedV2(dev, 0, out var fanV2) == 0 && fanV2 <= 100)
                            {
                                var f = (int)fanV2;
                                if (maxFan is null || f > maxFan.Value) maxFan = f;
                            }
                            else if (_nvmlGetFanSpeed is not null && _nvmlGetFanSpeed(dev, out var fanV1) == 0 && fanV1 <= 100)
                            {
                                var f = (int)fanV1;
                                if (maxFan is null || f > maxFan.Value) maxFan = f;
                            }
                        }

                        if (maxGpu is not null)
                        {
                            nvmlTemp = maxGpu;
                            nvmlNote = wddmGpuUtil.HasValue ? "WDDM + NVIDIA NVML" : "NVIDIA NVML Sensor";
                        }
                        nvmlUtil = maxUtil;
                        nvmlFan = maxFan;
                    }
                }
                catch { }
            }
        }

        // Prefer Windows Task Manager WDDM GPU engine max utilization over NVML p-state-inflated %,
        // holding lastValidWddm across rebuild ticks and falling back to NVML only if WDDM is unsupported.
        var gpuUtil = ResolveGpuUtilization(wddmGpuUtil, _lastValidWddmGpuUtil, _wddmGpuSupported, nvmlUtil);

        if (nvmlTemp is not null)
            return (nvmlTemp, nvmlNote!, gpuUtil, nvmlFan);

        return (null, wddmGpuUtil.HasValue ? "WDDM GPU Engine" : "NVML/Hardware GPU sensor not available", gpuUtil, nvmlFan);
    }

    internal static double? ResolveGpuUtilization(
        double? liveWddm,
        double? lastValidWddm,
        bool wddmSupported,
        double? nvmlUtil)
    {
        if (liveWddm.HasValue)
            return liveWddm;
        if (wddmSupported)
            return lastValidWddm;
        return nvmlUtil;
    }

    internal static double? ComputeTaskManagerGpuPercent(IEnumerable<(string CounterPath, double Value)> samples)
    {
        if (samples is null) return null;

        var byEngine = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var any = false;
        foreach (var (path, val) in samples)
        {
            if (double.IsNaN(val) || double.IsInfinity(val) || val < 0) continue;
            any = true;
            var key = ExtractGpuEngineKey(path);
            byEngine.TryGetValue(key, out var existing);
            byEngine[key] = existing + val;
        }

        if (!any || byEngine.Count == 0)
            return null;

        var maxEngine = byEngine.Values.Max();
        return ClampPercent(maxEngine);
    }

    private static string ExtractGpuEngineKey(string? counterPath)
    {
        if (string.IsNullOrWhiteSpace(counterPath)) return "other";
        var engIdx = counterPath.IndexOf("engtype_", StringComparison.OrdinalIgnoreCase);
        if (engIdx < 0) return "other";
        var engEnd = counterPath.IndexOf(')', engIdx);
        var engType = engEnd > engIdx ? counterPath[engIdx..engEnd] : counterPath[engIdx..];

        var luidIdx = counterPath.IndexOf("luid_", StringComparison.OrdinalIgnoreCase);
        if (luidIdx < 0)
            return engType;

        var physIdx = counterPath.IndexOf("_phys_", luidIdx, StringComparison.OrdinalIgnoreCase);
        if (physIdx > luidIdx)
        {
            var physEnd = counterPath.IndexOf('_', physIdx + 6);
            var adapterKey = physEnd > physIdx ? counterPath[luidIdx..physEnd] : counterPath[luidIdx..];
            return $"{adapterKey}|{engType}";
        }

        return engType;
    }

    internal static int ToDisplayPercentInt(double value) =>
        (int)Math.Round(Math.Clamp(double.IsNaN(value) || double.IsInfinity(value) ? 0.0 : value, 0.0, 100.0), MidpointRounding.AwayFromZero);

    internal static string FormatPercentInt(double value) => $"{ToDisplayPercentInt(value)}%";

    internal static string FormatTempInt(double celsius) =>
        $"{(int)Math.Round(celsius, MidpointRounding.AwayFromZero)}°C";

    internal static double ClampPercent(double value)
    {
        if (double.IsNaN(value) || double.IsInfinity(value)) return 0;
        return Math.Round(Math.Clamp(value, 0.0, 100.0), 1);
    }

    internal static double? ComputeCpuFrequencyGhz(int baseClockMhz, double? processorPerformancePercent)
    {
        if (baseClockMhz <= 0 || processorPerformancePercent is null ||
            double.IsNaN(processorPerformancePercent.Value) ||
            double.IsInfinity(processorPerformancePercent.Value) ||
            processorPerformancePercent.Value <= 0)
            return null;

        var mhz = baseClockMhz * (processorPerformancePercent.Value / 100.0);
        var ghz = mhz / 1000.0;
        if (ghz < 0.2 || ghz > 10.0) return null;
        return Math.Round(ghz, 2);
    }

    private static int ReadBaseClockMhz()
    {
        if (_cachedBaseClockMhz > 0) return _cachedBaseClockMhz;
        if (!OperatingSystem.IsWindows()) return 0;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            if (key?.GetValue("~MHz") is int mhz && mhz > 0)
            {
                _cachedBaseClockMhz = mhz;
                return mhz;
            }
        }
        catch { }
        return 0;
    }

    internal static double? ExtractPrimaryDiskTempC(IReadOnlyList<SmartDiskSnapshot>? smartDisks)
    {
        if (smartDisks is null || smartDisks.Count == 0)
            return null;

        var firstWithTemp = smartDisks.FirstOrDefault(d => d.TemperatureC.HasValue);
        return firstWithTemp?.TemperatureC is double t
            ? ClampTemperatureCelsius(t)
            : null;
    }

    internal static double BytesPerSecToMBps(double bytesPerSec)
    {
        if (double.IsNaN(bytesPerSec) || double.IsInfinity(bytesPerSec) || bytesPerSec <= 0)
            return 0.0;
        return Math.Round(bytesPerSec / (1024.0 * 1024.0), 1);
    }

    internal static string FormatDiskAndThermalSummary(
        double? diskActivePct,
        double? diskReadMBps,
        double? diskWriteMBps,
        double? diskTempC,
        double? cpuTempC)
    {
        var parts = new List<string>(4);
        if (diskActivePct.HasValue)
            parts.Add($"Disk {diskActivePct.Value.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture)}%");
        if (diskReadMBps.HasValue || diskWriteMBps.HasValue)
        {
            var r = (diskReadMBps ?? 0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture);
            var w = (diskWriteMBps ?? 0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture);
            parts.Add($"R {r} / W {w} MB/s");
        }
        if (diskTempC.HasValue)
            parts.Add($"NVMe {diskTempC.Value.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture)}°C");
        if (cpuTempC.HasValue)
            parts.Add($"CPU {cpuTempC.Value.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture)}°C");

        return parts.Count > 0 ? string.Join(" · ", parts) : "Disk & Thermal telemetry idle";
    }

    internal static double ComputeSystemTimesCpuPercent(ulong idleDelta, ulong kernelDelta, ulong userDelta)
    {
        var total = kernelDelta + userDelta;
        if (total == 0) return 0;
        var busy = total > idleDelta ? total - idleDelta : 0;
        return Math.Round(Math.Clamp(busy * 100.0 / total, 0.0, 100.0), 1);
    }

    internal static double ComputeDiskActiveFromIdlePercent(double idlePercent) =>
        Math.Round(Math.Clamp(100.0 - idlePercent, 0.0, 100.0), 1);

    internal static bool ShouldReuseLiveSample(long elapsedMs, long minIntervalMs = MinLiveSampleIntervalMs) =>
        elapsedMs >= 0 && elapsedMs < minIntervalMs;

    internal static (double TotalGb, double UsedGb, double UsedPercent) ComputeTaskManagerMemory(
        ulong totalBytes,
        ulong availBytes,
        ulong modifiedBytes)
    {
        if (totalBytes == 0) return (0, 0, 0);

        const double gb = 1024.0 * 1024.0 * 1024.0;
        var usedBytes = totalBytes > availBytes && (totalBytes - availBytes) > modifiedBytes
            ? totalBytes - availBytes - modifiedBytes
            : 0;
        var total = Math.Round(totalBytes / gb, 2);
        var used = Math.Round(usedBytes / gb, 2);
        var pct = Math.Round(Math.Clamp(usedBytes * 100.0 / totalBytes, 0.0, 100.0), 1);
        return (total, used, pct);
    }

    private static async Task RunSamplerLoopAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return;

        EnsurePrimedForSampling();
        await Task.Delay(450, ct).ConfigureAwait(false);

        try
        {
            var initial = CollectLiveTick();
            Volatile.Write(ref _latestLiveSample, initial);
            Volatile.Write(ref _lastAdHocSampleTicks, Stopwatch.GetTimestamp());
            _firstSampleTcs?.TrySetResult(true);
            LiveSampleUpdated?.Invoke();
        }
        catch
        {
            // Keep sampler loop alive across transient counter errors.
        }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));

        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var sample = CollectLiveTick();
                    Volatile.Write(ref _latestLiveSample, sample);
                    Volatile.Write(ref _lastAdHocSampleTicks, Stopwatch.GetTimestamp());
                    _firstSampleTcs?.TrySetResult(true);
                    LiveSampleUpdated?.Invoke();
                }
                catch
                {
                    // Keep sampler loop alive across transient counter errors.
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown when ref-count drops to 0.
        }
    }

    private static async Task<LiveTelemetrySample> GetOrSampleLiveTelemetryAsync(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new LiveTelemetrySample(0, DateTimeOffset.UtcNow, 0, null, null, null, null, 0, 0, 0, null, "Windows GPU telemetry unavailable", null, null);
        }

        var current = Volatile.Read(ref _latestLiveSample);
        var samplerActive = Volatile.Read(ref _samplerRefCount) > 0;

        if (samplerActive)
        {
            if (current is null && _firstSampleTcs is { } tcs)
            {
                try
                {
                    await tcs.Task.WaitAsync(TimeSpan.FromMilliseconds(1500), token).ConfigureAwait(false);
                }
                catch (TimeoutException) { }
                current = Volatile.Read(ref _latestLiveSample);
            }

            if (current is not null)
                return current;
        }

        await LiveSampleGate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            current = Volatile.Read(ref _latestLiveSample);
            if (current is not null)
            {
                var elapsedMs = (long)Stopwatch.GetElapsedTime(Volatile.Read(ref _lastAdHocSampleTicks)).TotalMilliseconds;
                if (ShouldReuseLiveSample(elapsedMs))
                    return current;
            }

            if (EnsurePrimedForSampling())
            {
                await Task.Delay(500, token).ConfigureAwait(false);
            }

            var sample = CollectLiveTick();
            Volatile.Write(ref _latestLiveSample, sample);
            Volatile.Write(ref _lastAdHocSampleTicks, Stopwatch.GetTimestamp());
            return sample;
        }
        finally
        {
            LiveSampleGate.Release();
        }
    }

    private static bool EnsurePrimedForSampling()
    {
        var needPrime = false;
        lock (PdhLock)
        {
            if (_pdhQuery == IntPtr.Zero)
            {
                if (PdhOpenQueryW(null, IntPtr.Zero, out var q) == 0 && q != IntPtr.Zero)
                {
                    _pdhQuery = q;
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\Processor Information(_Total)\% Processor Utility", IntPtr.Zero, out _cpuUtilityCounter);
                    if (PdhAddEnglishCounterW(_pdhQuery, @"\Processor Information(_Total)\% Processor Time", IntPtr.Zero, out var cpuC) != 0)
                        _ = PdhAddEnglishCounterW(_pdhQuery, @"\Processor(_Total)\% Processor Time", IntPtr.Zero, out cpuC);
                    _cpuUtilCounter = cpuC;
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\Processor Information(_Total)\% Processor Performance", IntPtr.Zero, out _cpuPerfCounter);
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\PhysicalDisk(_Total)\% Idle Time", IntPtr.Zero, out _diskIdleTimeCounter);
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\PhysicalDisk(_Total)\% Disk Time", IntPtr.Zero, out _diskTimeCounter);
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\PhysicalDisk(_Total)\Disk Read Bytes/sec", IntPtr.Zero, out _diskReadBytesCounter);
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\PhysicalDisk(_Total)\Disk Write Bytes/sec", IntPtr.Zero, out _diskWriteBytesCounter);
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\Memory\Modified Page List Bytes", IntPtr.Zero, out _memModifiedBytesCounter);
                    _ = PdhAddEnglishCounterW(_pdhQuery, @"\GPU Engine(*)\Utilization Percentage", IntPtr.Zero, out _gpuWildcardCounter);
                    if (PdhCollectQueryData(_pdhQuery) == 0)
                    {
                        _pdhCollectCount = 1;
                        _lastPdhCollectTicks = Stopwatch.GetTimestamp();
                    }
                    needPrime = true;
                }
            }
            else if (_pdhCollectCount < 2)
            {
                needPrime = true;
            }

            if (!_hasPrevNtProcessor && TryReadNtProcessorTotals(out var ntIdle, out var ntKernel, out var ntUser))
            {
                _prevNtIdle = ntIdle;
                _prevNtKernel = ntKernel;
                _prevNtUser = ntUser;
                _hasPrevNtProcessor = true;
                needPrime = true;
            }

            if (!_hasPrevSystemTimes && GetSystemTimes(out var idleInit, out var kernelInit, out var userInit))
            {
                _prevIdleTime = idleInit;
                _prevKernelTime = kernelInit;
                _prevUserTime = userInit;
                _hasPrevSystemTimes = true;
                needPrime = true;
            }
        }
        return needPrime;
    }

    internal static double ResolveTaskManagerCpuPercent(
        double? pdhProcessorUtility,
        double? ntProcessorTimePercent,
        double? pdhProcessorPerformancePercent,
        double? pdhProcessorTimePercent,
        double? systemTimesPercent)
    {
        if (pdhProcessorUtility.HasValue)
            return ClampPercent(pdhProcessorUtility.Value);

        if (ntProcessorTimePercent.HasValue && pdhProcessorPerformancePercent is > 0)
            return ClampPercent(ntProcessorTimePercent.Value * (pdhProcessorPerformancePercent.Value / 100.0));

        if (pdhProcessorTimePercent.HasValue)
            return ClampPercent(pdhProcessorTimePercent.Value);

        if (ntProcessorTimePercent.HasValue)
            return ClampPercent(ntProcessorTimePercent.Value);

        return ClampPercent(systemTimesPercent ?? 0.0);
    }

    private static double? ReadGpuEngineArrayLocked()
    {
        if (_gpuWildcardCounter == IntPtr.Zero)
            return null;

        uint bufSize = 0;
        uint itemCount = 0;
        var status = PdhGetFormattedCounterArrayW(_gpuWildcardCounter, PdhFmtDouble, ref bufSize, ref itemCount, IntPtr.Zero);
        if (unchecked((uint)status) != PdhMoreData || bufSize == 0 || bufSize > 16 * 1024 * 1024)
            return null;

        var bufPtr = Marshal.AllocHGlobal((int)bufSize);
        try
        {
            if (PdhGetFormattedCounterArrayW(_gpuWildcardCounter, PdhFmtDouble, ref bufSize, ref itemCount, bufPtr) != 0 || itemCount == 0)
                return null;

            var itemSize = Marshal.SizeOf<PdhFmtCounterValueItemDouble>();
            var samples = new List<(string, double)>((int)Math.Min(itemCount, 4096));
            for (var i = 0; i < itemCount; i++)
            {
                var item = Marshal.PtrToStructure<PdhFmtCounterValueItemDouble>(IntPtr.Add(bufPtr, i * itemSize));
                if (item.FmtValue.CStatus != 0 || item.szName == IntPtr.Zero)
                    continue;
                var path = Marshal.PtrToStringUni(item.szName);
                if (!IsPrimaryTaskManagerGpuEnginePath(path))
                    continue;
                samples.Add((path!, item.FmtValue.DoubleValue));
            }
            return ComputeTaskManagerGpuPercent(samples);
        }
        catch
        {
            return null;
        }
        finally
        {
            Marshal.FreeHGlobal(bufPtr);
        }
    }

    private static LiveTelemetrySample CollectLiveTick()
    {
        double? pdhCpuUtility = null;
        double? pdhCpuTime = null;
        double? pdhPerfPct = null;
        double? pdhFreq = null;
        double? pdhDisk = null;
        double? pdhDiskRead = null;
        double? pdhDiskWrite = null;
        double? wddmGpuUtil = null;
        ulong modifiedBytes = 0;

        lock (PdhLock)
        {
            var prev = Volatile.Read(ref _latestLiveSample);
            if (_pdhQuery != IntPtr.Zero)
            {
                var elapsedMs = _lastPdhCollectTicks > 0
                    ? Stopwatch.GetElapsedTime(_lastPdhCollectTicks).TotalMilliseconds
                    : double.MaxValue;

                if (elapsedMs < 350 && prev is not null)
                {
                    pdhFreq = prev.CpuFrequencyGhz;
                    pdhDisk = prev.DiskActivePercent;
                    pdhDiskRead = prev.DiskReadMBps;
                    pdhDiskWrite = prev.DiskWriteMBps;
                    wddmGpuUtil = _lastValidWddmGpuUtil;
                }
                else if (PdhCollectQueryData(_pdhQuery) == 0)
                {
                    _pdhCollectCount++;
                    _lastPdhCollectTicks = Stopwatch.GetTimestamp();

                    if (_memModifiedBytesCounter != IntPtr.Zero &&
                        PdhGetFormattedCounterValue(_memModifiedBytesCounter, PdhFmtDouble, out _, out var modVal) == 0 &&
                        modVal.CStatus == 0 &&
                        modVal.DoubleValue > 0)
                    {
                        modifiedBytes = (ulong)modVal.DoubleValue;
                    }

                    if (_pdhCollectCount >= 2)
                    {
                        if (_cpuUtilityCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_cpuUtilityCounter, PdhFmtDouble, out _, out var utilVal) == 0 &&
                            utilVal.CStatus == 0)
                        {
                            pdhCpuUtility = utilVal.DoubleValue;
                        }
                        if (_cpuUtilCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_cpuUtilCounter, PdhFmtDouble, out _, out var cpuVal) == 0 &&
                            cpuVal.CStatus == 0)
                        {
                            pdhCpuTime = cpuVal.DoubleValue;
                        }
                        if (_cpuPerfCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_cpuPerfCounter, PdhFmtDouble, out _, out var perfVal) == 0 &&
                            perfVal.CStatus == 0)
                        {
                            pdhPerfPct = perfVal.DoubleValue;
                            pdhFreq = ComputeCpuFrequencyGhz(ReadBaseClockMhz(), perfVal.DoubleValue);
                        }
                        if (_diskIdleTimeCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_diskIdleTimeCounter, PdhFmtDouble, out _, out var idleDiskVal) == 0 &&
                            idleDiskVal.CStatus == 0)
                        {
                            pdhDisk = ComputeDiskActiveFromIdlePercent(idleDiskVal.DoubleValue);
                        }
                        else if (_diskTimeCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_diskTimeCounter, PdhFmtDouble, out _, out var diskVal) == 0 &&
                            diskVal.CStatus == 0)
                        {
                            pdhDisk = ClampPercent(diskVal.DoubleValue);
                        }
                        if (_diskReadBytesCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_diskReadBytesCounter, PdhFmtDouble, out _, out var readVal) == 0 &&
                            readVal.CStatus == 0)
                        {
                            pdhDiskRead = BytesPerSecToMBps(readVal.DoubleValue);
                        }
                        if (_diskWriteBytesCounter != IntPtr.Zero &&
                            PdhGetFormattedCounterValue(_diskWriteBytesCounter, PdhFmtDouble, out _, out var writeVal) == 0 &&
                            writeVal.CStatus == 0)
                        {
                            pdhDiskWrite = BytesPerSecToMBps(writeVal.DoubleValue);
                        }

                        wddmGpuUtil = ReadGpuEngineArrayLocked();
                        if (wddmGpuUtil.HasValue)
                        {
                            _wddmGpuSupported = true;
                            _lastValidWddmGpuUtil = wddmGpuUtil;
                        }
                    }
                }
            }
        }

        // Always advance both kernel deltas once per tick so fallback deltas stay warm.
        double? ntCpu = TrySampleNtProcessorDelta(out var ntVal) ? ntVal : null;
        double? sysCpu = TrySampleSystemTimesDelta(out var sysVal) ? sysVal : null;
        var cpuUsage = ResolveTaskManagerCpuPercent(pdhCpuUtility, ntCpu, pdhPerfPct, pdhCpuTime, sysCpu);

        var (ramTotalGb, ramUsedGb, ramPct) = ReadMemory(modifiedBytes);
        var (gpuTempC, gpuTempNote, gpuUsagePct, gpuFanPct) = ReadGpuTelemetryLiveFast(wddmGpuUtil);

        var seq = Interlocked.Increment(ref _sampleSequence);
        return new LiveTelemetrySample(
            Sequence: seq,
            CapturedAt: DateTimeOffset.UtcNow,
            CpuUsagePercent: cpuUsage,
            CpuFrequencyGhz: pdhFreq,
            DiskActivePercent: pdhDisk,
            DiskReadMBps: pdhDiskRead,
            DiskWriteMBps: pdhDiskWrite,
            RamTotalGb: ramTotalGb,
            RamUsedGb: ramUsedGb,
            RamUsedPercent: ramPct,
            GpuTempC: gpuTempC,
            GpuTempNote: gpuTempNote,
            GpuUsagePercent: gpuUsagePct,
            GpuFanPercent: gpuFanPct);
    }

    internal static bool IsPrimaryTaskManagerGpuEnginePath(string? counterPath)
    {
        if (string.IsNullOrWhiteSpace(counterPath)) return false;
        return counterPath.Contains("engtype_3D", StringComparison.OrdinalIgnoreCase) ||
               counterPath.Contains("engtype_Copy", StringComparison.OrdinalIgnoreCase) ||
               counterPath.Contains("engtype_VideoDecode", StringComparison.OrdinalIgnoreCase) ||
               counterPath.Contains("engtype_VideoEncode", StringComparison.OrdinalIgnoreCase) ||
               counterPath.Contains("engtype_VideoProcessing", StringComparison.OrdinalIgnoreCase) ||
               counterPath.Contains("engtype_Compute", StringComparison.OrdinalIgnoreCase);
    }

    internal static double ComputeNtProcessorCpuPercent(long idleDelta, long kernelDelta, long userDelta)
    {
        var total = kernelDelta + userDelta;
        if (total <= 0) return 0;
        var busy = total > idleDelta ? total - idleDelta : 0;
        return Math.Round(Math.Clamp(busy * 100.0 / total, 0.0, 100.0), 1);
    }

    private static bool TrySampleNtProcessorDelta(out double cpuPercent)
    {
        cpuPercent = 0;
        if (!OperatingSystem.IsWindows() || !TryReadNtProcessorTotals(out var idleNow, out var kernelNow, out var userNow))
            return false;

        if (!_hasPrevNtProcessor)
        {
            _prevNtIdle = idleNow;
            _prevNtKernel = kernelNow;
            _prevNtUser = userNow;
            _hasPrevNtProcessor = true;
            return false;
        }

        var idleDelta = idleNow >= _prevNtIdle ? idleNow - _prevNtIdle : 0;
        var kernelDelta = kernelNow >= _prevNtKernel ? kernelNow - _prevNtKernel : 0;
        var userDelta = userNow >= _prevNtUser ? userNow - _prevNtUser : 0;
        if (kernelDelta + userDelta <= 0)
            return false;

        _prevNtIdle = idleNow;
        _prevNtKernel = kernelNow;
        _prevNtUser = userNow;
        cpuPercent = ComputeNtProcessorCpuPercent(idleDelta, kernelDelta, userDelta);
        return true;
    }

    private static bool TryReadNtProcessorTotals(out long idleTotal, out long kernelTotal, out long userTotal)
    {
        idleTotal = 0;
        kernelTotal = 0;
        userTotal = 0;
        if (!OperatingSystem.IsWindows())
            return false;

        var count = Math.Max(1, Environment.ProcessorCount);
        var structSize = Marshal.SizeOf<SystemProcessorPerformanceInformation>();
        var totalBytes = count * structSize;
        var buf = Marshal.AllocHGlobal(totalBytes);
        try
        {
            const int SystemProcessorPerformanceInformationClass = 8;
            if (NtQuerySystemInformation(SystemProcessorPerformanceInformationClass, buf, totalBytes, out var retLen) != 0)
                return false;

            var actualCount = Math.Min(count, Math.Max(0, retLen / structSize));
            if (actualCount <= 0)
                return false;

            for (var i = 0; i < actualCount; i++)
            {
                var info = Marshal.PtrToStructure<SystemProcessorPerformanceInformation>(IntPtr.Add(buf, i * structSize));
                idleTotal += info.IdleTime;
                kernelTotal += info.KernelTime;
                userTotal += info.UserTime;
            }
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static bool TrySampleSystemTimesDelta(out double cpuPercent)
    {
        cpuPercent = 0;
        if (!OperatingSystem.IsWindows() || !_hasPrevSystemTimes)
            return false;
        if (!GetSystemTimes(out var idleNow, out var kernelNow, out var userNow))
            return false;

        var idleDelta = ToUInt64(idleNow) >= ToUInt64(_prevIdleTime) ? ToUInt64(idleNow) - ToUInt64(_prevIdleTime) : 0;
        var kernelDelta = ToUInt64(kernelNow) >= ToUInt64(_prevKernelTime) ? ToUInt64(kernelNow) - ToUInt64(_prevKernelTime) : 0;
        var userDelta = ToUInt64(userNow) >= ToUInt64(_prevUserTime) ? ToUInt64(userNow) - ToUInt64(_prevUserTime) : 0;
        if (kernelDelta + userDelta == 0)
            return false;

        _prevIdleTime = idleNow;
        _prevKernelTime = kernelNow;
        _prevUserTime = userNow;
        cpuPercent = ComputeSystemTimesCpuPercent(idleDelta, kernelDelta, userDelta);
        return true;
    }

    private static double? TryReadPdhGpu3DUtilization()
    {
        try
        {
            const string wildcard = @"\GPU Engine(*engtype_3D)\Utilization Percentage";
            uint bufLen = 0;
            var status = PdhExpandWildCardPathW(null, wildcard, IntPtr.Zero, ref bufLen, 0);
            if (unchecked((uint)status) != PdhMoreData || bufLen == 0 || bufLen > 32768)
                return null;

            var bufPtr = Marshal.AllocHGlobal((int)(bufLen * sizeof(char)));
            try
            {
                if (PdhExpandWildCardPathW(null, wildcard, bufPtr, ref bufLen, 0) != 0)
                    return null;
                var paths = ParseMultiSz(bufPtr, (int)bufLen);
                if (paths.Count == 0) return null;

                if (PdhOpenQueryW(null, IntPtr.Zero, out var q) != 0 || q == IntPtr.Zero)
                    return null;
                try
                {
                    var counters = new List<IntPtr>(Math.Min(paths.Count, 24));
                    foreach (var p in paths.Take(24))
                    {
                        if (PdhAddEnglishCounterW(q, p, IntPtr.Zero, out var c) == 0 && c != IntPtr.Zero)
                            counters.Add(c);
                    }
                    if (counters.Count == 0 || PdhCollectQueryData(q) != 0) return null;
                    double sum = 0;
                    var any = false;
                    foreach (var c in counters)
                    {
                        if (PdhGetFormattedCounterValue(c, PdhFmtDouble, out _, out var val) == 0 && val.CStatus == 0)
                        {
                            sum += Math.Max(0, val.DoubleValue);
                            any = true;
                        }
                    }
                    return any ? ClampPercent(sum) : null;
                }
                finally
                {
                    _ = PdhCloseQuery(q);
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

    private static int SafeReadProcessCount()
    {
        if (!OperatingSystem.IsWindows()) return 0;
        try
        {
            var pi = new PerformanceInformation { cb = (uint)Marshal.SizeOf<PerformanceInformation>() };
            if (GetPerformanceInfo(out pi, pi.cb) && pi.ProcessCount > 0)
                return (int)pi.ProcessCount;
        }
        catch { }
        return 0;
    }

    private static async Task<double> SampleCpuUsageFallbackAsync(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return 0;
        if (!GetSystemTimes(out var idleNow, out var kernelNow, out var userNow)) return 0;

        if (!_hasPrevSystemTimes)
        {
            _prevIdleTime = idleNow;
            _prevKernelTime = kernelNow;
            _prevUserTime = userNow;
            _hasPrevSystemTimes = true;
            await Task.Delay(120, token);
            if (!GetSystemTimes(out idleNow, out kernelNow, out userNow)) return 0;
        }

        var idleDelta = ToUInt64(idleNow) >= ToUInt64(_prevIdleTime) ? ToUInt64(idleNow) - ToUInt64(_prevIdleTime) : 0;
        var kernelDelta = ToUInt64(kernelNow) >= ToUInt64(_prevKernelTime) ? ToUInt64(kernelNow) - ToUInt64(_prevKernelTime) : 0;
        var userDelta = ToUInt64(userNow) >= ToUInt64(_prevUserTime) ? ToUInt64(userNow) - ToUInt64(_prevUserTime) : 0;
        _prevIdleTime = idleNow;
        _prevKernelTime = kernelNow;
        _prevUserTime = userNow;

        return ComputeSystemTimesCpuPercent(idleDelta, kernelDelta, userDelta);
    }

    private static ulong ToUInt64(FILETIME ft) => ((ulong)ft.dwHighDateTime << 32) | ft.dwLowDateTime;

    private static (double TotalGb, double UsedGb, double UsedPercent) ReadMemory(ulong modifiedBytes = 0)
    {
        if (!OperatingSystem.IsWindows()) return (0, 0, 0);
        var status = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        if (!GlobalMemoryStatusEx(ref status) || status.ullTotalPhys == 0) return (0, 0, 0);

        var (totalGb, usedGb, fallbackPct) = ComputeTaskManagerMemory(status.ullTotalPhys, status.ullAvailPhys, modifiedBytes);
        if (modifiedBytes == 0 && status.dwMemoryLoad is > 0 and <= 100)
            return (totalGb, usedGb, status.dwMemoryLoad);

        return (totalGb, usedGb, fallbackPct);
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
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetUtilizationFn(IntPtr device, out NvmlUtilization utilization);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetFanSpeedV2Fn(IntPtr device, uint fan, out uint speed);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetFanSpeedFn(IntPtr device, out uint speed);

    [StructLayout(LayoutKind.Sequential)]
    private struct NvmlUtilization
    {
        internal uint Gpu;
        internal uint Memory;
    }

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

    [StructLayout(LayoutKind.Sequential)]
    private struct PdhFmtCounterValueItemDouble
    {
        internal IntPtr szName;
        internal PdhFmtCounterValueDouble FmtValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PerformanceInformation
    {
        internal uint cb;
        internal nuint CommitTotal;
        internal nuint CommitLimit;
        internal nuint CommitPeak;
        internal nuint PhysicalTotal;
        internal nuint PhysicalAvailable;
        internal nuint SystemCache;
        internal nuint KernelTotal;
        internal nuint KernelPaged;
        internal nuint KernelNonpaged;
        internal nuint PageSize;
        internal uint HandleCount;
        internal uint ProcessCount;
        internal uint ThreadCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessorPerformanceInformation
    {
        internal long IdleTime;
        internal long KernelTime;
        internal long UserTime;
        internal long DpcTime;
        internal long InterruptTime;
        internal uint InterruptCount;
    }

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NtQuerySystemInformation(int systemInformationClass, IntPtr systemInformation, int systemInformationLength, out int returnLength);

    [DllImport("psapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetPerformanceInfo(out PerformanceInformation pPerformanceInformation, uint cb);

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

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhGetFormattedCounterArrayW(IntPtr hCounter, uint dwFormat, ref uint lpdwBufferSize, ref uint lpdwItemCount, IntPtr itemBuffer);

    [DllImport("pdh.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhCloseQuery(IntPtr query);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PdhExpandWildCardPathW(string? dataSource, string wildCardPath, IntPtr expandedPathList, ref uint pathListLength, uint flags);
}
