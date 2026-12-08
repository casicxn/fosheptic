using System.Globalization;
using System.IO;
using System.Management;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

public enum SmartCareSeverity
{
    Good,
    Warning,
    Attention
}

public sealed record SmartCareItem(
    string Id,
    string Title,
    SmartCareSeverity Severity,
    string CurrentValue,
    string Recommendation,
    long? ReclaimableBytes = null);

public sealed record SmartCareReport(
    int HealthScore,
    string Summary,
    IReadOnlyList<SmartCareItem> Items);

public sealed record SmartCareFixResult(
    bool Success,
    long FreedDiskBytes,
    int DeletedTempFiles,
    long FreedRamBytes,
    double RamPercentBefore,
    double RamPercentAfter,
    string Summary);

public sealed record ThermalAlert(
    DateTimeOffset TimestampUtc,
    string SensorName,
    double TemperatureC,
    double ThresholdC,
    string Message);

public sealed record ThermalSessionSummary(
    double? CpuMinC,
    double? CpuAvgC,
    double? CpuMaxC,
    double? GpuMinC,
    double? GpuAvgC,
    double? GpuMaxC,
    int SampleCount,
    int AlertsTriggered);

public sealed class ThermalMonitor
{
    public const double DefaultThresholdCelsius = 85.0;
    public const int DefaultCooldownMinutes = 5;

    private readonly object _sync = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly List<double> _cpuSamples = [];
    private readonly List<double> _gpuSamples = [];
    private DateTimeOffset _lastAlertUtc = DateTimeOffset.MinValue;
    private int _sampleCount;
    private int _alertsTriggered;

    public double ThresholdCelsius { get; set; }
    public int CooldownMinutes { get; set; }

    public ThermalMonitor(
        double thresholdCelsius = DefaultThresholdCelsius,
        int cooldownMinutes = DefaultCooldownMinutes,
        Func<DateTimeOffset>? clock = null)
    {
        ThresholdCelsius = thresholdCelsius > 0 ? thresholdCelsius : DefaultThresholdCelsius;
        CooldownMinutes = cooldownMinutes >= 0 ? cooldownMinutes : DefaultCooldownMinutes;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public ThermalAlert? RecordReading(double? cpuTempC, double? gpuTempC, DateTimeOffset? timestampUtc = null)
    {
        var now = timestampUtc ?? _clock();

        lock (_sync)
        {
            if (cpuTempC is > 0 and < 150)
                _cpuSamples.Add(cpuTempC.Value);
            if (gpuTempC is > 0 and < 150)
                _gpuSamples.Add(gpuTempC.Value);

            if (cpuTempC.HasValue || gpuTempC.HasValue)
                _sampleCount++;

            string? hotSensor = null;
            double hotTemp = 0;

            if (cpuTempC is >= 0 && cpuTempC.Value >= ThresholdCelsius)
            {
                hotSensor = "CPU";
                hotTemp = cpuTempC.Value;
            }
            if (gpuTempC is >= 0 && gpuTempC.Value >= ThresholdCelsius && gpuTempC.Value > hotTemp)
            {
                hotSensor = "GPU";
                hotTemp = gpuTempC.Value;
            }

            if (hotSensor is null)
                return null;

            var cooldown = TimeSpan.FromMinutes(CooldownMinutes);
            if (_lastAlertUtc != DateTimeOffset.MinValue && (now - _lastAlertUtc) < cooldown)
                return null;

            _lastAlertUtc = now;
            _alertsTriggered++;
            var rounded = Math.Round(hotTemp, 1);
            return new ThermalAlert(
                TimestampUtc: now,
                SensorName: hotSensor,
                TemperatureC: rounded,
                ThresholdC: ThresholdCelsius,
                Message: $"{hotSensor} temperature reached {rounded.ToString("0.0", CultureInfo.InvariantCulture)} °C (threshold {ThresholdCelsius.ToString("0.0", CultureInfo.InvariantCulture)} °C).");
        }
    }

    public ThermalSessionSummary GetSessionSummary()
    {
        lock (_sync)
        {
            return new ThermalSessionSummary(
                CpuMinC: _cpuSamples.Count > 0 ? Math.Round(_cpuSamples.Min(), 1) : null,
                CpuAvgC: _cpuSamples.Count > 0 ? Math.Round(_cpuSamples.Average(), 1) : null,
                CpuMaxC: _cpuSamples.Count > 0 ? Math.Round(_cpuSamples.Max(), 1) : null,
                GpuMinC: _gpuSamples.Count > 0 ? Math.Round(_gpuSamples.Min(), 1) : null,
                GpuAvgC: _gpuSamples.Count > 0 ? Math.Round(_gpuSamples.Average(), 1) : null,
                GpuMaxC: _gpuSamples.Count > 0 ? Math.Round(_gpuSamples.Max(), 1) : null,
                SampleCount: _sampleCount,
                AlertsTriggered: _alertsTriggered);
        }
    }

    public void Reset()
    {
        lock (_sync)
        {
            _cpuSamples.Clear();
            _gpuSamples.Clear();
            _lastAlertUtc = DateTimeOffset.MinValue;
            _sampleCount = 0;
            _alertsTriggered = 0;
        }
    }

    public static (double? CpuTempC, double? GpuTempC) TryReadSystemTemperatures()
    {
        if (!OperatingSystem.IsWindows())
            return (null, null);

        double? cpuTemp = null;
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\wmi", "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
            foreach (ManagementObject obj in searcher.Get())
            {
                if (obj["CurrentTemperature"] is null) continue;
                var raw = Convert.ToDouble(obj["CurrentTemperature"], CultureInfo.InvariantCulture);
                var celsius = Math.Round((raw - 2732.0) / 10.0, 1);
                if (celsius is > 0 and < 140)
                {
                    cpuTemp = cpuTemp.HasValue ? Math.Max(cpuTemp.Value, celsius) : celsius;
                }
            }
        }
        catch
        {
            // ACPI thermal zone requires admin on some hardware.
        }

        return (cpuTemp, null);
    }
}

public sealed class SmartCareAndThermalService
{
    private readonly PerformanceOptimizer _perfOptimizer;
    private readonly BootAndDiskBenchmarkService _bootService;
    private readonly string _wuDownloadPath;

    public SmartCareAndThermalService(string? wuDownloadPathOverride = null)
    {
        _perfOptimizer = new PerformanceOptimizer();
        _bootService = new BootAndDiskBenchmarkService();
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
        _wuDownloadPath = string.IsNullOrWhiteSpace(wuDownloadPathOverride)
            ? Path.Combine(winDir, "SoftwareDistribution", "Download")
            : wuDownloadPathOverride;
    }

    public Task<SmartCareReport> RunSmartCareAuditAsync(CancellationToken ct = default) =>
        Task.Run(() => RunSmartCareAuditCore(ct), ct);

    public async Task<SmartCareFixResult> RunSmartCareFixAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cacheClean = await Task.Run(() =>
        {
            var res = _perfOptimizer.CleanCaches(["user-temp", "windows-temp"]);
            var (wuFreed, wuDeleted) = CleanUnlockedDirectoryFiles(_wuDownloadPath);
            return (Freed: res.FreedBytes + wuFreed, Deleted: res.DeletedFiles + wuDeleted);
        }, ct).ConfigureAwait(false);

        using var autoOpt = new AutoOptimizerService(optimizer: _perfOptimizer);
        var ramResult = await autoOpt.CleanRamNowAsync(trimIdleProcesses: true, ct).ConfigureAwait(false);

        var freedMb = Math.Round(cacheClean.Freed / (1024.0 * 1024.0), 1);
        var ramMb = Math.Round(ramResult.FreedBytes / (1024.0 * 1024.0), 1);
        var summary = $"Smart Care freed {freedMb.ToString("0.0", CultureInfo.InvariantCulture)} MB disk ({cacheClean.Deleted} files) and {ramMb.ToString("0.0", CultureInfo.InvariantCulture)} MB RAM ({ramResult.RamPercentBefore:0.0}% -> {ramResult.RamPercentAfter:0.0}%).";

        return new SmartCareFixResult(
            Success: true,
            FreedDiskBytes: cacheClean.Freed,
            DeletedTempFiles: cacheClean.Deleted,
            FreedRamBytes: ramResult.FreedBytes,
            RamPercentBefore: ramResult.RamPercentBefore,
            RamPercentAfter: ramResult.RamPercentAfter,
            Summary: summary);
    }

    public static int ComputeHealthScore(
        long reclaimableBytes,
        double ramUsedPercent,
        int? bootDurationMs,
        int startupEntryCount)
    {
        var score = 100;

        if (reclaimableBytes >= 2L * 1024 * 1024 * 1024) score -= 20;
        else if (reclaimableBytes >= 512L * 1024 * 1024) score -= 10;

        if (ramUsedPercent >= 90.0) score -= 25;
        else if (ramUsedPercent >= 80.0) score -= 12;

        if (bootDurationMs is >= 60000) score -= 15;
        else if (bootDurationMs is >= 35000) score -= 8;

        if (startupEntryCount >= 15) score -= 12;
        else if (startupEntryCount >= 8) score -= 5;

        return Math.Clamp(score, 0, 100);
    }

    private SmartCareReport RunSmartCareAuditCore(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        // 1. Temp + Windows Update Download reclaimable bytes
        var tempPreviews = _perfOptimizer.PreviewCaches()
            .Where(c => c.Id is "user-temp" or "windows-temp")
            .Sum(c => c.Bytes);
        var wuBytes = MeasureDirectoryBytes(_wuDownloadPath);
        var totalReclaimable = tempPreviews + wuBytes;
        var reclaimableMb = Math.Round(totalReclaimable / (1024.0 * 1024.0), 1);

        var diskSeverity = totalReclaimable >= 1024L * 1024 * 1024
            ? SmartCareSeverity.Attention
            : (totalReclaimable >= 256L * 1024 * 1024 ? SmartCareSeverity.Warning : SmartCareSeverity.Good);

        // 2. System RAM usage %
        var (ramPct, _, _) = AutoOptimizerService.ReadMemoryStatus();
        var ramSeverity = ramPct >= 85.0
            ? SmartCareSeverity.Attention
            : (ramPct >= 75.0 ? SmartCareSeverity.Warning : SmartCareSeverity.Good);

        // 3. Boot duration
        var boot = _bootService.AnalyzeBootPerformance();
        var bootSeverity = boot.BootDurationMs is >= 45000
            ? SmartCareSeverity.Warning
            : SmartCareSeverity.Good;
        var bootText = boot.BootDurationMs.HasValue
            ? $"{(boot.BootDurationMs.Value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture)}s"
            : "Unavailable";

        // 4. Privacy / Startup snapshot
        var startupCount = CountStartupRunEntries();
        var startupSeverity = startupCount >= 12 ? SmartCareSeverity.Warning : SmartCareSeverity.Good;

        var items = new List<SmartCareItem>
        {
            new(
                "reclaimable-cache",
                "Temp & Windows Update Cache",
                diskSeverity,
                $"{reclaimableMb.ToString("0.0", CultureInfo.InvariantCulture)} MB",
                totalReclaimable >= 256L * 1024 * 1024
                    ? "Run 1-Click Smart Care Fix to clear unlocked temp and Windows Update download files."
                    : "Temporary & update caches are lean.",
                totalReclaimable),
            new(
                "ram-usage",
                "System Memory Usage",
                ramSeverity,
                $"{ramPct.ToString("0.0", CultureInfo.InvariantCulture)}%",
                ramPct >= 75.0
                    ? "Trim idle background working sets with Smart Care Fix."
                    : "Memory pressure is healthy."),
            new(
                "boot-duration",
                "Last Boot Duration",
                bootSeverity,
                bootText,
                boot.SlowStartupApps.Count > 0
                    ? $"{boot.SlowStartupApps.Count} slow startup item(s) detected in boot trace."
                    : "Boot timing looks normal."),
            new(
                "startup-snapshot",
                "Startup Run Entries",
                startupSeverity,
                $"{startupCount} active",
                startupCount >= 12
                    ? "Consider disabling unnecessary startup apps for faster boot."
                    : "Startup footprint is compact.")
        };

        var score = ComputeHealthScore(totalReclaimable, ramPct, boot.BootDurationMs, startupCount);
        var summary = $"Smart Care Score: {score}/100 — {reclaimableMb.ToString("0.0", CultureInfo.InvariantCulture)} MB reclaimable, {ramPct.ToString("0.0", CultureInfo.InvariantCulture)}% RAM used, {startupCount} startup entries.";
        return new SmartCareReport(score, summary, items);
    }

    private static long MeasureDirectoryBytes(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
            return 0;

        long total = 0;
        var opts = new System.IO.EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        try
        {
            foreach (var file in Directory.EnumerateFiles(path, "*", opts))
            {
                try { total += new FileInfo(file).Length; } catch { }
            }
        }
        catch { }
        return total;
    }

    private static (long FreedBytes, int DeletedFiles) CleanUnlockedDirectoryFiles(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
            return (0, 0);

        long freed = 0;
        var deleted = 0;
        var opts = new System.IO.EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        try
        {
            foreach (var file in Directory.EnumerateFiles(path, "*", opts))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    var len = fi.Length;
                    fi.IsReadOnly = false;
                    fi.Delete();
                    freed += len;
                    deleted++;
                }
                catch
                {
                    // Skip locked files.
                }
            }
        }
        catch { }
        return (freed, deleted);
    }

    private static int CountStartupRunEntries()
    {
        if (!OperatingSystem.IsWindows())
            return 0;

        var count = 0;
        count += CountRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run");
        count += CountRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        count += CountRunKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run");
        return count;
    }

    private static int CountRunKey(RegistryKey root, string path)
    {
        try
        {
            using var key = root.OpenSubKey(path);
            return key?.ValueCount ?? 0;
        }
        catch
        {
            return 0;
        }
    }
}
