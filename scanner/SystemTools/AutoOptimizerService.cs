using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Fosheptic.Scanner.Storage;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record RamCleanResult(
    bool Success,
    long FreedBytes,
    double RamPercentBefore,
    double RamPercentAfter,
    int TrimmedProcesses,
    string Summary);

internal sealed class AutoOptimizerService : IDisposable
{
    private const int SystemMemoryListInformation = 80;
    private const int MemoryPurgeStandbyList = 4;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x00000002;
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessSetQuota = 0x0100;

    internal static readonly TimeSpan DefaultPollInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan DefaultAntiThrashCooldown = TimeSpan.FromSeconds(45);

    private readonly object _sync = new();
    private readonly PerformanceOptimizer _optimizer;
    private readonly TimeSpan _pollInterval;
    private readonly TimeSpan _antiThrashCooldown;
    private AppSettingsData _settings;
    private CancellationTokenSource? _loopCts;
    private Task? _loopTask;
    private bool _startupTempCleanRan;
    private DateTimeOffset _lastAutoCleanUtc = DateTimeOffset.MinValue;

    internal event Action<RamCleanResult>? AutoCleanCompleted;

    internal AutoOptimizerService(
        AppSettingsData? initialSettings = null,
        PerformanceOptimizer? optimizer = null,
        TimeSpan? pollInterval = null,
        TimeSpan? antiThrashCooldown = null)
    {
        _settings = initialSettings ?? new AppSettingsData();
        _optimizer = optimizer ?? new PerformanceOptimizer();
        _pollInterval = pollInterval ?? DefaultPollInterval;
        _antiThrashCooldown = antiThrashCooldown ?? DefaultAntiThrashCooldown;
    }

    internal AppSettingsData CurrentSettings
    {
        get { lock (_sync) return _settings; }
    }

    internal void UpdateSettings(AppSettingsData settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        lock (_sync)
        {
            _settings = settings;
        }
    }

    internal void UpdateSettings(AppSettings settingsStore)
    {
        ArgumentNullException.ThrowIfNull(settingsStore);
        UpdateSettings(settingsStore.Load());
    }

    internal void StartBackgroundLoop()
    {
        lock (_sync)
        {
            if (_loopTask is not null && !_loopTask.IsCompleted)
                return;

            _loopCts?.Dispose();
            _loopCts = new CancellationTokenSource();
            var ct = _loopCts.Token;
            _loopTask = Task.Run(() => RunSchedulerLoopAsync(ct), ct);
        }
    }

    internal void StopBackgroundLoop()
    {
        CancellationTokenSource? cts;
        lock (_sync)
        {
            cts = _loopCts;
            _loopCts = null;
            _loopTask = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    internal Task<RamCleanResult> CleanRamNowAsync(bool? trimIdleProcesses = null, CancellationToken token = default) =>
        Task.Run(() => CleanRamNowCore(trimIdleProcesses ?? CurrentSettings.AutoTrimIdleProcesses, token), token);

    internal static (double UsedPercent, ulong TotalBytes, ulong AvailableBytes) ReadMemoryStatus()
    {
        if (!OperatingSystem.IsWindows())
            return (0, 0, 0);

        var status = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        if (!GlobalMemoryStatusEx(ref status) || status.ullTotalPhys == 0)
            return (0, 0, 0);

        var used = status.ullTotalPhys > status.ullAvailPhys ? status.ullTotalPhys - status.ullAvailPhys : 0;
        var pct = Math.Round(used * 100.0 / status.ullTotalPhys, 1);
        return (pct, status.ullTotalPhys, status.ullAvailPhys);
    }

    private async Task RunSchedulerLoopAsync(CancellationToken token)
    {
        if (CurrentSettings.AutoTempCleanOnStartup && !_startupTempCleanRan)
        {
            _startupTempCleanRan = true;
            try
            {
                _optimizer.CleanCaches(["user-temp"], CurrentSettings.ProtectGameShaderCaches, CurrentSettings.ExcludedCacheEntries);
            }
            catch
            {
                // Best-effort startup temp clean.
            }
        }

        using var timer = new PeriodicTimer(_pollInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(token))
            {
                _ = await EvaluateThresholdTickAsync(token: token);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }

    internal async Task<RamCleanResult?> EvaluateThresholdTickAsync(
        Func<double>? memoryPercentReader = null,
        Func<DateTimeOffset>? clock = null,
        Func<bool, CancellationToken, Task<RamCleanResult>>? cleanRunner = null,
        CancellationToken token = default)
    {
        var cfg = CurrentSettings;
        if (!cfg.AutoRamCleanEnabled && !cfg.AutoTrimIdleProcesses)
            return null;

        var now = (clock ?? (() => DateTimeOffset.UtcNow))();
        if (cfg.AutoRamCleanEnabled)
        {
            var usedPct = (memoryPercentReader ?? (() => ReadMemoryStatus().UsedPercent))();
            if (usedPct < cfg.AutoRamThresholdPercent)
                return null;

            if (_lastAutoCleanUtc != DateTimeOffset.MinValue && now - _lastAutoCleanUtc < _antiThrashCooldown)
                return null;
        }
        else
        {
            // Idle background trimming without threshold mode uses a conservative 5-minute cadence.
            if (_lastAutoCleanUtc != DateTimeOffset.MinValue && now - _lastAutoCleanUtc < TimeSpan.FromMinutes(5))
                return null;
        }

        _lastAutoCleanUtc = now;
        var result = cleanRunner is not null
            ? await cleanRunner(cfg.AutoTrimIdleProcesses, token)
            : await CleanRamNowAsync(cfg.AutoTrimIdleProcesses, token);
        AutoCleanCompleted?.Invoke(result);
        return result;
    }

    private static RamCleanResult CleanRamNowCore(bool trimIdleProcesses, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows())
            return new(false, 0, 0, 0, 0, "Supported on Windows only.");

        var (pctBefore, _, availBefore) = ReadMemoryStatus();

        var standbyPurged = TryPurgeStandbyList();
        var trimmedCount = 0;
        long workingSetFreed = 0;

        if (trimIdleProcesses || !standbyPurged)
        {
            (trimmedCount, workingSetFreed) = TrimIdleWorkingSets(token);
        }

        var (pctAfter, _, availAfter) = ReadMemoryStatus();
        var availDelta = availAfter > availBefore ? (long)(availAfter - availBefore) : 0L;
        var freedBytes = Math.Max(availDelta, workingSetFreed);
        var freedMb = Math.Round(freedBytes / (1024.0 * 1024.0), 1);

        var success = standbyPurged || trimmedCount > 0;
        var summary = standbyPurged
            ? $"Standby list purged{(trimmedCount > 0 ? $" & {trimmedCount} processes trimmed" : "")} — {freedMb:0.0} MB reclaimed ({pctBefore:0.0}% -> {pctAfter:0.0}%)."
            : trimmedCount > 0
                ? $"Trimmed {trimmedCount} idle processes — {freedMb:0.0} MB reclaimed ({pctBefore:0.0}% -> {pctAfter:0.0}%)."
                : "Standby list purge requires Administrator privileges; no user working sets freed.";

        return new(success, freedBytes, pctBefore, pctAfter, trimmedCount, summary);
    }

    private static bool TryPurgeStandbyList()
    {
        try
        {
            if (!TryEnablePrivilege("SeProfileSingleProcessPrivilege"))
                return false;

            var command = MemoryPurgeStandbyList;
            var status = NtSetSystemInformation(SystemMemoryListInformation, ref command, sizeof(int));
            return status == 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryEnablePrivilege(string privilegeName)
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out var tokenHandle) ||
            tokenHandle == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            if (!LookupPrivilegeValueW(null, privilegeName, out var luid))
                return false;

            var tp = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SePrivilegeEnabled
            };

            if (!AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                return false;

            return Marshal.GetLastWin32Error() == 0;
        }
        finally
        {
            _ = CloseHandle(tokenHandle);
        }
    }

    private static (int Trimmed, long FreedBytes) TrimIdleWorkingSets(CancellationToken token)
    {
        var trimmed = 0;
        long freed = 0;
        var currentPid = Environment.ProcessId;
        int currentSession;
        using (var cur = Process.GetCurrentProcess())
            currentSession = cur.SessionId;

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (token.IsCancellationRequested) break;
                if (proc.Id <= 4 || proc.Id == currentPid) continue;
                if (proc.SessionId != currentSession) continue;

                var name = proc.ProcessName;
                if (name.Equals("csrss", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("dwm", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("lsass", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("services", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("smss", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("wininit", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("winlogon", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("audiodg", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var before = proc.WorkingSet64;
                var handle = OpenProcess(ProcessQueryInformation | ProcessSetQuota, false, (uint)proc.Id);
                if (handle == IntPtr.Zero) continue;
                try
                {
                    if (EmptyWorkingSet(handle))
                    {
                        proc.Refresh();
                        var after = proc.WorkingSet64;
                        if (before > after) freed += before - after;
                        trimmed++;
                    }
                }
                finally
                {
                    _ = CloseHandle(handle);
                }
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
            {
                // Skip protected/exited processes.
            }
            finally
            {
                proc.Dispose();
            }
        }

        return (trimmed, freed);
    }

    public void Dispose() => StopBackgroundLoop();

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
    private struct Luid
    {
        internal uint LowPart;
        internal int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        internal uint PrivilegeCount;
        internal Luid Luid;
        internal uint Attributes;
    }

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NtSetSystemInformation(int systemInformationClass, ref int systemInformation, int systemInformationLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out Luid lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState,
        uint bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("psapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyWorkingSet(IntPtr hProcess);
}
