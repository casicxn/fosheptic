using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Fosheptic.Scanner.SystemTools;

public enum PowerPlanPreset
{
    Balanced,
    HighPerformance,
    UltimatePerformance
}

public sealed record ProcessRule(
    string ExecutableName,
    ProcessPriorityClass Priority,
    long? AffinityMask = null,
    bool ApplyEcoQos = false,
    bool Enabled = true);

public sealed record GameModeConfig(
    IReadOnlyList<string> WatchExecutables,
    PowerPlanPreset TargetPowerPlan,
    bool ThrottleBackgroundApps,
    IReadOnlyList<ProcessRule> ProcessRules);

public sealed record GameModeBackupState(
    DateTimeOffset SavedAt,
    string? PreviousPowerPlanGuid,
    IReadOnlyList<int> ThrottledProcessIds);

public sealed record PowerSchemeInfo(Guid Guid, string Name, bool IsActive);

public sealed record BatteryHealthReport(
    bool HasBattery,
    string? DeviceName,
    string? Chemistry,
    int? EstimatedChargeRemainingPercent,
    int? DesignCapacityMWh,
    int? FullChargeCapacityMWh,
    double? HealthPercent,
    int? CycleCount,
    string BatteryStatusText);

public sealed record HibernationInfo(
    bool IsEnabled,
    string HiberfilPath,
    bool FileExists,
    long FileSizeBytes,
    string HiberTypeText);

public sealed record GameModeEvaluationResult(
    bool IsGameActive,
    string? ActiveGameExecutable,
    string? SwitchedToPlanGuid,
    int RulesAppliedCount,
    int BackgroundAppsThrottledCount,
    bool RestoredPreviousState,
    string StatusMessage);

public sealed record PowerOperationResult(bool Success, string Message);

public sealed partial class GameModeAndPowerService : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private static readonly HashSet<string> ProtectedBackgroundProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "idle", "system", "registry", "smss", "csrss", "wininit", "services",
        "lsass", "svchost", "winlogon", "dwm", "explorer", "fontdrvhost",
        "sihost", "ctfmon", "taskmgr", "audiodg", "fosheptic", "msmpeng"
    };

    private readonly object _sync = new();
    private CancellationTokenSource? _watcherCts;
    private Task? _watcherTask;
    private bool _isGameModeActive;
    private string? _activeTriggerExecutable;
    private bool _disposed;

    public string ConfigPath { get; }
    public string BackupPath { get; }

    public bool IsWatching
    {
        get { lock (_sync) return _watcherTask is { IsCompleted: false }; }
    }

    public bool IsGameModeActive
    {
        get { lock (_sync) return _isGameModeActive; }
    }

    public string? ActiveTriggerExecutable
    {
        get { lock (_sync) return _activeTriggerExecutable; }
    }

    public event Action<GameModeEvaluationResult>? StateChanged;

    public GameModeAndPowerService(string? configPath = null, string? backupPath = null)
    {
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        ConfigPath = string.IsNullOrWhiteSpace(configPath)
            ? Path.Combine(localApp, "FOSHEPTIC", "config", "game-mode-rules.json")
            : configPath;
        BackupPath = string.IsNullOrWhiteSpace(backupPath)
            ? Path.Combine(localApp, "FOSHEPTIC", "backups", "game-mode-backup.json")
            : backupPath;
    }

    public static string NormalizeExecutableName(string? exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
            return string.Empty;

        var trimmed = Path.GetFileName(exeName.Trim());
        if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed[..^4];
        return trimmed.ToLowerInvariant();
    }

    public static bool TryValidateAffinityMask(long? affinityMask, int processorCount, out IntPtr sanitizedMask)
    {
        sanitizedMask = IntPtr.Zero;
        if (affinityMask is null || affinityMask.Value <= 0 || processorCount <= 0)
            return false;

        var clampedBits = Math.Min(processorCount, 63);
        var maxMask = clampedBits == 63 ? long.MaxValue : (1L << clampedBits) - 1L;
        var effective = affinityMask.Value & maxMask;
        if (effective <= 0)
            return false;

        sanitizedMask = new IntPtr(effective);
        return true;
    }

    public static double? CalculateBatteryHealthPercent(int? designCapacity, int? fullChargeCapacity)
    {
        if (designCapacity is null or <= 0 || fullChargeCapacity is null or < 0)
            return null;

        var pct = (double)fullChargeCapacity.Value / designCapacity.Value * 100.0;
        return Math.Round(Math.Clamp(pct, 0.0, 100.0), 1);
    }

    public GameModeConfig LoadConfig()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                var parsed = JsonSerializer.Deserialize<GameModeConfig>(json, JsonOptions);
                if (parsed is not null)
                {
                    return parsed with
                    {
                        WatchExecutables = parsed.WatchExecutables ?? [],
                        ProcessRules = parsed.ProcessRules ?? []
                    };
                }
            }
        }
        catch
        {
            // Fall through to default config when file is corrupt or unreadable.
        }

        return new GameModeConfig(
            WatchExecutables: [],
            TargetPowerPlan: PowerPlanPreset.HighPerformance,
            ThrottleBackgroundApps: true,
            ProcessRules: []);
    }

    public void SaveConfig(GameModeConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var dir = Path.GetDirectoryName(ConfigPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var normalized = config with
        {
            WatchExecutables = (config.WatchExecutables ?? [])
                .Select(NormalizeExecutableName)
                .Where(x => !string.IsNullOrEmpty(x))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList(),
            ProcessRules = (config.ProcessRules ?? [])
                .Where(r => !string.IsNullOrWhiteSpace(r.ExecutableName))
                .Select(r => r with { ExecutableName = NormalizeExecutableName(r.ExecutableName) })
                .GroupBy(r => r.ExecutableName, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.Last())
                .ToList()
        };

        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(normalized, JsonOptions));
    }

    public PowerOperationResult UpsertProcessRule(ProcessRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var normalizedName = NormalizeExecutableName(rule.ExecutableName);
        if (string.IsNullOrEmpty(normalizedName))
            return new PowerOperationResult(false, "Executable name cannot be empty.");

        var config = LoadConfig();
        var updated = config.ProcessRules
            .Where(r => !string.Equals(NormalizeExecutableName(r.ExecutableName), normalizedName, StringComparison.OrdinalIgnoreCase))
            .ToList();
        updated.Add(rule with { ExecutableName = normalizedName });

        SaveConfig(config with { ProcessRules = updated });
        return new PowerOperationResult(true, $"Saved CPU rule for {normalizedName}.exe.");
    }

    public PowerOperationResult RemoveProcessRule(string executableName)
    {
        var normalizedName = NormalizeExecutableName(executableName);
        if (string.IsNullOrEmpty(normalizedName))
            return new PowerOperationResult(false, "Executable name cannot be empty.");

        var config = LoadConfig();
        var remaining = config.ProcessRules
            .Where(r => !string.Equals(NormalizeExecutableName(r.ExecutableName), normalizedName, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (remaining.Count == config.ProcessRules.Count)
            return new PowerOperationResult(false, $"No rule found for {normalizedName}.exe.");

        SaveConfig(config with { ProcessRules = remaining });
        return new PowerOperationResult(true, $"Removed CPU rule for {normalizedName}.exe.");
    }

    public IReadOnlyList<ProcessRule> GetProcessRules() => LoadConfig().ProcessRules;

    public GameModeEvaluationResult EvaluateProcesses(
        IReadOnlyList<(int Pid, string ProcessName)> runningProcesses,
        bool applySystemChanges = true)
    {
        ArgumentNullException.ThrowIfNull(runningProcesses);
        var config = LoadConfig();
        var watchSet = new HashSet<string>(
            config.WatchExecutables.Select(NormalizeExecutableName).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);

        string? matchedGame = null;
        foreach (var (_, procName) in runningProcesses)
        {
            var norm = NormalizeExecutableName(procName);
            if (watchSet.Contains(norm))
            {
                matchedGame = norm;
                break;
            }
        }

        var rulesByName = config.ProcessRules
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.ExecutableName))
            .ToDictionary(r => NormalizeExecutableName(r.ExecutableName), StringComparer.OrdinalIgnoreCase);

        var rulesApplied = 0;
        var throttledCount = 0;
        var throttledPids = new List<int>();
        string? switchedPlanGuid = null;
        var restored = false;

        lock (_sync)
        {
            if (matchedGame is not null)
            {
                if (!_isGameModeActive)
                {
                    if (applySystemChanges)
                    {
                        var currentActive = GetPowerSchemes().FirstOrDefault(p => p.IsActive)?.Guid;
                        var switchResult = SwitchPowerPlan(config.TargetPowerPlan);
                        if (switchResult.Success)
                        {
                            switchedPlanGuid = GetPresetGuid(config.TargetPowerPlan).ToString("D");
                        }

                        if (config.ThrottleBackgroundApps)
                        {
                            foreach (var (pid, procName) in runningProcesses)
                            {
                                var norm = NormalizeExecutableName(procName);
                                if (pid <= 4 || pid == Environment.ProcessId)
                                    continue;
                                if (watchSet.Contains(norm) || ProtectedBackgroundProcesses.Contains(norm))
                                    continue;
                                if (rulesByName.TryGetValue(norm, out var explicitRule) && !explicitRule.ApplyEcoQos)
                                    continue;

                                if (TrySetEcoQos(pid, enabled: true))
                                {
                                    throttledPids.Add(pid);
                                    throttledCount++;
                                }
                            }
                        }

                        SaveBackup(new GameModeBackupState(
                            DateTimeOffset.UtcNow,
                            currentActive?.ToString("D"),
                            throttledPids));
                    }
                    else
                    {
                        switchedPlanGuid = GetPresetGuid(config.TargetPowerPlan).ToString("D");
                        if (config.ThrottleBackgroundApps)
                        {
                            throttledCount = runningProcesses.Count(p =>
                            {
                                var norm = NormalizeExecutableName(p.ProcessName);
                                return p.Pid > 4 && !watchSet.Contains(norm) && !ProtectedBackgroundProcesses.Contains(norm);
                            });
                        }
                    }

                    _isGameModeActive = true;
                    _activeTriggerExecutable = matchedGame;
                }

                // Apply per-app CPU priority/affinity rules while active.
                foreach (var (pid, procName) in runningProcesses)
                {
                    var norm = NormalizeExecutableName(procName);
                    if (!rulesByName.TryGetValue(norm, out var rule))
                        continue;

                    if (!applySystemChanges || TryApplyProcessRule(pid, rule))
                        rulesApplied++;
                }

                var activeResult = new GameModeEvaluationResult(
                    IsGameActive: true,
                    ActiveGameExecutable: matchedGame,
                    SwitchedToPlanGuid: switchedPlanGuid,
                    RulesAppliedCount: rulesApplied,
                    BackgroundAppsThrottledCount: throttledCount,
                    RestoredPreviousState: false,
                    StatusMessage: $"Game/Focus Mode active for {matchedGame}.exe.");
                StateChanged?.Invoke(activeResult);
                return activeResult;
            }

            if (_isGameModeActive)
            {
                if (applySystemChanges)
                    restored = RestorePreviousPowerState().Success;
                else
                    restored = true;

                _isGameModeActive = false;
                _activeTriggerExecutable = null;

                var exitResult = new GameModeEvaluationResult(
                    IsGameActive: false,
                    ActiveGameExecutable: null,
                    SwitchedToPlanGuid: null,
                    RulesAppliedCount: 0,
                    BackgroundAppsThrottledCount: 0,
                    RestoredPreviousState: restored,
                    StatusMessage: "Target executable exited; previous power plan and EcoQoS restored.");
                StateChanged?.Invoke(exitResult);
                return exitResult;
            }
        }

        return new GameModeEvaluationResult(
            IsGameActive: false,
            ActiveGameExecutable: null,
            SwitchedToPlanGuid: null,
            RulesAppliedCount: 0,
            BackgroundAppsThrottledCount: 0,
            RestoredPreviousState: false,
            StatusMessage: "Idle; no watched executable running.");
    }

    public void StartWatcher(TimeSpan? pollInterval = null)
    {
        var interval = pollInterval is { TotalMilliseconds: >= 500 }
            ? pollInterval.Value
            : TimeSpan.FromSeconds(3);

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(GameModeAndPowerService));
            if (_watcherTask is { IsCompleted: false })
                return;

            _watcherCts = new CancellationTokenSource();
            var ct = _watcherCts.Token;
            _watcherTask = Task.Run(async () =>
            {
                using var timer = new PeriodicTimer(interval);
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        var snapshot = CaptureRunningProcessSnapshot();
                        EvaluateProcesses(snapshot, applySystemChanges: true);
                    }
                    catch
                    {
                        // Keep watcher resilient across transient process enumeration failures.
                    }

                    try
                    {
                        if (!await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                            break;
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }, ct);
        }
    }

    public void StopWatcher()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_sync)
        {
            cts = _watcherCts;
            task = _watcherTask;
            _watcherCts = null;
            _watcherTask = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }

        if (task is not null)
        {
            try { task.Wait(TimeSpan.FromSeconds(2)); } catch { }
        }
    }

    public PowerOperationResult RestorePreviousPowerState()
    {
        var backup = ReadBackup();
        if (backup is null)
            return new PowerOperationResult(false, "No saved Game Mode backup found.");

        foreach (var pid in backup.ThrottledProcessIds)
        {
            TrySetEcoQos(pid, enabled: false);
        }

        var planRestored = true;
        var msg = "Restored EcoQoS states.";
        if (!string.IsNullOrWhiteSpace(backup.PreviousPowerPlanGuid) &&
            Guid.TryParse(backup.PreviousPowerPlanGuid, out var prevGuid))
        {
            var res = SwitchPowerPlanByGuid(prevGuid);
            planRestored = res.Success;
            msg = res.Success
                ? $"Restored power plan ({prevGuid:D}) and cleared EcoQoS on {backup.ThrottledProcessIds.Count} process(es)."
                : res.Message;
        }

        return new PowerOperationResult(planRestored, msg);
    }

    public GameModeBackupState? ReadBackup()
    {
        try
        {
            if (!File.Exists(BackupPath))
                return null;
            var json = File.ReadAllText(BackupPath);
            return JsonSerializer.Deserialize<GameModeBackupState>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    private void SaveBackup(GameModeBackupState backup)
    {
        try
        {
            var dir = Path.GetDirectoryName(BackupPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            File.WriteAllText(BackupPath, JsonSerializer.Serialize(backup, JsonOptions));
        }
        catch
        {
            // Non-fatal if backup location is read-only.
        }
    }

    public IReadOnlyList<PowerSchemeInfo> GetPowerSchemes()
    {
        var (ok, output, _) = RunSystemTool("powercfg.exe", "/list", 3000);
        if (!ok || string.IsNullOrWhiteSpace(output))
            return [];

        var list = new List<PowerSchemeInfo>();
        foreach (var line in output.Split('\n'))
        {
            var m = PowerSchemeLineRegex().Match(line);
            if (!m.Success || !Guid.TryParse(m.Groups[1].Value, out var guid))
                continue;
            var name = m.Groups[2].Value.Trim();
            var isActive = m.Groups[3].Value.Contains('*', StringComparison.Ordinal);
            list.Add(new PowerSchemeInfo(guid, name, isActive));
        }
        return list;
    }

    public PowerOperationResult SwitchPowerPlan(PowerPlanPreset preset)
    {
        if (preset == PowerPlanPreset.UltimatePerformance)
        {
            var schemes = GetPowerSchemes();
            var existing = schemes.FirstOrDefault(s =>
                s.Guid == PerformanceOptimizer.UltimatePerformancePlanGuid ||
                s.Name.Contains("Ultimate", StringComparison.OrdinalIgnoreCase) ||
                s.Name.Contains("Nihai", StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
                return SwitchPowerPlanByGuid(existing.Guid);

            var (ok, output, err) = RunSystemTool(
                "powercfg.exe",
                $"-duplicatescheme {PerformanceOptimizer.UltimatePerformancePlanGuid:D}",
                3000);
            if (!ok)
                return new PowerOperationResult(false, string.IsNullOrWhiteSpace(err) ? "Failed to create Ultimate Performance scheme." : err.Trim());

            var m = GuidOnlyRegex().Match(output);
            var created = m.Success && Guid.TryParse(m.Groups[1].Value, out var parsed)
                ? parsed
                : PerformanceOptimizer.UltimatePerformancePlanGuid;
            return SwitchPowerPlanByGuid(created);
        }

        return SwitchPowerPlanByGuid(GetPresetGuid(preset));
    }

    public PowerOperationResult SwitchPowerPlanByGuid(Guid schemeGuid)
    {
        var (ok, _, err) = RunSystemTool("powercfg.exe", $"/setactive {schemeGuid:D}", 3000);
        return ok
            ? new PowerOperationResult(true, $"Active power plan switched to {schemeGuid:D}.")
            : new PowerOperationResult(false, string.IsNullOrWhiteSpace(err) ? "Failed to switch power plan." : err.Trim());
    }

    public BatteryHealthReport GetBatteryHealth()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new BatteryHealthReport(false, null, null, null, null, null, null, null, "Windows only.");
        }

        string? name = null;
        string? chemistry = null;
        int? chargePct = null;
        string statusText = "No battery detected";
        var hasBattery = false;

        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\cimv2", "SELECT Name, Chemistry, EstimatedChargeRemaining, BatteryStatus FROM Win32_Battery");
            foreach (ManagementObject obj in searcher.Get())
            {
                hasBattery = true;
                name = obj["Name"]?.ToString();
                chargePct = TryToInt(obj["EstimatedChargeRemaining"]);
                chemistry = MapBatteryChemistry(TryToInt(obj["Chemistry"]));
                statusText = MapBatteryStatus(TryToInt(obj["BatteryStatus"]));
                break;
            }
        }
        catch
        {
            // WMI Win32_Battery unavailable.
        }

        if (!hasBattery)
        {
            return new BatteryHealthReport(false, null, null, null, null, null, null, null, "No internal battery detected (Desktop or AC-only).");
        }

        int? designCap = QueryWmiBatteryUInt32(@"root\wmi", "SELECT DesignedCapacity FROM BatteryStaticData", "DesignedCapacity");
        int? fullCap = QueryWmiBatteryUInt32(@"root\wmi", "SELECT FullChargedCapacity FROM BatteryFullChargedCapacity", "FullChargedCapacity");
        int? cycles = QueryWmiBatteryUInt32(@"root\wmi", "SELECT CycleCount FROM BatteryCycleCount", "CycleCount");

        var health = CalculateBatteryHealthPercent(designCap, fullCap);
        return new BatteryHealthReport(
            HasBattery: true,
            DeviceName: name,
            Chemistry: chemistry,
            EstimatedChargeRemainingPercent: chargePct,
            DesignCapacityMWh: designCap,
            FullChargeCapacityMWh: fullCap,
            HealthPercent: health,
            CycleCount: cycles,
            BatteryStatusText: statusText);
    }

    public HibernationInfo GetHibernationInfo()
    {
        var sysDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        var hiberPath = Path.Combine(sysDrive, "hiberfil.sys");
        var exists = File.Exists(hiberPath);
        long size = 0;

        if (exists)
        {
            try
            {
                size = new FileInfo(hiberPath).Length;
            }
            catch
            {
                // Protected system file may still allow FileInfo.Length, otherwise 0.
            }
        }

        var (ok, output, _) = RunSystemTool("powercfg.exe", "/a", 3000);
        var isEnabled = exists || (ok && output.Contains("Hibernate", StringComparison.OrdinalIgnoreCase) &&
                                   !output.Contains("Hibernation has not been enabled", StringComparison.OrdinalIgnoreCase));

        var hiberType = isEnabled
            ? (size > 0 ? $"Enabled ({size / (1024 * 1024)} MB)" : "Enabled")
            : "Disabled";

        return new HibernationInfo(isEnabled, hiberPath, exists, size, hiberType);
    }

    public PowerOperationResult SetHibernationEnabled(bool enabled)
    {
        var arg = enabled ? "/hibernate on" : "/hibernate off";
        var (ok, _, err) = RunSystemTool("powercfg.exe", arg, 4000);
        return ok
            ? new PowerOperationResult(true, enabled ? "Hibernation enabled." : "Hibernation disabled and hiberfil.sys released.")
            : new PowerOperationResult(false, string.IsNullOrWhiteSpace(err) ? "Administrator privileges are required to toggle hibernation." : err.Trim());
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopWatcher();
    }

    private static Guid GetPresetGuid(PowerPlanPreset preset) => preset switch
    {
        PowerPlanPreset.Balanced => PerformanceOptimizer.BalancedPlanGuid,
        PowerPlanPreset.HighPerformance => PerformanceOptimizer.HighPerformancePlanGuid,
        PowerPlanPreset.UltimatePerformance => PerformanceOptimizer.UltimatePerformancePlanGuid,
        _ => PerformanceOptimizer.BalancedPlanGuid
    };

    private static List<(int Pid, string ProcessName)> CaptureRunningProcessSnapshot()
    {
        var result = new List<(int, string)>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                result.Add((proc.Id, proc.ProcessName));
            }
            catch
            {
                // Ignore exited processes.
            }
            finally
            {
                proc.Dispose();
            }
        }
        return result;
    }

    private static bool TryApplyProcessRule(int pid, ProcessRule rule)
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            using var proc = Process.GetProcessById(pid);
            proc.PriorityClass = rule.Priority;

            if (TryValidateAffinityMask(rule.AffinityMask, Environment.ProcessorCount, out var mask))
                proc.ProcessorAffinity = mask;

            if (rule.ApplyEcoQos)
                TrySetEcoQos(pid, enabled: true);

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TrySetEcoQos(int pid, bool enabled)
    {
        if (!OperatingSystem.IsWindows())
            return false;

        var handle = OpenProcess(ProcessSetInformation, false, (uint)pid);
        if (handle == IntPtr.Zero)
            return false;

        try
        {
            var state = new ProcessPowerThrottlingState
            {
                Version = 1,
                ControlMask = ProcessPowerThrottlingExecutionSpeed,
                StateMask = enabled ? ProcessPowerThrottlingExecutionSpeed : 0u
            };
            return SetProcessInformation(
                handle,
                ProcessPowerThrottlingClass,
                ref state,
                (uint)Marshal.SizeOf<ProcessPowerThrottlingState>());
        }
        catch
        {
            return false;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static int? QueryWmiBatteryUInt32(string scope, string query, string propertyName)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(scope, query);
            foreach (ManagementObject obj in searcher.Get())
            {
                var val = TryToInt(obj[propertyName]);
                if (val is not null)
                    return val;
            }
        }
        catch
        {
            // Requires elevation or unsupported ACPI battery driver on some systems.
        }
        return null;
    }

    private static int? TryToInt(object? value)
    {
        if (value is null) return null;
        try
        {
            return Convert.ToInt32(value, CultureInfo.InvariantCulture);
        }
        catch
        {
            return null;
        }
    }

    private static string MapBatteryChemistry(int? code) => code switch
    {
        3 => "Lead Acid",
        4 => "Nickel Cadmium",
        5 => "Nickel Metal Hydride",
        6 => "Lithium-ion",
        7 => "Zinc Air",
        8 => "Lithium Polymer",
        _ => "Unknown"
    };

    private static string MapBatteryStatus(int? code) => code switch
    {
        1 => "Discharging",
        2 => "AC Connected",
        3 => "Fully Charged",
        4 => "Low",
        5 => "Critical",
        6 => "Charging",
        7 => "Charging (High)",
        8 => "Charging (Low)",
        9 => "Charging (Critical)",
        _ => "Unknown"
    };

    private static (bool Success, string StdOut, string StdErr) RunSystemTool(string exeName, string args, int timeoutMs)
    {
        var exePath = Path.Combine(Environment.SystemDirectory, exeName);
        if (!File.Exists(exePath))
            return (false, string.Empty, $"{exeName} not found.");

        try
        {
            var psi = new ProcessStartInfo(exePath, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, string.Empty, "Failed to start system utility.");

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return (false, string.Empty, "Timed out.");
            }
            return (proc.ExitCode == 0, stdout, stderr);
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            return (false, string.Empty, ex.Message);
        }
    }

    private const uint ProcessSetInformation = 0x0200;
    private const int ProcessPowerThrottlingClass = 4;
    private const uint ProcessPowerThrottlingExecutionSpeed = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessPowerThrottlingState
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessInformation(IntPtr hProcess, int processInformationClass, ref ProcessPowerThrottlingState processInformation, uint processInformationSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\(([^)]+)\)(\s*\*?)", RegexOptions.CultureInvariant)]
    private static partial Regex PowerSchemeLineRegex();

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", RegexOptions.CultureInvariant)]
    private static partial Regex GuidOnlyRegex();
}
