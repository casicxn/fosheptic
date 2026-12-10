using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record CacheCategoryPreview(string Id, string Label, string Description, string Path, long Bytes, int FileCount, bool Exists);
internal sealed record CacheCleanResult(long FreedBytes, int DeletedFiles, int SkippedLockedFiles, IReadOnlyList<string> CleanedCategories);
internal sealed record PowerPlanInfo(Guid Guid, string Name, bool IsActive);
internal sealed record PerfBackupState(DateTimeOffset SavedAt, string? PreviousPowerPlanGuid, int? PreviousAutoGameMode, int? PreviousHwSchMode)
{
    public PrivacyBackupState? PrivacyBackup { get; init; }
}
internal sealed record RamTrimResult(int ProcessesTrimmed, long FreedWorkingSetBytes);
internal sealed record PerfOperationOutcome(bool Success, string Message);
internal sealed record PerfActionInfo(string Id, string Title, string WhatItChanges, string Effect, bool SupportsRevert);
internal sealed record PerfStatusSnapshot(
    IReadOnlyList<CacheCategoryPreview> Caches,
    IReadOnlyList<PowerPlanInfo> PowerPlans,
    bool? GameModeEnabled,
    bool? HagsEnabled,
    bool HasBackup,
    PerfBackupState? Backup,
    IReadOnlyList<PerfActionInfo> ActionInfos);

internal sealed partial class PerformanceOptimizer
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    internal static readonly Guid BalancedPlanGuid = new("381b4222-f694-41f0-9685-ff5bb260df2e");
    internal static readonly Guid HighPerformancePlanGuid = new("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c");
    internal static readonly Guid UltimatePerformancePlanGuid = new("e9a42b02-d5df-448d-aa00-03f14749eb61");

    private const string GameBarSubKey = @"Software\Microsoft\GameBar";
    private const string GameBarValue = "AutoGameModeEnabled";
    private const string HagsSubKey = @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
    private const string HagsValue = "HwSchMode";

    private readonly IReadOnlyList<(string Id, string Label, string Description, string Path)>? _cacheTargetsOverride;

    internal string BackupPath { get; }

    internal PerformanceOptimizer(
        string? backupPath = null,
        IReadOnlyList<(string Id, string Label, string Path)>? cacheTargetsOverride = null)
    {
        BackupPath = string.IsNullOrWhiteSpace(backupPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "backups", "perf-backup.json")
            : backupPath;
        _cacheTargetsOverride = cacheTargetsOverride?.Select(x => (x.Id, x.Label, "Custom cache target directory.", x.Path)).ToList();
    }

    internal static IReadOnlyList<PerfActionInfo> GetActionDescriptions() =>
    [
        new("caches", "Windows & GPU Shader Cache Cleaner",
            "Deletes stale unlocked files inside User Temp, Windows Temp, DirectX, NVIDIA, AMD, Intel shader caches, and user CrashDumps.",
            "Reclaims disk space and clears outdated shader caches without touching personal documents or system binaries.", false),
        new("power-plan", "Windows Power Plan (Balanced / High / Ultimate)",
            "Changes the active Windows power scheme via powercfg.exe (/setactive or -duplicatescheme for Ultimate Performance).",
            "High and Ultimate Performance prioritize sustained CPU clock boost and responsiveness over power saving.", true),
        new("game-mode", "Windows Game Mode",
            "Updates HKCU\\Software\\Microsoft\\GameBar\\AutoGameModeEnabled (1 = On, 0 = Off).",
            "Reduces background Windows Update restarts and prioritizes active full-screen workload scheduling.", true),
        new("hags", "Hardware-Accelerated GPU Scheduling (HAGS)",
            "Updates HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\HwSchMode (2 = On, 1 = Off). Admin rights & reboot required.",
            "Offloads GPU memory scheduling from the CPU scheduler to a dedicated GPU hardware processor on WDDM 2.7+ drivers.", true),
        new("ram-trim", "RAM Working-Set Trim",
            "Calls Win32 EmptyWorkingSet on unlocked user-session processes (critical OS processes and this app are excluded).",
            "Moves inactive pages out of process working sets to increase immediately available physical RAM.", false),
        new("dns-flush", "Flush Windows DNS Resolver Cache",
            "Executes System32\\ipconfig.exe /flushdns.",
            "Clears cached DNS entries so Windows resolves fresh DNS records on subsequent connections.", false),
        new("restore-backup", "1-Click Restore Previous Settings",
            "Restores the saved Power Plan GUID, Game Mode value, and HAGS value from perf-backup.json.",
            "Safely reverts registry and power scheme edits made through Performance Center back to their initial baseline.", true)
    ];

    internal IReadOnlyList<(string Id, string Label, string Description, string Path)> GetCacheTargets()
    {
        if (_cacheTargetsOverride is not null) return _cacheTargetsOverride;

        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";

        return
        [
            ("user-temp", "User Temporary Files (%TEMP%)",
                "Removes unlocked temporary installer and application files in your %TEMP% directory.",
                Path.GetTempPath().TrimEnd('\\', '/')),
            ("windows-temp", "Windows Temp",
                "Removes stale system-level temporary files in C:\\Windows\\Temp (requires elevation for some files).",
                Path.Combine(winDir, "Temp")),
            ("dx-shader-cache", "DirectX Shader Cache (D3DSCache)",
                "Removes compiled Direct3D shader caches; Windows rebuilds needed shaders automatically.",
                Path.Combine(localApp, "D3DSCache")),
            ("nvidia-dxcache", "NVIDIA DXCache",
                "Removes NVIDIA DirectX shader cache files stored under %LocalAppData%\\NVIDIA\\DXCache.",
                Path.Combine(localApp, "NVIDIA", "DXCache")),
            ("amd-dxcache", "AMD DxCache",
                "Removes AMD DirectX shader cache files stored under %LocalAppData%\\AMD\\DxCache.",
                Path.Combine(localApp, "AMD", "DxCache")),
            ("intel-shadercache", "Intel ShaderCache",
                "Removes Intel graphics shader cache files stored under %LocalAppData%\\Intel\\ShaderCache.",
                Path.Combine(localApp, "Intel", "ShaderCache")),
            ("crash-dumps", "User Crash Dumps",
                "Removes user-mode application crash .dmp files stored under %LocalAppData%\\CrashDumps.",
                Path.Combine(localApp, "CrashDumps"))
        ];
    }

    internal IReadOnlyList<CacheCategoryPreview> PreviewCaches()
    {
        var list = new List<CacheCategoryPreview>();
        foreach (var (id, label, desc, path) in GetCacheTargets())
        {
            if (IsProtectedSystemPath(path)) continue;
            if (!Directory.Exists(path))
            {
                list.Add(new(id, label, desc, path, 0, 0, false));
                continue;
            }
            var (bytes, count) = MeasureDirectory(path);
            list.Add(new(id, label, desc, path, bytes, count, true));
        }
        return list;
    }

    internal CacheCleanResult CleanCaches(
        IEnumerable<string>? categoryIds = null,
        bool protectGameShaderCaches = false,
        IReadOnlyList<string>? excludedEntries = null)
    {
        var selected = categoryIds is null
            ? null
            : new HashSet<string>(categoryIds, StringComparer.OrdinalIgnoreCase);

        long freedBytes = 0;
        var deletedFiles = 0;
        var skippedLocked = 0;
        var cleaned = new List<string>();

        foreach (var (id, label, _, path) in GetCacheTargets())
        {
            if (selected is not null && !selected.Contains(id)) continue;
            if (CacheExclusionPolicy.IsExcluded(id, label, null, path, protectGameShaderCaches, excludedEntries)) continue;
            if (IsProtectedSystemPath(path) || !Directory.Exists(path)) continue;

            var (catBytes, catDeleted, catSkipped) = CleanDirectoryContents(path, protectGameShaderCaches, excludedEntries);
            freedBytes += catBytes;
            deletedFiles += catDeleted;
            skippedLocked += catSkipped;
            cleaned.Add(id);
        }

        return new(freedBytes, deletedFiles, skippedLocked, cleaned);
    }

    internal static bool IsProtectedSystemPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;
        var norm = path.Trim().Replace('/', '\\').TrimEnd('\\');
        if (norm.Length <= 2) return true;
        return norm.Equals(@"C:\Windows", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Windows\System32", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Windows\SysWOW64", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Windows\WinSxS", StringComparison.OrdinalIgnoreCase);
    }

    internal static IReadOnlyList<PowerPlanInfo> ParsePowerCfgList(string output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        var list = new List<PowerPlanInfo>();
        foreach (var rawLine in output.Split('\n'))
        {
            var m = PowerPlanLineRegex().Match(rawLine);
            if (!m.Success) continue;
            if (!Guid.TryParse(m.Groups[1].Value, out var guid)) continue;
            var name = m.Groups[2].Value.Trim();
            var isActive = m.Groups[3].Value.Contains('*', StringComparison.Ordinal);
            list.Add(new(guid, name, isActive));
        }
        return list;
    }

    internal IReadOnlyList<PowerPlanInfo> GetPowerPlans()
    {
        var (ok, output, _) = RunSystemTool("powercfg.exe", "/list", 3000);
        return ok ? ParsePowerCfgList(output) : [];
    }

    internal PerfOperationOutcome SetPowerPlan(Guid targetGuid)
    {
        EnsureBackupSaved();
        var (ok, _, err) = RunSystemTool("powercfg.exe", $"/setactive {targetGuid:D}", 3000);
        return ok
            ? new(true, $"Active Windows power plan changed ({targetGuid:D}).")
            : new(false, string.IsNullOrWhiteSpace(err) ? "Failed to switch power plan." : err.Trim());
    }

    internal PerfOperationOutcome ActivatePresetPlan(string preset)
    {
        EnsureBackupSaved();
        var normalized = (preset ?? string.Empty).Trim().ToLowerInvariant();
        if (normalized == "balanced") return SetPowerPlan(BalancedPlanGuid);
        if (normalized == "high") return SetPowerPlan(HighPerformancePlanGuid);
        if (normalized == "ultimate")
        {
            var plans = GetPowerPlans();
            var existing = plans.FirstOrDefault(p =>
                p.Guid == UltimatePerformancePlanGuid ||
                p.Name.Contains("Ultimate", StringComparison.OrdinalIgnoreCase) ||
                p.Name.Contains("Nihai", StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
                return SetPowerPlan(existing.Guid);

            var (ok, output, err) = RunSystemTool("powercfg.exe", $"-duplicatescheme {UltimatePerformancePlanGuid:D}", 3000);
            if (!ok)
                return new(false, string.IsNullOrWhiteSpace(err) ? "Failed to create Ultimate Performance scheme." : err.Trim());
            var m = GuidOnlyRegex().Match(output);
            var createdGuid = m.Success && Guid.TryParse(m.Groups[1].Value, out var parsed) ? parsed : UltimatePerformancePlanGuid;
            return SetPowerPlan(createdGuid);
        }
        return new(false, "Unknown power plan preset.");
    }

    internal static bool? GetGameModeEnabled()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(GameBarSubKey);
            if (key?.GetValue(GameBarValue) is int val) return val != 0;
            return null;
        }
        catch { return null; }
    }

    internal PerfOperationOutcome SetGameMode(bool enabled)
    {
        if (!OperatingSystem.IsWindows()) return new(false, "Supported on Windows only.");
        EnsureBackupSaved();
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(GameBarSubKey);
            key.SetValue(GameBarValue, enabled ? 1 : 0, RegistryValueKind.DWord);
            return new(true, enabled ? "Windows Game Mode enabled." : "Windows Game Mode disabled.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return new(false, "Unable to update Game Mode: " + ex.Message);
        }
    }

    internal static bool? GetHagsEnabled()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(HagsSubKey);
            if (key?.GetValue(HagsValue) is int val) return val == 2;
            return null;
        }
        catch { return null; }
    }

    internal PerfOperationOutcome SetHags(bool enabled)
    {
        if (!OperatingSystem.IsWindows()) return new(false, "Supported on Windows only.");
        EnsureBackupSaved();
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(HagsSubKey, writable: true)
                            ?? Registry.LocalMachine.CreateSubKey(HagsSubKey);
            key.SetValue(HagsValue, enabled ? 2 : 1, RegistryValueKind.DWord);
            return new(true, enabled
                ? "Hardware-Accelerated GPU Scheduling (HAGS) enabled (reboot required)."
                : "Hardware-Accelerated GPU Scheduling (HAGS) disabled (reboot required).");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new(false, "Administrator privileges are required to modify HAGS.");
        }
    }

    internal static RamTrimResult TrimWorkingSets()
    {
        if (!OperatingSystem.IsWindows()) return new(0, 0);
        var trimmed = 0;
        long freed = 0;
        var currentPid = Environment.ProcessId;
        var currentSession = Process.GetCurrentProcess().SessionId;

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id <= 4 || proc.Id == currentPid) continue;
                if (proc.SessionId != currentSession) continue;
                var name = proc.ProcessName;
                if (name.Equals("csrss", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("dwm", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("lsass", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("services", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("smss", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("wininit", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("winlogon", StringComparison.OrdinalIgnoreCase))
                    continue;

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
                finally { CloseHandle(handle); }
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
            finally { proc.Dispose(); }
        }
        return new(trimmed, freed);
    }

    internal static Task<PerfOperationOutcome> FlushDnsCacheAsync(CancellationToken token = default) =>
        Task.Run(() =>
        {
            if (!OperatingSystem.IsWindows()) return new PerfOperationOutcome(false, "Supported on Windows only.");
            var (ok, stdout, stderr) = RunSystemTool("ipconfig.exe", "/flushdns", 3000, token);
            if (ok)
                return new PerfOperationOutcome(true, "Windows DNS resolver cache flushed successfully.");
            var detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
            return new PerfOperationOutcome(false, string.IsNullOrWhiteSpace(detail) ? "Failed to flush DNS cache." : detail.Trim());
        }, token);

    internal PerfBackupState? ReadBackup()
    {
        try
        {
            if (!File.Exists(BackupPath)) return null;
            using var stream = File.OpenRead(BackupPath);
            return JsonSerializer.Deserialize<PerfBackupState>(stream, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    internal PerfBackupState CaptureAndSaveBackup(bool overwrite = false)
    {
        if (!overwrite)
        {
            var existing = ReadBackup();
            if (existing is not null) return existing;
        }

        string? activePlan = null;
        var active = GetPowerPlans().FirstOrDefault(p => p.IsActive);
        if (active is not null) activePlan = active.Guid.ToString("D");

        int? gameMode = null;
        int? hags = null;
        if (OperatingSystem.IsWindows())
        {
            try { using var k = Registry.CurrentUser.OpenSubKey(GameBarSubKey); if (k?.GetValue(GameBarValue) is int gm) gameMode = gm; } catch { }
            try { using var k = Registry.LocalMachine.OpenSubKey(HagsSubKey); if (k?.GetValue(HagsValue) is int hg) hags = hg; } catch { }
        }

        var privacy = PrivacyAndHostsManager.CaptureCurrentPrivacyState();
        var state = new PerfBackupState(DateTimeOffset.UtcNow, activePlan, gameMode, hags)
        {
            PrivacyBackup = privacy
        };
        WriteBackup(state);
        return state;
    }

    internal void WriteBackup(PerfBackupState state)
    {
        var dir = Path.GetDirectoryName(BackupPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = BackupPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, JsonOptions);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, BackupPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
        }
    }

    internal PerfOperationOutcome RestoreBackup()
    {
        var backup = ReadBackup();
        if (backup is null) return new(false, "No saved performance baseline backup found.");

        var notes = new List<string>();
        var okAll = true;

        if (!string.IsNullOrWhiteSpace(backup.PreviousPowerPlanGuid) && Guid.TryParse(backup.PreviousPowerPlanGuid, out var guid))
        {
            var (ok, _, _) = RunSystemTool("powercfg.exe", $"/setactive {guid:D}", 3000);
            if (!ok) okAll = false;
            else notes.Add("Power Plan");
        }

        if (OperatingSystem.IsWindows())
        {
            if (backup.PreviousAutoGameMode is int gm)
            {
                try
                {
                    using var k = Registry.CurrentUser.CreateSubKey(GameBarSubKey);
                    k.SetValue(GameBarValue, gm, RegistryValueKind.DWord);
                    notes.Add("Game Mode");
                }
                catch { okAll = false; }
            }
            if (backup.PreviousHwSchMode is int hg)
            {
                try
                {
                    using var k = Registry.LocalMachine.OpenSubKey(HagsSubKey, writable: true);
                    k?.SetValue(HagsValue, hg, RegistryValueKind.DWord);
                    notes.Add("HAGS");
                }
                catch { okAll = false; }
            }
            if (backup.PrivacyBackup is not null)
            {
                var (privOk, privNotes) = PrivacyAndHostsManager.RestorePrivacyState(backup.PrivacyBackup);
                if (!privOk) okAll = false;
                notes.AddRange(privNotes);
            }
        }

        return new(okAll, notes.Count > 0
            ? $"Previous baseline restored ({string.Join(", ", notes)})."
            : "Could not restore previous settings.");
    }

    internal PerfStatusSnapshot GetStatus()
    {
        var backup = ReadBackup();
        return new(
            PreviewCaches(),
            GetPowerPlans(),
            GetGameModeEnabled(),
            GetHagsEnabled(),
            backup is not null,
            backup,
            GetActionDescriptions());
    }

    private void EnsureBackupSaved()
    {
        if (!File.Exists(BackupPath))
            CaptureAndSaveBackup(overwrite: false);
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return true;
        }
    }

    private static (long Bytes, int Count) MeasureDirectory(string dir)
    {
        if (IsReparsePoint(dir)) return (0, 0);
        long total = 0;
        var count = 0;
        var opts = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir, "*", opts))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    total += fi.Length;
                    count++;
                }
                catch { }
            }
        }
        catch { }
        return (total, count);
    }

    private static (long Freed, int Deleted, int Skipped) CleanDirectoryContents(
        string dir,
        bool protectGameShaderCaches = false,
        IReadOnlyList<string>? excludedEntries = null)
    {
        if (IsReparsePoint(dir)) return (0, 0, 0);
        long freed = 0;
        var deleted = 0;
        var skipped = 0;
        var opts = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir, "*", opts))
            {
                try
                {
                    if (CacheExclusionPolicy.ShouldSkipPath(file, protectGameShaderCaches, excludedEntries))
                    {
                        skipped++;
                        continue;
                    }
                    var fi = new FileInfo(file);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        skipped++;
                        continue;
                    }
                    var len = fi.Length;
                    fi.IsReadOnly = false;
                    fi.Delete();
                    freed += len;
                    deleted++;
                }
                catch
                {
                    skipped++;
                }
            }
            foreach (var sub in Directory.EnumerateDirectories(dir, "*", opts).OrderByDescending(d => d.Length))
            {
                try
                {
                    if (CacheExclusionPolicy.ShouldSkipPath(sub, protectGameShaderCaches, excludedEntries))
                        continue;
                    var di = new DirectoryInfo(sub);
                    if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    Directory.Delete(sub, false);
                }
                catch { }
            }
        }
        catch { }
        return (freed, deleted, skipped);
    }

    private static (bool Success, string StdOut, string StdErr) RunSystemTool(string exeName, string args, int timeoutMs, CancellationToken token = default)
    {
        var exePath = Path.Combine(Environment.SystemDirectory, exeName);
        if (!File.Exists(exePath)) return (false, "", $"{exeName} not found.");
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
            if (proc is null) return (false, "", "Failed to start system utility.");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(token);
            var stderrTask = proc.StandardError.ReadToEndAsync(token);
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return (false, "", "Timed out.");
            }
            return (proc.ExitCode == 0, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or OperationCanceledException)
        {
            return (false, "", ex.Message);
        }
    }

    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessSetQuota = 0x0100;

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

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\(([^)]+)\)(\s*\*?)", RegexOptions.CultureInvariant)]
    private static partial Regex PowerPlanLineRegex();

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", RegexOptions.CultureInvariant)]
    private static partial Regex GuidOnlyRegex();
}
