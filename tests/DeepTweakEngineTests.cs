using System.Reflection;
using System.Runtime.InteropServices;
using Fosheptic.Scanner.SystemTools;
using Microsoft.Win32;

namespace Fosheptic.Tests;

public sealed class DeepTweakEngineTests
{
    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void Catalog_covers_all_categories_and_excludes_dangerous_services_and_myths()
    {
        var catalog = DeepTweakEngine.GetCatalog();
        Assert.Equal(19, catalog.Count);
        Assert.Equal(catalog.Count, catalog.Select(c => c.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());

        // Every category must be represented
        foreach (var cat in Enum.GetValues<DeepTweakCategory>())
            Assert.Contains(catalog, c => c.Category == cat);

        // Bilingual EN/TR copy required
        Assert.All(catalog, d =>
        {
            Assert.False(string.IsNullOrWhiteSpace(d.TitleEn));
            Assert.False(string.IsNullOrWhiteSpace(d.TitleTr));
            Assert.False(string.IsNullOrWhiteSpace(d.NoteEn));
            Assert.False(string.IsNullOrWhiteSpace(d.NoteTr));
            Assert.Contains(d.RiskLevel, new[] { "Safe", "Recommended", "Optional" });
        });

        // Preset distribution checks
        var safeCount = catalog.Count(d => d.InSafePreset);
        var gamingCount = catalog.Count(d => d.InGamingPreset);
        Assert.True(safeCount >= 9);
        Assert.True(gamingCount > safeCount);
        Assert.All(catalog.Where(d => d.InSafePreset), d => Assert.True(d.InGamingPreset));
        Assert.All(catalog.Where(d => d.RiskLevel == "Optional"), d =>
        {
            Assert.False(d.InSafePreset);
            Assert.False(d.InGamingPreset);
        });

        // Protected OS/security services must NEVER appear in TelemetrySlimServices
        foreach (var (svc, _) in DeepTweakEngine.TelemetrySlimServices)
            Assert.DoesNotContain(svc, DeepTweakEngine.ProtectedServices);

        string[] forbiddenIdsOrTerms = ["defender", "bcdedit", "hpet", "pagefile", "wuauserv", "cryptsvc", "clearpagefile"];
        foreach (var d in catalog)
        {
            foreach (var bad in forbiddenIdsOrTerms)
            {
                Assert.DoesNotContain(bad, d.Id, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(bad, d.TitleEn, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void DeepTweakEngine_enforces_16gb_ram_guard_and_restores_exact_backups_in_isolated_env()
    {
        var tempRoot = CreateTempDir("FoshepticDeepTweakTest");
        try
        {
            var backupPath = Path.Combine(tempRoot, "deep-tweaks-backup.json");
            var env = new FakeDeepTweakEnvironment
            {
                TotalPhysicalMemoryBytes = 8UL * 1024UL * 1024UL * 1024UL // 8 GB (< 16 GB)
            };

            // Seed initial registry & command values
            env.Seed(true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 2, RegistryValueKind.DWord);
            env.Seed(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", 10, RegistryValueKind.DWord);
            env.Seed(false, @"Control Panel\Mouse", "MouseSpeed", "1", RegistryValueKind.String);
            env.Seed(false, @"Control Panel\Mouse", "MouseThreshold1", "6", RegistryValueKind.String);
            env.Seed(false, @"Control Panel\Mouse", "MouseThreshold2", "10", RegistryValueKind.String);
            env.Seed(true, @"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", 2, RegistryValueKind.DWord);
            env.Seed(true, @"SYSTEM\CurrentControlSet\Services\SysMain", "Start", 2, RegistryValueKind.DWord);
            env.ActiveNics.Add(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{11111111-2222-3333-4444-555555555555}");

            var engine = new DeepTweakEngine(backupPath, env);
            Assert.False(engine.HasBackup());

            // 1. 16 GB RAM guard blocks mem-disable-paging-exec on 8 GB host
            var blocked = engine.ApplyTweak("mem-disable-paging-exec");
            Assert.False(blocked.Success);
            Assert.Contains("16 GB", blocked.Summary, StringComparison.Ordinal);

            // 2. Apply gaming preset on 8 GB host: all gaming tweaks except mem-disable-paging-exec apply
            var gamingRes = engine.ApplyPreset("gaming");
            Assert.True(gamingRes.Success);
            Assert.Equal(15, gamingRes.AppliedCount);
            Assert.Equal(1, gamingRes.SkippedCount);
            Assert.True(engine.HasBackup());
            Assert.True(File.Exists(backupPath));

            // Verify applied states
            var states = engine.ReadAllStates();
            Assert.True(states.Single(s => s.Definition.Id == "cpu-priority-sep").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "cpu-core-parking").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "net-throttling-off").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "net-nagle-off").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "storage-ntfs-lastaccess").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "input-usb-suspend-off").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "input-raw-mouse").IsApplied);
            Assert.True(states.Single(s => s.Definition.Id == "svc-telemetry-slim").IsApplied);
            Assert.Equal((0, 0, 0), env.LastLiveMouse);

            // Reload engine from disk backup and RestoreAllBackups
            var reloadedEngine = new DeepTweakEngine(backupPath, env);
            Assert.True(reloadedEngine.HasBackup());
            var restoreRes = reloadedEngine.RestoreAllBackups();
            Assert.True(restoreRes.Success);
            Assert.False(reloadedEngine.HasBackup());

            // Original seeded values restored & previously absent values deleted
            Assert.Equal(2, env.ReadRegistry(true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation").Value);
            Assert.Equal(10, env.ReadRegistry(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex").Value);
            Assert.Equal("1", env.ReadRegistry(false, @"Control Panel\Mouse", "MouseSpeed").Value);
            Assert.Equal((6, 10, 1), env.LastLiveMouse);
            Assert.Equal(2, env.ReadRegistry(true, @"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start").Value);
            Assert.False(env.ReadRegistry(true, @"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff").Exists);
            Assert.False(env.ReadRegistry(true, env.ActiveNics[0], "TCPNoDelay").Exists);

            // 3. On 32 GB host, mem-disable-paging-exec succeeds and reverts cleanly
            env.TotalPhysicalMemoryBytes = 32UL * 1024UL * 1024UL * 1024UL;
            var memRes = reloadedEngine.ApplyTweak("mem-disable-paging-exec");
            Assert.True(memRes.Success);
            Assert.Equal(1, env.ReadRegistry(true, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive").Value);
            Assert.True(reloadedEngine.RevertTweak("mem-disable-paging-exec").Success);
            Assert.False(env.ReadRegistry(true, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive").Exists);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void DeepTweakEngine_pinvokes_restrict_search_to_system32()
    {
        var pinvokeMethods = new[] { typeof(DeepTweakEngine), typeof(WindowsDeepTweakEnvironment) }
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
            .Where(m => (m.Attributes & MethodAttributes.PinvokeImpl) != 0)
            .ToList();

        Assert.NotEmpty(pinvokeMethods);
        foreach (var m in pinvokeMethods)
        {
            var attr = m.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
            Assert.NotNull(attr);
            Assert.Equal(DllImportSearchPath.System32, attr!.Paths);
        }
    }

    [Fact]
    public void Live_windows_powrprof_and_state_reads_are_locale_independent_and_never_unavailable()
    {
        if (!OperatingSystem.IsWindows()) return;

        var coreParking = WindowsDeepTweakEnvironment.Instance.ReadPowerAcIndex(
            new Guid("54533251-82be-4824-96c1-47b60b740d00"),
            new Guid("0cc5b647-c1df-4637-891a-dec35c318583"));
        var usbSuspend = WindowsDeepTweakEnvironment.Instance.ReadPowerAcIndex(
            new Guid("2a737441-1930-4402-8d77-b2bebba308a3"),
            new Guid("48e6b7a6-50f5-4782-a5d4-53bb8f07e226"));

        Assert.NotNull(coreParking);
        Assert.NotNull(usbSuspend);

        var engine = new DeepTweakEngine(Path.Combine(Path.GetTempPath(), $"unused-{Guid.NewGuid():N}.json"));
        var states = engine.ReadAllStates();
        Assert.Equal(19, states.Count);
        Assert.All(states, s =>
        {
            Assert.False(string.IsNullOrWhiteSpace(s.CurrentDetail));
            Assert.DoesNotContain("Unavailable", s.CurrentDetail, StringComparison.OrdinalIgnoreCase);
        });
    }

    private sealed class FakeDeepTweakEnvironment : IDeepTweakEnvironment
    {
        private readonly Dictionary<(bool Lm, string Key, string Name), (object Val, RegistryValueKind Kind)> _reg = new();
        private readonly Dictionary<string, int> _powerAc = new(StringComparer.OrdinalIgnoreCase)
        {
            ["54533251-82be-4824-96c1-47b60b740d00|0cc5b647-c1df-4637-891a-dec35c318583"] = 10,
            ["2a737441-1930-4402-8d77-b2bebba308a3|48e6b7a6-50f5-4782-a5d4-53bb8f07e226"] = 1
        };

        public ulong TotalPhysicalMemoryBytes { get; set; } = 32UL * 1024UL * 1024UL * 1024UL;
        public List<string> ActiveNics { get; } = [];
        public (int T1, int T2, int Speed)? LastLiveMouse { get; private set; }

        public void Seed(bool lm, string subKey, string valName, object val, RegistryValueKind kind) =>
            _reg[(lm, subKey.ToUpperInvariant(), valName.ToUpperInvariant())] = (val, kind);

        public (bool Exists, object? Value, RegistryValueKind Kind) ReadRegistry(bool localMachine, string subKey, string valueName) =>
            _reg.TryGetValue((localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant()), out var entry)
                ? (true, entry.Val, entry.Kind)
                : (false, null, RegistryValueKind.Unknown);

        public bool TryWriteRegistry(bool localMachine, string subKey, string valueName, object value, RegistryValueKind kind, out string? error)
        {
            error = null;
            _reg[(localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant())] = (value, kind);
            return true;
        }

        public bool TryDeleteRegistryValue(bool localMachine, string subKey, string valueName, out string? error)
        {
            error = null;
            _reg.Remove((localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant()));
            return true;
        }

        public IReadOnlyList<string> GetActiveTcpIpInterfaceSubKeys() => ActiveNics;

        public int? ReadPowerAcIndex(Guid subgroupGuid, Guid settingGuid)
        {
            var key = $"{subgroupGuid:D}|{settingGuid:D}";
            return _powerAc.TryGetValue(key, out var val) ? val : null;
        }

        public (bool Success, string Detail) WritePowerAcIndex(Guid subgroupGuid, Guid settingGuid, int value)
        {
            var key = $"{subgroupGuid:D}|{settingGuid:D}";
            _powerAc[key] = value;
            return (true, $"AC index set to {value}");
        }

        public (bool Success, string StdOut, string StdErr) RunSystemExe(string exeName, IReadOnlyList<string> args, int timeoutMs = 6000)
        {
            if (exeName.Equals("powercfg.exe", StringComparison.OrdinalIgnoreCase) && args.Count >= 4 && args[0] == "-query")
            {
                var key = $"{args[2]}|{args[3]}";
                var val = _powerAc.TryGetValue(key, out var v) ? v : 0;
                return (true, $"Current AC Power Setting Index: 0x{val:x8}", string.Empty);
            }
            if (exeName.Equals("powercfg.exe", StringComparison.OrdinalIgnoreCase) && args.Count >= 5 && args[0] == "-setacvalueindex")
            {
                var key = $"{args[2]}|{args[3]}";
                if (int.TryParse(args[4], out var v))
                    _powerAc[key] = v;
                return (true, string.Empty, string.Empty);
            }
            if (exeName.Equals("powercfg.exe", StringComparison.OrdinalIgnoreCase) && args.Count >= 2 && args[0] == "-setactive")
                return (true, string.Empty, string.Empty);
            if (exeName.Equals("powercfg.exe", StringComparison.OrdinalIgnoreCase) && args.Count >= 2 && args[0] == "-h")
            {
                Seed(true, @"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled", args[1] == "on" ? 1 : 0, RegistryValueKind.DWord);
                return (true, string.Empty, string.Empty);
            }
            if (exeName.Equals("fsutil.exe", StringComparison.OrdinalIgnoreCase) && args.Count >= 4 && args[2] == "disablelastaccess")
            {
                if (int.TryParse(args[3], out var m))
                    Seed(true, @"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisableLastAccessUpdate", m, RegistryValueKind.DWord);
                return (true, string.Empty, string.Empty);
            }
            return (false, string.Empty, "Unexpected command");
        }

        public bool ApplyMouseAccelerationLive(int threshold1, int threshold2, int speed)
        {
            LastLiveMouse = (threshold1, threshold2, speed);
            return true;
        }
    }
}
