using System.Diagnostics;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class SystemToolsTests
{
    [Fact]
    public void PerformanceOptimizer_protects_windows_system_paths_and_cleans_isolated_caches()
    {
        Assert.True(PerformanceOptimizer.IsProtectedSystemPath(@"C:\Windows"));
        Assert.True(PerformanceOptimizer.IsProtectedSystemPath(@"C:\Windows\System32"));
        Assert.True(PerformanceOptimizer.IsProtectedSystemPath(@"C:\Windows\SysWOW64"));
        Assert.True(PerformanceOptimizer.IsProtectedSystemPath(@"C:\Windows\WinSxS"));
        Assert.False(PerformanceOptimizer.IsProtectedSystemPath(@"C:\Users\demo\AppData\Local\Temp"));
        Assert.False(PerformanceOptimizer.IsProtectedSystemPath(@"C:\Users\demo\AppData\Local\D3DSCache"));

        var descriptions = PerformanceOptimizer.GetActionDescriptions();
        Assert.NotEmpty(descriptions);
        Assert.All(descriptions, d =>
        {
            Assert.False(string.IsNullOrWhiteSpace(d.Title));
            Assert.False(string.IsNullOrWhiteSpace(d.WhatItChanges));
            Assert.False(string.IsNullOrWhiteSpace(d.Effect));
        });

        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticPerfTest-" + Guid.NewGuid().ToString("N"));
        try
        {
            var safeCacheDir = Path.Combine(tempRoot, "cache");
            var protectedDir = Path.Combine(tempRoot, "Windows", "System32");
            var backupPath = Path.Combine(tempRoot, "backups", "perf-backup.json");
            Directory.CreateDirectory(safeCacheDir);
            Directory.CreateDirectory(protectedDir);

            File.WriteAllBytes(Path.Combine(safeCacheDir, "temp1.dat"), new byte[1024]);
            File.WriteAllBytes(Path.Combine(protectedDir, "protected.bin"), new byte[2048]);

            var opt = new PerformanceOptimizer(
                backupPath: backupPath,
                cacheTargetsOverride:
                [
                    ("test-cache", "Test Cache", safeCacheDir),
                    ("protected-sys", "Protected System", protectedDir)
                ]);

            var preview = opt.PreviewCaches();
            // Protected system path is excluded even from preview
            Assert.Single(preview);
            Assert.Equal("test-cache", preview[0].Id);
            Assert.Equal(1024, preview[0].Bytes);
            Assert.Equal(1, preview[0].FileCount);

            var clean = opt.CleanCaches();
            Assert.True(clean.FreedBytes >= 1024);
            Assert.Equal(1, clean.DeletedFiles);
            Assert.Empty(Directory.GetFiles(safeCacheDir));
            Assert.True(File.Exists(Path.Combine(protectedDir, "protected.bin")));

            // Backup save/read round-trip in isolated path
            var savedBackup = opt.CaptureAndSaveBackup(overwrite: true);
            Assert.True(File.Exists(backupPath));
            var loadedBackup = opt.ReadBackup();
            Assert.NotNull(loadedBackup);
            Assert.Equal(savedBackup.PreviousPowerPlanGuid, loadedBackup!.PreviousPowerPlanGuid);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void PerformanceOptimizer_parses_powercfg_list_output()
    {
        const string sample = """
            Existing Power Schemes (* Active)
            -----------------------------------
            Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)
            Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance) *
            Power Scheme GUID: e9a42b02-d5df-448d-aa00-03f14749eb61  (Ultimate Performance)
            """;

        var plans = PerformanceOptimizer.ParsePowerCfgList(sample);
        Assert.Equal(3, plans.Count);
        Assert.False(plans[0].IsActive);
        Assert.Equal("Balanced", plans[0].Name);
        Assert.True(plans[1].IsActive);
        Assert.Equal(Guid.Parse("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"), plans[1].Guid);
        Assert.Equal("High performance", plans[1].Name);
    }

    [Fact]
    public void StartupManager_parses_approved_bytes_extracts_paths_and_lists_entries()
    {
        Assert.True(StartupManager.ParseStartupApprovedEnabled(null));
        Assert.True(StartupManager.ParseStartupApprovedEnabled(StartupManager.BuildStartupApprovedBytes(true)));
        Assert.False(StartupManager.ParseStartupApprovedEnabled(StartupManager.BuildStartupApprovedBytes(false)));

        Assert.Equal(@"C:\Program Files\App\tool.exe",
            StartupManager.ExtractExecutablePath("\"C:\\Program Files\\App\\tool.exe\" --minimized"));
        Assert.Equal(@"C:\Tools\helper.exe",
            StartupManager.ExtractExecutablePath(@"C:\Tools\helper.exe /tray"));

        if (OperatingSystem.IsWindows())
        {
            var entries = StartupManager.ListEntries();
            Assert.NotNull(entries);
        }
    }

    [Fact]
    public void SystemHealthMonitor_parses_and_clamps_temperatures_safely()
    {
        Assert.Equal(45.5, SystemHealthMonitor.ClampTemperatureCelsius(45.5));
        Assert.Null(SystemHealthMonitor.ClampTemperatureCelsius(null));
        Assert.Null(SystemHealthMonitor.ClampTemperatureCelsius(double.NaN));
        Assert.Null(SystemHealthMonitor.ClampTemperatureCelsius(5.0));
        Assert.Null(SystemHealthMonitor.ClampTemperatureCelsius(140.0));

        Assert.Equal(0.0, SystemHealthMonitor.ClampPercent(-5.0));
        Assert.Equal(100.0, SystemHealthMonitor.ClampPercent(137.4));
        Assert.Equal(19.4, SystemHealthMonitor.ClampPercent(19.36));
        Assert.Equal(4.39, SystemHealthMonitor.ComputeCpuFrequencyGhz(3400, 129.1));
        Assert.Null(SystemHealthMonitor.ComputeCpuFrequencyGhz(0, 100.0));

        // 3182 tenths of Kelvin = 318.2 K = 45.05 °C
        var acpi = SystemHealthMonitor.ParseAcpiKelvinTenths(3182);
        Assert.NotNull(acpi);
        Assert.InRange(acpi!.Value, 44.9, 45.2);
        Assert.Null(SystemHealthMonitor.ParseAcpiKelvinTenths(0));

        // 320 K = 46.85 °C
        var tz = SystemHealthMonitor.ParseThermalZoneKelvin(320);
        Assert.NotNull(tz);
        Assert.InRange(tz!.Value, 46.7, 47.0);
        Assert.Null(SystemHealthMonitor.ParseThermalZoneKelvin(-10));
    }

    [Fact]
    public async Task SystemHealthMonitor_captures_live_windows_telemetry_snapshot()
    {
        if (!OperatingSystem.IsWindows()) return;

        var snapshot = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);
        Assert.False(string.IsNullOrWhiteSpace(snapshot.MachineName));
        Assert.False(string.IsNullOrWhiteSpace(snapshot.OsVersion));
        Assert.True(snapshot.LogicalCores >= 1);
        Assert.InRange(snapshot.CpuUsagePercent, 0, 100);
        Assert.True(snapshot.RamTotalGb > 0);
        Assert.InRange(snapshot.RamUsedPercent, 0, 100);
        Assert.NotEmpty(snapshot.Disks);
        Assert.NotNull(snapshot.Security);
        Assert.NotNull(snapshot.CpuTempNote);
        Assert.NotNull(snapshot.GpuTempNote);
        if (snapshot.CpuTempC.HasValue) Assert.InRange(snapshot.CpuTempC.Value, 15, 115);
        if (snapshot.GpuTempC.HasValue) Assert.InRange(snapshot.GpuTempC.Value, 15, 115);
    }

    [Fact]
    public void CpuTemperatureSensor_prioritizes_package_and_tctl_sensors_and_probes_live_windows()
    {
        // Unit test sensor priority selection (CPU Package / Tctl/Tdie over individual cores)
        var intelSensors = new (string Name, float? Value)[]
        {
            ("CPU Core #1", 41.0f),
            ("CPU Core #2", 44.0f),
            ("CPU Package", 49.5f),
            ("Distance to TjMax", 50.5f)
        };
        Assert.Equal(49.5, CpuTemperatureSensor.SelectBestCpuTemperature(intelSensors));

        var amdSensors = new (string Name, float? Value)[]
        {
            ("Core #0", 39.0f),
            ("Core (Tctl/Tdie)", 53.2f)
        };
        Assert.Equal(53.2, CpuTemperatureSensor.SelectBestCpuTemperature(amdSensors));

        // Out-of-range / NaN values are filtered safely
        var invalidSensors = new (string Name, float? Value)[]
        {
            ("CPU Package", 0.0f),
            ("Core #1", float.NaN),
            ("Core #2", 250.0f)
        };
        Assert.Null(CpuTemperatureSensor.SelectBestCpuTemperature(invalidSensors));

        if (!OperatingSystem.IsWindows()) return;

        var live = CpuTemperatureSensor.ReadCpuAndGpu();
        Assert.False(string.IsNullOrWhiteSpace(live.Cpu.Note));
        Assert.False(string.IsNullOrWhiteSpace(live.Gpu.Note));
        if (live.Cpu.TempC.HasValue)
            Assert.InRange(live.Cpu.TempC.Value, 15, 115);
        if (live.Gpu.TempC.HasValue)
            Assert.InRange(live.Gpu.TempC.Value, 15, 115);
    }

    [Fact]
    public void CacheCleaners_and_OrphanScanner_skip_ntfs_junctions_without_deleting_target_contents()
    {
        if (!OperatingSystem.IsWindows()) return;

        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticJunctionTest-" + Guid.NewGuid().ToString("N"));
        var junctions = new List<string>();
        try
        {
            var protectedTarget = Path.Combine(tempRoot, "ProtectedTarget");
            Directory.CreateDirectory(protectedTarget);
            var secretFile = Path.Combine(protectedTarget, "do-not-delete.txt");
            File.WriteAllText(secretFile, new string('S', 4096));

            // 1. PerformanceOptimizer: regular file + nested junction + junction-as-root
            var perfCacheDir = Path.Combine(tempRoot, "PerfCache");
            Directory.CreateDirectory(perfCacheDir);
            var perfNormalFile = Path.Combine(perfCacheDir, "normal.tmp");
            File.WriteAllBytes(perfNormalFile, new byte[512]);

            var perfNestedJunction = Path.Combine(perfCacheDir, "NestedLink");
            var perfRootJunction = Path.Combine(tempRoot, "PerfRootJunction");
            Assert.True(TryCreateNtfsJunction(perfNestedJunction, protectedTarget));
            junctions.Add(perfNestedJunction);
            Assert.True(TryCreateNtfsJunction(perfRootJunction, protectedTarget));
            junctions.Add(perfRootJunction);

            var perfOpt = new PerformanceOptimizer(
                backupPath: Path.Combine(tempRoot, "perf-backup.json"),
                cacheTargetsOverride:
                [
                    ("perf-nested", "Perf Nested", perfCacheDir),
                    ("perf-root-link", "Perf Root Link", perfRootJunction)
                ]);

            var perfPreview = perfOpt.PreviewCaches();
            var nestedPreview = Assert.Single(perfPreview, p => p.Id == "perf-nested");
            Assert.Equal(512, nestedPreview.Bytes);
            Assert.Equal(1, nestedPreview.FileCount);
            var rootLinkPreview = Assert.Single(perfPreview, p => p.Id == "perf-root-link");
            Assert.Equal(0, rootLinkPreview.Bytes);
            Assert.Equal(0, rootLinkPreview.FileCount);

            var perfClean = perfOpt.CleanCaches();
            Assert.Equal(512, perfClean.FreedBytes);
            Assert.Equal(1, perfClean.DeletedFiles);
            Assert.False(File.Exists(perfNormalFile));
            Assert.True(File.Exists(secretFile));

            // 2. AppCacheCleaner: nested junction inside Cache + GPUCache as junction
            var appCacheDir = Path.Combine(tempRoot, "Chrome", "Default", "Cache");
            Directory.CreateDirectory(appCacheDir);
            var appNormalFile = Path.Combine(appCacheDir, "f_0001");
            File.WriteAllBytes(appNormalFile, new byte[256]);
            var appNestedJunction = Path.Combine(appCacheDir, "LinkToProtected");
            var appRootJunction = Path.Combine(tempRoot, "Chrome", "Default", "GPUCache");
            Assert.True(TryCreateNtfsJunction(appNestedJunction, protectedTarget));
            junctions.Add(appNestedJunction);
            Assert.True(TryCreateNtfsJunction(appRootJunction, protectedTarget));
            junctions.Add(appRootJunction);

            var appCleaner = new AppCacheCleaner(targetsOverride:
            [
                new AppCacheTargetSpec("app-cache", "TestApp", "Browser Cache", appCacheDir),
                new AppCacheTargetSpec("app-gpu-link", "TestApp", "Browser GPU Cache", appRootJunction)
            ]);

            var appPreview = appCleaner.PreviewCaches();
            var appNormalPreview = Assert.Single(appPreview, p => p.Id == "app-cache");
            Assert.Equal(256, appNormalPreview.SizeBytes);
            Assert.Equal(1, appNormalPreview.FileCount);
            var appGpuPreview = Assert.Single(appPreview, p => p.Id == "app-gpu-link");
            Assert.Equal(0, appGpuPreview.SizeBytes);

            var appClean = appCleaner.CleanTargets(["app-cache", "app-gpu-link"]);
            Assert.Equal(256, appClean.FreedBytes);
            Assert.Equal(1, appClean.DeletedFiles);
            Assert.False(File.Exists(appNormalFile));
            Assert.True(File.Exists(secretFile));

            // 3. OrphanedAppScanner: must not follow junction when measuring orphan folder size
            var orphanRoot = Path.Combine(tempRoot, "LocalAppMock");
            var orphanDir = Path.Combine(orphanRoot, "OrphanedApp");
            Directory.CreateDirectory(orphanDir);
            File.WriteAllBytes(Path.Combine(orphanDir, "leftover.dat"), new byte[128]);
            var orphanJunction = Path.Combine(orphanDir, "ProtectedLink");
            Assert.True(TryCreateNtfsJunction(orphanJunction, protectedTarget));
            junctions.Add(orphanJunction);

            var orphanScanner = new OrphanedAppScanner(
                rootsOverride: [("LocalAppData", orphanRoot)],
                installedTokensOverride: []);
            var orphans = orphanScanner.ScanOrphans();
            var orphan = Assert.Single(orphans);
            Assert.Equal(128, orphan.SizeBytes);

            // 4. PrivacyAndHostsManager: refuses saving HOSTS when backupDir or hosts dir is a reparse point
            var hostsFile = Path.Combine(tempRoot, "hosts");
            File.WriteAllText(hostsFile, "127.0.0.1 localhost\n");
            var hostsMgr = new PrivacyAndHostsManager(
                optimizer: perfOpt,
                hostsPath: hostsFile,
                backupDir: perfRootJunction);
            var hostsRes = hostsMgr.SaveHostsWithBackup([new HostsEntry(1, "127.0.0.1", "localhost", null, true, "")]);
            Assert.False(hostsRes.Success);
            Assert.True(File.Exists(secretFile));
        }
        finally
        {
            foreach (var j in junctions)
            {
                try
                {
                    if (Directory.Exists(j))
                        Directory.Delete(j, recursive: false);
                }
                catch { }
            }
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static bool TryCreateNtfsJunction(string junctionPath, string targetPath)
    {
        var cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var psi = new ProcessStartInfo(cmdPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("mklink");
        psi.ArgumentList.Add("/J");
        psi.ArgumentList.Add(junctionPath);
        psi.ArgumentList.Add(targetPath);

        using var proc = Process.Start(psi);
        if (proc is null) return false;
        proc.WaitForExit(5000);
        return proc.ExitCode == 0 &&
               Directory.Exists(junctionPath) &&
               (File.GetAttributes(junctionPath) & FileAttributes.ReparsePoint) != 0;
    }
}
