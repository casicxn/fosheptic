using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class AutoOptimizerAndCleanerTests
{
    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void AppSettings_persists_new_optimizer_fields_clamps_ranges_and_preserves_legacy_defaults()
    {
        var tempRoot = CreateTempDir("FoshepticAppSettingsAdv");
        try
        {
            var path = Path.Combine(tempRoot, "settings.json");
            var store = new AppSettings(path);

            // Default values when file does not exist
            var defaults = store.Load();
            Assert.Equal("en", defaults.Language);
            Assert.True(defaults.MinimizeToTray);
            Assert.False(defaults.AutoRamCleanEnabled);
            Assert.Equal(75, defaults.AutoRamThresholdPercent);
            Assert.Equal(15, defaults.AutoRamIntervalMinutes);
            Assert.False(defaults.AutoTempCleanOnStartup);
            Assert.False(defaults.AutoTrimIdleProcesses);
            Assert.True(defaults.SimpleMode);

            // Save custom values including out-of-range numbers to verify clamping
            var saved = store.Save(new AppSettingsData
            {
                Language = "tr",
                MinimizeToTray = false,
                AutoRamCleanEnabled = true,
                AutoRamThresholdPercent = 99,
                AutoRamIntervalMinutes = 2,
                AutoTempCleanOnStartup = true,
                AutoTrimIdleProcesses = true,
                SimpleMode = false
            });

            Assert.Equal("tr", saved.Language);
            Assert.False(saved.MinimizeToTray);
            Assert.True(saved.AutoRamCleanEnabled);
            Assert.Equal(95, saved.AutoRamThresholdPercent);
            Assert.Equal(5, saved.AutoRamIntervalMinutes);
            Assert.True(saved.AutoTempCleanOnStartup);
            Assert.True(saved.AutoTrimIdleProcesses);
            Assert.False(saved.SimpleMode);

            var reloaded = new AppSettings(path).Load();
            Assert.Equal(saved, reloaded);

            // Legacy JSON containing only {"language":"tr"} must preserve non-zero/true defaults
            File.WriteAllText(path, """{"language":"tr"}""");
            var migrated = new AppSettings(path).Load();
            Assert.Equal("tr", migrated.Language);
            Assert.True(migrated.MinimizeToTray);
            Assert.Equal(75, migrated.AutoRamThresholdPercent);
            Assert.Equal(15, migrated.AutoRamIntervalMinutes);
            Assert.True(migrated.SimpleMode);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void FindingCleaner_blocks_windows_os_roots_and_ntfs_junctions_and_recycles_temp_file()
    {
        if (!OperatingSystem.IsWindows()) return;

        // Protected Windows paths & invalid inputs
        Assert.False(FindingCleaner.CanSafelyClean(null));
        Assert.False(FindingCleaner.CanSafelyClean(""));
        Assert.False(FindingCleaner.CanSafelyClean("relative\\file.exe"));
        Assert.False(FindingCleaner.CanSafelyClean(@"C:\"));
        Assert.False(FindingCleaner.CanSafelyClean(@"C:\Windows"));
        Assert.False(FindingCleaner.CanSafelyClean(@"C:\Windows\System32\notepad.exe"));
        Assert.False(FindingCleaner.CanSafelyClean(@"C:\Windows\explorer.exe"));
        Assert.False(FindingCleaner.CanSafelyClean(@"C:\Program Files\Windows Defender"));
        Assert.False(FindingCleaner.MoveFindingToRecycleBin(@"C:\Windows\System32\notepad.exe").Success);

        var tempRoot = CreateTempDir("FoshepticCleanerTest");
        string? junctionDir = null;
        try
        {
            // Protected target behind NTFS junction
            var targetDir = Path.Combine(tempRoot, "ProtectedTarget");
            Directory.CreateDirectory(targetDir);
            var targetFile = Path.Combine(targetDir, "keep-safe.txt");
            File.WriteAllText(targetFile, "protected-content");

            junctionDir = Path.Combine(tempRoot, "EvilJunction");
            Assert.True(TryCreateNtfsJunction(junctionDir, targetDir));

            var fileThroughJunction = Path.Combine(junctionDir, "keep-safe.txt");
            Assert.False(FindingCleaner.CanSafelyClean(junctionDir));
            Assert.False(FindingCleaner.CanSafelyClean(fileThroughJunction));
            Assert.False(FindingCleaner.MoveFindingToRecycleBin(junctionDir).Success);
            Assert.False(FindingCleaner.MoveFindingToRecycleBin(fileThroughJunction).Success);
            Assert.True(File.Exists(targetFile));

            // Safe temp file move to Recycle Bin
            var safeTempFile = Path.Combine(tempRoot, "safe-finding-sample.tmp");
            File.WriteAllText(safeTempFile, "sample-content");
            Assert.True(FindingCleaner.CanSafelyClean(safeTempFile));

            var cleanRes = FindingCleaner.MoveFindingToRecycleBin(safeTempFile);
            Assert.True(cleanRes.Success);
            Assert.Equal(Path.GetFullPath(safeTempFile), cleanRes.NormalizedPath);
            Assert.False(File.Exists(safeTempFile));

            // Already-removed file cannot be cleaned again
            Assert.False(FindingCleaner.CanSafelyClean(safeTempFile));
        }
        finally
        {
            if (junctionDir is not null && Directory.Exists(junctionDir))
            {
                try { Directory.Delete(junctionDir, recursive: false); } catch { }
            }
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task AutoOptimizerService_clean_ram_smoke_and_scheduler_lifecycle_work_safely()
    {
        if (!OperatingSystem.IsWindows()) return;

        var tempRoot = CreateTempDir("FoshepticAutoOptTest");
        try
        {
            var settingsStore = new AppSettings(Path.Combine(tempRoot, "settings.json"));
            settingsStore.Save(new AppSettingsData
            {
                AutoRamCleanEnabled = false,
                AutoTrimIdleProcesses = false,
                AutoTempCleanOnStartup = false
            });

            var opt = new PerformanceOptimizer(
                backupPath: Path.Combine(tempRoot, "perf-backup.json"),
                cacheTargetsOverride: []);

            using var svc = new AutoOptimizerService(settingsStore.Load(), opt);
            svc.UpdateSettings(settingsStore);
            svc.StartBackgroundLoop();

            var result = await svc.CleanRamNowAsync(trimIdleProcesses: false, token: TestContext.Current.CancellationToken);
            Assert.InRange(result.RamPercentBefore, 0, 100);
            Assert.InRange(result.RamPercentAfter, 0, 100);
            Assert.True(result.FreedBytes >= 0);
            Assert.True(result.TrimmedProcesses >= 0);
            Assert.False(string.IsNullOrWhiteSpace(result.Summary));

            svc.StopBackgroundLoop();
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void New_system_tools_pinvokes_restrict_dll_search_to_system32()
    {
        var types = new[] { typeof(AutoOptimizerService), typeof(FindingCleaner), typeof(AppFootprintOptimizer) };
        var pinvokeMethods = types
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
            .Where(m => (m.Attributes & MethodAttributes.PinvokeImpl) != 0)
            .ToList();

        Assert.NotEmpty(pinvokeMethods);
        foreach (var method in pinvokeMethods)
        {
            var attr = method.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
            Assert.NotNull(attr);
            Assert.Equal(DllImportSearchPath.System32, attr!.Paths);
        }
    }

    [Fact]
    public void AppFootprintOptimizer_toggles_ecoqos_and_trims_memory_safely()
    {
        if (!OperatingSystem.IsWindows()) return;

        AppFootprintOptimizer.SetEcoQosMode(true);
        AppFootprintOptimizer.TrimSelfMemory(fullGc: false);
        AppFootprintOptimizer.SetEcoQosMode(false);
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
