using System.Text;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class ProPerfAndSmartCareTests
{
    [Fact]
    public async Task DiskSpeedBenchmark_runs_on_temp_dir_and_cleans_up_temp_file()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticDiskBench-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var svc = new BootAndDiskBenchmarkService();
            var progressMessages = new List<string>();
            var progress = new Progress<string>(msg => progressMessages.Add(msg));

            var result = await svc.RunDiskSpeedBenchmarkAsync(tempDir, sizeMb: 2, progress: progress, ct: TestContext.Current.CancellationToken);

            Assert.Null(result.Error);
            Assert.Equal(2, result.SizeMb);
            Assert.True(result.WriteMBps > 0);
            Assert.True(result.ReadMBps > 0);
            Assert.True(result.ElapsedSeconds >= 0);
            Assert.Empty(Directory.GetFiles(tempDir, "fosheptic-bench-*.tmp"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void BootPerformance_parses_event_100_and_101_xmls()
    {
        const string event100Xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <EventID>100</EventID>
                <TimeCreated SystemTime="2026-12-08T10:00:00.0000000Z" />
              </System>
              <EventData>
                <Data Name="BootDuration">18500</Data>
                <Data Name="MainPathBootTime">9200</Data>
                <Data Name="BootPostBootTime">9300</Data>
              </EventData>
            </Event>
            """;

        const string event101Xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <EventID>101</EventID>
                <TimeCreated SystemTime="2026-12-08T10:00:05.0000000Z" />
              </System>
              <EventData>
                <Data Name="Name">ExampleUpdater.exe</Data>
                <Data Name="FriendlyName">Example Updater</Data>
                <Data Name="DegradationTime">1450</Data>
                <Data Name="TotalTime">2100</Data>
              </EventData>
            </Event>
            """;

        var report = BootAndDiskBenchmarkService.ParseBootEventXmls([event100Xml], [event101Xml]);
        Assert.True(report.Available);
        Assert.Equal(18500, report.BootDurationMs);
        Assert.Equal(9200, report.MainPathBootTimeMs);
        Assert.Equal(9300, report.BootPostBootTimeMs);
        Assert.Single(report.SlowStartupApps);
        Assert.Equal("ExampleUpdater.exe", report.SlowStartupApps[0].Name);
        Assert.Equal(1450, report.SlowStartupApps[0].DegradationTimeMs);
    }

    [Fact]
    public async Task PreFormatBackup_exports_settings_programs_drivers_and_network_summary()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticPreFormat-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var fakeSettingsPath = Path.Combine(tempRoot, "settings.json");
            await File.WriteAllTextAsync(fakeSettingsPath, "{\"language\":\"en\"}", Encoding.UTF8, TestContext.Current.CancellationToken);

            var outDir = Path.Combine(tempRoot, "exports");
            var svc = new BootAndDiskBenchmarkService(settingsFilePathOverride: fakeSettingsPath);

            var result = await svc.ExportPreFormatBackupAsync(outDir);

            Assert.True(result.Success);
            Assert.True(Directory.Exists(result.BackupFolder));
            Assert.Contains("Fosheptic-Backup-", Path.GetFileName(result.BackupFolder));
            Assert.True(File.Exists(Path.Combine(result.BackupFolder, "settings.json")));
            Assert.True(File.Exists(Path.Combine(result.BackupFolder, "installed-programs.txt")));
            Assert.True(File.Exists(Path.Combine(result.BackupFolder, "installed-programs.json")));
            Assert.True(File.Exists(Path.Combine(result.BackupFolder, "drivers.txt")));
            Assert.True(File.Exists(Path.Combine(result.BackupFolder, "network-summary.txt")));
            Assert.Equal(5, result.ExportedFiles.Count);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void ThermalMonitor_enforces_threshold_5_minute_cooldown_and_session_stats()
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var monitor = new ThermalMonitor(thresholdCelsius: 85.0, cooldownMinutes: 5, clock: () => now);

        // Below threshold -> no alert
        Assert.Null(monitor.RecordReading(65.0, 60.0));

        // Exceeds threshold -> first alert fires
        var firstAlert = monitor.RecordReading(86.5, 70.0);
        Assert.NotNull(firstAlert);
        Assert.Equal("CPU", firstAlert!.SensorName);
        Assert.Equal(86.5, firstAlert.TemperatureC);

        // 2 minutes later, still hot -> debounced by 5-minute cooldown
        now = now.AddMinutes(2);
        Assert.Null(monitor.RecordReading(89.0, 88.0));

        // 5 minutes after first alert -> new alert fires
        now = now.AddMinutes(3);
        var secondAlert = monitor.RecordReading(84.0, 91.0);
        Assert.NotNull(secondAlert);
        Assert.Equal("GPU", secondAlert!.SensorName);
        Assert.Equal(91.0, secondAlert.TemperatureC);

        var summary = monitor.GetSessionSummary();
        Assert.Equal(4, summary.SampleCount);
        Assert.Equal(2, summary.AlertsTriggered);
        Assert.Equal(65.0, summary.CpuMinC);
        Assert.Equal(89.0, summary.CpuMaxC);
        Assert.Equal(60.0, summary.GpuMinC);
        Assert.Equal(91.0, summary.GpuMaxC);
    }

    [Fact]
    public async Task SmartCare_audit_returns_valid_score_and_items()
    {
        var tempWu = Path.Combine(Path.GetTempPath(), "FoshepticWuAudit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempWu);
        try
        {
            var svc = new SmartCareAndThermalService(wuDownloadPathOverride: tempWu);
            var report = await svc.RunSmartCareAuditAsync(TestContext.Current.CancellationToken);

            Assert.InRange(report.HealthScore, 0, 100);
            Assert.False(string.IsNullOrWhiteSpace(report.Summary));
            Assert.Equal(4, report.Items.Count);
            Assert.Contains(report.Items, i => i.Id == "reclaimable-cache");
            Assert.Contains(report.Items, i => i.Id == "ram-usage");
            Assert.Contains(report.Items, i => i.Id == "boot-duration");
            Assert.Contains(report.Items, i => i.Id == "startup-snapshot");

            Assert.Equal(100, SmartCareAndThermalService.ComputeHealthScore(0, 40.0, 15000, 3));
            Assert.True(SmartCareAndThermalService.ComputeHealthScore(3L * 1024 * 1024 * 1024, 92.0, 70000, 18) < 50);
        }
        finally
        {
            if (Directory.Exists(tempWu))
                Directory.Delete(tempWu, recursive: true);
        }
    }
}
