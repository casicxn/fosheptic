using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class PerfAndDiagnosticsTests
{
    [Fact]
    public void BsodParser_explains_known_and_unknown_bugchecks_and_events()
    {
        var parsed = BsodAndHardwareDiagnostics.ParseBugCheckCode("The computer has rebooted from a bugcheck. The bugcheck was: 0x00000116 (0xfffffa80, ...).");
        Assert.Equal(0x00000116u, parsed);

        var tdr = BsodAndHardwareDiagnostics.ExplainBugCheck(parsed!.Value);
        Assert.Equal("VIDEO_TDR_FAILURE", tdr.Name);
        Assert.Contains("GPU", tdr.SummaryEn, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("GPU", tdr.SummaryTr, StringComparison.OrdinalIgnoreCase);

        var unknown = BsodAndHardwareDiagnostics.ExplainBugCheck(0x0000DEAD);
        Assert.Equal("UNKNOWN_BUGCHECK", unknown.Name);
        Assert.Equal("0x0000DEAD", unknown.HexCode);

        var kp41 = BsodAndHardwareDiagnostics.ClassifyCrashEvent(41, "Microsoft-Windows-Kernel-Power", DateTimeOffset.UtcNow, string.Empty);
        Assert.Equal(41, kp41.EventId);
        Assert.Contains("Kernel-Power 41", kp41.SummaryEn);
        Assert.Contains("Kernel-Power 41", kp41.SummaryTr);

        var app1000 = BsodAndHardwareDiagnostics.ClassifyCrashEvent(
            1000,
            "Application Error",
            DateTimeOffset.UtcNow,
            "Faulting application name: game.exe, version: 1.0.0.0\r\nFaulting module name: ntdll.dll, version: 10.0.0.0");
        Assert.Equal("game.exe", app1000.FaultingApplication);
        Assert.Equal("ntdll.dll", app1000.FaultingModule);
    }

    [Fact]
    public void BsodParser_reads_synthetic_mdmp_minidump_and_pnputil_output()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticBsodTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var dumpPath = Path.Combine(tempRoot, "010126-12345-01.dmp");
            using (var fs = new FileStream(dumpPath, FileMode.Create, FileAccess.Write))
            using (var bw = new BinaryWriter(fs))
            {
                // Header (32 bytes): "MDMP", version, numStreams=1, streamDirRva=32, checksum=0, timestamp=1700000000
                bw.Write(Encoding.ASCII.GetBytes("MDMP"));
                bw.Write(0x0000A793u);
                bw.Write(1u);
                bw.Write(32u);
                bw.Write(0u);
                bw.Write(1700000000u);
                bw.Write(0u); // flags/reserved padding to reach offset 32
                bw.Write(0u);

                // Stream directory entry at offset 32 (12 bytes): StreamType=6 (Exception), DataSize=16, Rva=48
                bw.Seek(32, SeekOrigin.Begin);
                bw.Write(6u);
                bw.Write(16u);
                bw.Write(48u);
                bw.Write(0u);

                // Exception stream at offset 48: ThreadId(4), Alignment(4), ExceptionCode(4) = 0x0000003B
                bw.Seek(48, SeekOrigin.Begin);
                bw.Write(100u);
                bw.Write(0u);
                bw.Write(0x0000003Bu);
                bw.Write(0u);
            }

            var summary = BsodAndHardwareDiagnostics.ParseMinidumpHeader(dumpPath);
            Assert.NotNull(summary);
            Assert.Equal("MDMP", summary!.Format);
            Assert.Equal(0x0000003Bu, summary.ExceptionCode);
            Assert.NotNull(summary.DumpTimestampUtc);
            Assert.Contains("system service", summary.SummaryEn!, StringComparison.OrdinalIgnoreCase);

            const string pnpSample = """
                Published Name:     oem12.inf
                Original Name:      nv_dispi.inf
                Provider Name:      NVIDIA
                Class Name:         Display adapters
                Driver Version:     05/15/2025 32.0.15.7640
                Signer Name:        Microsoft Windows Hardware Compatibility Publisher

                Published Name:     oem15.inf
                Original Name:      rt640x64.inf
                Provider Name:      Realtek
                Class Name:         Network adapters
                Driver Version:     02/01/2025 10.74.1128.2024
                Signer Name:        Microsoft Windows Hardware Compatibility Publisher
                """;

            var drivers = BsodAndHardwareDiagnostics.ParsePnpUtilEnumDrivers(pnpSample);
            Assert.Equal(2, drivers.Count);
            Assert.Equal("oem12.inf", drivers[0].PublishedName);
            Assert.Equal("NVIDIA", drivers[0].ProviderName);
            Assert.Equal("Realtek", drivers[1].ProviderName);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void GameModeService_manages_rules_affinity_and_state_transitions()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticGameModeTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var configPath = Path.Combine(tempRoot, "config", "rules.json");
            var backupPath = Path.Combine(tempRoot, "backups", "gm-backup.json");

            using var svc = new GameModeAndPowerService(configPath, backupPath);
            svc.SaveConfig(new GameModeConfig(
                WatchExecutables: ["C:\\Games\\CyberGame.EXE"],
                TargetPowerPlan: PowerPlanPreset.HighPerformance,
                ThrottleBackgroundApps: true,
                ProcessRules: []));

            var upsert = svc.UpsertProcessRule(new ProcessRule("CyberGame.exe", ProcessPriorityClass.High, AffinityMask: 0b1111, ApplyEcoQos: false));
            Assert.True(upsert.Success);

            var rules = svc.GetProcessRules();
            Assert.Single(rules);
            Assert.Equal("cybergame", rules[0].ExecutableName);
            Assert.Equal(ProcessPriorityClass.High, rules[0].Priority);

            Assert.True(GameModeAndPowerService.TryValidateAffinityMask(0b1111, 8, out var mask));
            Assert.Equal(new IntPtr(0b1111), mask);
            Assert.False(GameModeAndPowerService.TryValidateAffinityMask(0, 8, out _));
            Assert.Equal(80.0, GameModeAndPowerService.CalculateBatteryHealthPercent(50000, 40000));

            // 1. Idle when game is not running
            var idle = svc.EvaluateProcesses([(101, "notepad"), (102, "discord")], applySystemChanges: false);
            Assert.False(idle.IsGameActive);
            Assert.False(svc.IsGameModeActive);

            // 2. Active when watched executable is present
            var active = svc.EvaluateProcesses([(101, "notepad"), (555, "CyberGame.exe")], applySystemChanges: false);
            Assert.True(active.IsGameActive);
            Assert.Equal("cybergame", active.ActiveGameExecutable);
            Assert.Equal(1, active.RulesAppliedCount);
            Assert.Equal(1, active.BackgroundAppsThrottledCount);
            Assert.True(svc.IsGameModeActive);

            // 3. Restored when watched executable exits
            var exited = svc.EvaluateProcesses([(101, "notepad")], applySystemChanges: false);
            Assert.False(exited.IsGameActive);
            Assert.True(exited.RestoredPreviousState);
            Assert.False(svc.IsGameModeActive);

            var removed = svc.RemoveProcessRule("cybergame.exe");
            Assert.True(removed.Success);
            Assert.Empty(svc.GetProcessRules());
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void NetworkAndDnsTool_computes_stats_packet_and_backup_roundtrip()
    {
        Assert.Contains(NetworkAndDnsTool.BuiltInProviders, p => p.Id == "cloudflare");
        Assert.Contains(NetworkAndDnsTool.BuiltInProviders, p => p.Id == "google");
        Assert.Contains(NetworkAndDnsTool.BuiltInProviders, p => p.Id == "quad9");
        Assert.Contains(NetworkAndDnsTool.BuiltInProviders, p => p.Id == "adguard");
        Assert.Contains(NetworkAndDnsTool.BuiltInProviders, p => p.Id == "opendns");

        var provider = NetworkAndDnsTool.BuiltInProviders[0];
        var stats = NetworkAndDnsTool.ComputeLatencyStats(provider, [10.0, 14.0, null, 12.0]);
        Assert.True(stats.IsReachable);
        Assert.Equal(12.0, stats.AverageLatencyMs);
        Assert.Equal(10.0, stats.MinLatencyMs);
        Assert.Equal(14.0, stats.MaxLatencyMs);
        Assert.Equal(3.0, stats.JitterMs);
        Assert.Equal(25.0, stats.PacketLossPercent);

        var deadStats = NetworkAndDnsTool.ComputeLatencyStats(provider, [null, null]);
        Assert.False(deadStats.IsReachable);
        Assert.Equal(100.0, deadStats.PacketLossPercent);

        var pkt = NetworkAndDnsTool.BuildDnsQueryPacket("one.one.one.one", 0x1234);
        Assert.True(pkt.Length > 12);
        Assert.Equal(0x12, pkt[0]);
        Assert.Equal(0x34, pkt[1]);

        Assert.True(NetworkAndDnsTool.IsValidIpv4("1.1.1.1"));
        Assert.False(NetworkAndDnsTool.IsValidIpv4("not-an-ip"));
        Assert.False(NetworkAndDnsTool.IsValidIpv4("2001:4860:4860::8888"));

        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticDnsTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var backupPath = Path.Combine(tempRoot, "dns-backup.json");
            var tool = new NetworkAndDnsTool(backupPath);
            var saved = new DnsBackupState(
                DateTimeOffset.UtcNow,
                [new DnsAdapterBackupEntry("Ethernet", true, ["192.168.1.1"])]);

            tool.SaveDnsBackup(saved);
            var loaded = tool.ReadDnsBackup();
            Assert.NotNull(loaded);
            Assert.Single(loaded!.Adapters);
            Assert.Equal("Ethernet", loaded.Adapters[0].InterfaceName);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void Shredder_protects_os_paths_warns_on_ssd_and_shreds_with_sha256_verify()
    {
        var protectedRes = BsodAndHardwareDiagnostics.ShredFile(@"C:\Windows\System32\notepad.exe");
        Assert.False(protectedRes.Success);
        Assert.Contains("Refused", protectedRes.MessageEn, StringComparison.OrdinalIgnoreCase);

        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticShredTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var targetFile = Path.Combine(tempRoot, "secret.bin");
            var payload = Encoding.UTF8.GetBytes("fosheptic-shredder-test-payload");
            File.WriteAllBytes(targetFile, payload);

            var expectedSha = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
            var verify = BsodAndHardwareDiagnostics.VerifyFileHashAndSignature(targetFile);
            Assert.True(verify.Exists);
            Assert.Equal(expectedSha, verify.Sha256Hex);
            Assert.False(verify.HasAuthenticodeSignature);

            // SSD warning stops shred unless confirmSsdOverride is true
            var ssdWarn = BsodAndHardwareDiagnostics.ShredFile(targetFile, confirmSsdOverride: false, isSsdDriveOverride: true);
            Assert.False(ssdWarn.Success);
            Assert.True(ssdWarn.SsdWarningTriggered);
            Assert.True(File.Exists(targetFile));

            // Confirmed shred overwrites 3 passes and deletes the file
            var shredded = BsodAndHardwareDiagnostics.ShredFile(targetFile, confirmSsdOverride: true, isSsdDriveOverride: true);
            Assert.True(shredded.Success);
            Assert.Equal(3, shredded.PassesCompleted);
            Assert.Equal(payload.Length, shredded.BytesOverwritten);
            Assert.False(File.Exists(targetFile));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void SystemHealthMonitor_computes_cpu_disk_throughput_and_thermal_summary()
    {
        // GetSystemTimes math: kernel includes idle, so total = kernel + user, busy = total - idle
        Assert.Equal(21.0, SystemHealthMonitor.ComputeSystemTimesCpuPercent(idleDelta: 790, kernelDelta: 850, userDelta: 150));
        Assert.Equal(0.0, SystemHealthMonitor.ComputeSystemTimesCpuPercent(idleDelta: 0, kernelDelta: 0, userDelta: 0));
        Assert.Equal(0.0, SystemHealthMonitor.ComputeSystemTimesCpuPercent(idleDelta: 1000, kernelDelta: 800, userDelta: 100));

        Assert.Equal(12.5, SystemHealthMonitor.BytesPerSecToMBps(12.5 * 1024 * 1024));
        Assert.Equal(0.0, SystemHealthMonitor.BytesPerSecToMBps(-5));

        var smartDisks = new List<SmartDiskSnapshot>
        {
            new("Samsung 990 PRO", "SSD", "NVMe", "Healthy", 38.0, 2, 1200, 0, 0, "No S.M.A.R.T. warnings")
        };
        Assert.Equal(38.0, SystemHealthMonitor.ExtractPrimaryDiskTempC(smartDisks));

        var summary = SystemHealthMonitor.FormatDiskAndThermalSummary(12.0, 45.2, 10.5, 38.0, 52.0);
        Assert.Equal("Disk 12% · R 45.2 / W 10.5 MB/s · NVMe 38°C · CPU 52°C", summary);

        Assert.Equal(15.5, SystemHealthMonitor.ComputeDiskActiveFromIdlePercent(84.5));
        Assert.Equal(0.0, SystemHealthMonitor.ComputeDiskActiveFromIdlePercent(105.0));
        Assert.Equal(100.0, SystemHealthMonitor.ComputeDiskActiveFromIdlePercent(-3.0));

        Assert.True(SystemHealthMonitor.ShouldReuseLiveSample(120));
        Assert.True(SystemHealthMonitor.ShouldReuseLiveSample(949));
        Assert.False(SystemHealthMonitor.ShouldReuseLiveSample(950));
        Assert.False(SystemHealthMonitor.ShouldReuseLiveSample(-1));
    }

    [Fact]
    public async Task SystemHealthMonitor_rapid_back_to_back_captures_stay_consistent()
    {
        // Warm cold WMI/SMART/thermal caches first so the two measured calls run < 950ms apart.
        _ = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);

        var sw = Stopwatch.StartNew();
        var first = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);
        var second = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);
        sw.Stop();

        Assert.InRange(first.CpuUsagePercent, 0.0, 100.0);
        Assert.InRange(second.CpuUsagePercent, 0.0, 100.0);
        if (sw.ElapsedMilliseconds < 900)
        {
            Assert.Equal(first.CpuUsagePercent, second.CpuUsagePercent);
        }
    }

    [Fact]
    public void SystemHealthMonitor_computes_task_manager_memory_correctly()
    {
        const ulong gib = 1024UL * 1024UL * 1024UL;
        // 32 GiB total, 14 GiB available, 2 GiB modified -> 16 GiB in use (50.0%)
        var (totalGb, usedGb, pct) = SystemHealthMonitor.ComputeTaskManagerMemory(
            totalBytes: 32UL * gib,
            availBytes: 14UL * gib,
            modifiedBytes: 2UL * gib);

        Assert.Equal(32.0, totalGb);
        Assert.Equal(16.0, usedGb);
        Assert.Equal(50.0, pct);

        // Zero total & underflow guards
        Assert.Equal((0.0, 0.0, 0.0), SystemHealthMonitor.ComputeTaskManagerMemory(0, 0, 0));
        Assert.Equal((16.0, 0.0, 0.0), SystemHealthMonitor.ComputeTaskManagerMemory(16UL * gib, 12UL * gib, 6UL * gib));
    }

    [Fact]
    public async Task SystemHealthMonitor_keeps_sample_sequence_stable_on_rapid_capture_calls()
    {
        SystemHealthMonitor.StartLiveSampling();
        try
        {
            // Warm cold WMI/SMART/thermal caches first so back-to-back calls complete within one 1000ms tick.
            _ = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);

            var sw = Stopwatch.StartNew();
            var snap1 = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);
            var snap2 = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);
            sw.Stop();

            Assert.True(snap1.SampleSequence >= 1);
            if (sw.ElapsedMilliseconds < 900)
            {
                Assert.Equal(snap1.SampleSequence, snap2.SampleSequence);
                Assert.Equal(snap1.CpuUsagePercent, snap2.CpuUsagePercent);
                Assert.Equal(snap1.RamUsedPercent, snap2.RamUsedPercent);
            }
        }
        finally
        {
            SystemHealthMonitor.StopLiveSampling();
        }
    }

    [Fact]
    public void SystemHealthMonitor_and_SmartDiskMonitor_compute_wddm_gpu_and_nvme_temp()
    {
        var samples = new List<(string, double)>
        {
            (@"\GPU Engine(pid_1_engtype_3D)\Utilization Percentage", 11.4),
            (@"\GPU Engine(pid_2_engtype_3D)\Utilization Percentage", 6.6),
            (@"\GPU Engine(pid_3_engtype_VideoEncode)\Utilization Percentage", 42.5),
            (@"\GPU Engine(pid_4_engtype_Copy)\Utilization Percentage", 5.0)
        };
        Assert.Equal(42.5, SystemHealthMonitor.ComputeTaskManagerGpuPercent(samples));
        Assert.Null(SystemHealthMonitor.ComputeTaskManagerGpuPercent([]));

        Assert.Equal(39.0, SmartDiskMonitor.ParseStorageTemperatureCelsius(39));
        Assert.Null(SmartDiskMonitor.ParseStorageTemperatureCelsius(0));
        Assert.Null(SmartDiskMonitor.ParseStorageTemperatureCelsius(-5));
        Assert.Null(SmartDiskMonitor.ParseStorageTemperatureCelsius(140));
    }

    [Fact]
    public void SystemHealthMonitor_ResolveGpuUtilization_holds_wddm_across_rebuild_and_avoids_nvml_spike()
    {
        // Live WDDM reading always wins when available.
        Assert.Equal(4.5, SystemHealthMonitor.ResolveGpuUtilization(
            liveWddm: 4.5, lastValidWddm: 2.0, wddmSupported: true, nvmlUtil: 37.0));

        // Rebuild tick (liveWddm == null) with WDDM supported holds lastValidWddm (2.0%) and NEVER spikes to nvmlUtil (37.0%).
        Assert.Equal(2.0, SystemHealthMonitor.ResolveGpuUtilization(
            liveWddm: null, lastValidWddm: 2.0, wddmSupported: true, nvmlUtil: 37.0));

        // Only falls back to NVML when WDDM is not supported.
        Assert.Equal(37.0, SystemHealthMonitor.ResolveGpuUtilization(
            liveWddm: null, lastValidWddm: null, wddmSupported: false, nvmlUtil: 37.0));
    }

    [Fact]
    public void SystemHealthMonitor_ComputeNtProcessorCpuPercent_and_GpuEngineFilter_match_task_manager()
    {
        Assert.Equal(0.0, SystemHealthMonitor.ComputeNtProcessorCpuPercent(1000, 1000, 0));
        Assert.Equal(50.0, SystemHealthMonitor.ComputeNtProcessorCpuPercent(500, 700, 300));
        Assert.Equal(100.0, SystemHealthMonitor.ComputeNtProcessorCpuPercent(0, 600, 400));
        Assert.Equal(0.0, SystemHealthMonitor.ComputeNtProcessorCpuPercent(0, 0, 0));

        Assert.True(SystemHealthMonitor.IsPrimaryTaskManagerGpuEnginePath(@"\GPU Engine(pid_1234_engtype_3D)\Utilization Percentage"));
        Assert.True(SystemHealthMonitor.IsPrimaryTaskManagerGpuEnginePath(@"\GPU Engine(pid_1234_engtype_VideoDecode)\Utilization Percentage"));
        Assert.True(SystemHealthMonitor.IsPrimaryTaskManagerGpuEnginePath(@"\GPU Engine(pid_1234_engtype_Compute)\Utilization Percentage"));
        Assert.False(SystemHealthMonitor.IsPrimaryTaskManagerGpuEnginePath(@"\GPU Engine(pid_1234_engtype_Security)\Utilization Percentage"));
    }

    [Fact]
    public void SystemHealthMonitor_resolves_task_manager_cpu_multi_adapter_gpu_and_formatters()
    {
        // 1. Canonical formatters
        Assert.Equal("0%", SystemHealthMonitor.FormatPercentInt(double.NaN));
        Assert.Equal("0%", SystemHealthMonitor.FormatPercentInt(-4.2));
        Assert.Equal("22%", SystemHealthMonitor.FormatPercentInt(21.5));
        Assert.Equal("100%", SystemHealthMonitor.FormatPercentInt(125.0));
        Assert.Equal("52°C", SystemHealthMonitor.FormatTempInt(51.5));

        // 2. ResolveTaskManagerCpuPercent 5-tier priority
        Assert.Equal(21.4, SystemHealthMonitor.ResolveTaskManagerCpuPercent(21.4, 10.0, 150.0, 11.0, 12.0));
        Assert.Equal(30.0, SystemHealthMonitor.ResolveTaskManagerCpuPercent(null, 20.0, 150.0, 11.0, 12.0));
        Assert.Equal(11.0, SystemHealthMonitor.ResolveTaskManagerCpuPercent(null, null, 150.0, 11.0, 12.0));
        Assert.Equal(18.0, SystemHealthMonitor.ResolveTaskManagerCpuPercent(null, 18.0, null, null, 12.0));
        Assert.Equal(12.0, SystemHealthMonitor.ResolveTaskManagerCpuPercent(null, null, null, null, 12.0));

        // 3. Multi-adapter luid_ GPU grouping & VideoProcessing inclusion / Security exclusion
        Assert.True(SystemHealthMonitor.IsPrimaryTaskManagerGpuEnginePath(@"\GPU Engine(pid_1_luid_0x0000_0x1234_phys_0_eng_0_engtype_VideoProcessing)\Utilization Percentage"));
        Assert.False(SystemHealthMonitor.IsPrimaryTaskManagerGpuEnginePath(@"\GPU Engine(pid_1_luid_0x0000_0x1234_phys_0_eng_0_engtype_Security)\Utilization Percentage"));

        var multiAdapterSamples = new List<(string, double)>
        {
            (@"\GPU Engine(pid_1_luid_0x0_0x100_phys_0_eng_0_engtype_3D)\Utilization Percentage", 20.0),
            (@"\GPU Engine(pid_2_luid_0x0_0x200_phys_0_eng_0_engtype_3D)\Utilization Percentage", 15.0),
            (@"\GPU Engine(pid_3_luid_0x0_0x100_phys_0_eng_1_engtype_VideoProcessing)\Utilization Percentage", 28.5)
        };
        // Adapters are grouped separately by luid_..._phys_N, so 3D on luid 0x100 (20%) + luid 0x200 (15%) don't sum to 35%; max is 28.5%.
        Assert.Equal(28.5, SystemHealthMonitor.ComputeTaskManagerGpuPercent(multiAdapterSamples));
    }
}
