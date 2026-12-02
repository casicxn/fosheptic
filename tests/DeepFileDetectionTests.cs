using System.Buffers.Binary;
using System.Text;
using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class DeepFileDetectionTests
{
    private static byte[] BuildMinimalPe(string sectionName, byte[] sectionPayload, uint sectionCharacteristics = 0x60000020u)
    {
        const int eLfaNew = 0x80;
        const int optionalSize = 0xF0;
        const int sectionHeaderOffset = eLfaNew + 4 + 20 + optionalSize;
        const int rawDataOffset = 0x400;
        var total = new byte[Math.Max(rawDataOffset + sectionPayload.Length, 0x1000)];

        total[0] = (byte)'M';
        total[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(total.AsSpan(0x3C, 4), eLfaNew);

        total[eLfaNew] = (byte)'P';
        total[eLfaNew + 1] = (byte)'E';
        BinaryPrimitives.WriteUInt16LittleEndian(total.AsSpan(eLfaNew + 4 + 2, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(total.AsSpan(eLfaNew + 4 + 16, 2), optionalSize);
        var secBytes = Encoding.ASCII.GetBytes(sectionName.PadRight(8, '\0')[..8]);
        secBytes.CopyTo(total.AsSpan(sectionHeaderOffset, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(total.AsSpan(sectionHeaderOffset + 16, 4), (uint)sectionPayload.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(total.AsSpan(sectionHeaderOffset + 20, 4), rawDataOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(total.AsSpan(sectionHeaderOffset + 36, 4), sectionCharacteristics);

        sectionPayload.CopyTo(total.AsSpan(rawDataOffset));
        return total;
    }

    [Fact]
    public void Synthetic_vmp_packed_high_entropy_pe_is_flagged_as_packed()
    {
        var payload = new byte[12288];
        new Random(42).NextBytes(payload);
        var pe = BuildMinimalPe(".vmp0", payload, 0x60000020u);

        var result = FileHeuristics.InspectPeBytes(pe);
        Assert.True(result.IsPackedHighEntropy);
        Assert.Equal(".vmp0", result.PackerSection);
        Assert.True(result.MaxSectionEntropy > 7.25);
        Assert.Contains("vmp0", result.SafeRuleSummary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Renamed_binary_with_ascii_or_utf16_heuristic_strings_triggers_match()
    {
        var asciiPayload = new byte[4096];
        Encoding.ASCII.GetBytes("init_keyauth... https://keyauth.win/api/1.2/ ... eulencheats ...").CopyTo(asciiPayload, 32);
        var asciiPe = BuildMinimalPe(".text", asciiPayload);
        var res1 = FileHeuristics.InspectPeBytes(asciiPe);
        Assert.True(res1.IsHeuristicMatch);
        Assert.Contains("eulencheats", res1.MatchedRules);
        Assert.Contains("keyauth.win", res1.MatchedRules);

        var comboPayload = new byte[4096];
        Encoding.Unicode.GetBytes("SetWindowDisplayAffinity").CopyTo(comboPayload, 64);
        Encoding.ASCII.GetBytes("ImGui::NewFrame").CopyTo(comboPayload, 256);
        var comboPe = BuildMinimalPe(".text", comboPayload);
        var res2 = FileHeuristics.InspectPeBytes(comboPe);
        Assert.True(res2.IsHeuristicMatch);
        Assert.Contains("SetWindowDisplayAffinity", res2.MatchedRules);
        Assert.Contains("ImGui", res2.MatchedRules);
    }

    [Fact]
    public void Clean_low_entropy_pe_does_not_trigger_false_positives()
    {
        var payload = new byte[8192];
        var msg = Encoding.ASCII.GetBytes("FOSHEPTIC legitimate diagnostic library v1.0 helper status ok ");
        for (var off = 0; off + msg.Length < 1024; off += msg.Length)
            msg.CopyTo(payload, off);

        var pe = BuildMinimalPe(".text", payload);
        var result = FileHeuristics.InspectPeBytes(pe);
        Assert.False(result.IsHeuristicMatch);
        Assert.False(result.IsPackedHighEntropy);
        Assert.True(result.MaxSectionEntropy < 7.0);
    }

    [Fact]
    public void Noise_and_masquerading_classifiers_rank_anomalies_ahead_of_windows_noise()
    {
        Assert.True(FileHeuristics.IsWindowsSystemNoise("SVCHOST.EXE-ABCDEF01.pf", @"C:\Windows\Prefetch\SVCHOST.EXE-ABCDEF01.pf"));
        Assert.False(FileHeuristics.IsWindowsSystemNoise("chrome_upd.exe", @"C:\Users\player\AppData\Local\Temp\chrome_upd.exe"));
        Assert.True(FileHeuristics.IsKnownThreatName("pcileech_ft601.dll"));
        Assert.False(FileHeuristics.IsKnownThreatName("explorer.exe"));

        Assert.True(FileHeuristics.IsMasqueradingSystemProcess("svchost", @"C:\Users\player\AppData\Local\Temp\svchost.exe"));
        Assert.False(FileHeuristics.IsMasqueradingSystemProcess("svchost", @"C:\Windows\System32\svchost.exe"));

        var threatTier = FileHeuristics.GetArtifactPriorityTier("kdmapper.exe", @"C:\Tools\kdmapper.exe");
        var tempTier = FileHeuristics.GetArtifactPriorityTier("a1b2c3.exe", @"C:\Users\u\AppData\Local\Temp\a1b2c3.exe");
        var winTier = FileHeuristics.GetArtifactPriorityTier("BACKGROUNDTASKHOST.EXE", @"C:\Windows\System32\BackgroundTaskHost.exe");
        Assert.True(threatTier < tempTier && tempTier < winTier);
    }

    private static ScanReport ExtendedReport(params Evidence[] evidence)
    {
        var now = DateTimeOffset.UtcNow;
        return new(2, Scope.Version, now, now, evidence)
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(id =>
            {
                var count = evidence.Count(e => e.Source == id);
                return new CollectorResult(id, count == 0 ? "absent" : "collected", count, null);
            }).ToArray()
        };
    }

    [Fact]
    public void Analysis_emits_expected_indicators_for_extended_anomaly_signals()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-3);
        var sha = new string('D', 64);

        Evidence[] signals =
        [
            new("windows-processes", "collected", "foreign-module")
                { Name = "d3d10_custom.dll", FullPath = @"[unsigned] C:\Users\test\Downloads\d3d10_custom.dll", Provenance = "windows-foreign-module-scan" },
            new("windows-processes", "collected", "unbacked-exec-memory")
                { Name = "SampleHost", FullPath = "Unbacked RWX @ 0x7FF00010000 (512 KB) · PE/MZ manual-map", Provenance = "windows-memory-region-scan" },
            new("windows-processes", "collected", "streamproof-overlay")
                { Name = "chrome_helper", FullPath = "Streamproof (WDA_EXCLUDEFROMCAPTURE+TopMostOverlay, unsigned) · C:\\Temp\\chrome_helper.exe", Provenance = "windows-overlay-affinity-scan" },
            new("windows-processes", "collected", "suspicious-process")
                { Name = "svchost", ObservedAt = past, FullPath = @"Process masquerading (unsigned): C:\Users\test\AppData\Local\Temp\svchost.exe", Provenance = "windows-process-anomaly-scan" },
            new("windows-processes", "collected", "dns-watchlisted-domain")
                { Name = "keyauth.win", FullPath = "Watchlisted domain in DNS resolver cache: keyauth.win", Provenance = "windows-dns-cache-scan" },
            new("windows-processes", "collected", "dps-memory-trace")
                { Name = "xenos64", FullPath = "Execution trace in DPS service memory: xenos64", Provenance = "windows-dps-memory-scan" },
            new("user-files", "collected", "binary-heuristic-match")
                { Name = "mod_helper.dll", Provenance = "user-profile-scan", ObservedAt = past, SizeBytes = 4096, Sha256 = sha, Signature = "unsigned", RelatedName = "KeyAuthApp - ImGui", FullPath = @"C:\Users\test\Downloads\mod_helper.dll", LocationClass = "user-profile" },
            new("download-history", "collected", "packed-unsigned-binary")
                { Name = "update_912.exe", Provenance = "windows-public-folder", ObservedAt = past, SizeBytes = 8192, Sha256 = sha, RelatedName = "vmp0 - Entropy-7.82", FullPath = @"C:\Users\Public\Downloads\update_912.exe" },
            new("defender-status", "collected", "defender-exclusion")
                { Name = "ExclusionPath", ObservedAt = past, FullPath = @"C:\Users\test\Downloads\Tools", Provenance = "windows-defender-exclusions" },
            new("windows-usb-history", "collected", "dma-pcie-device")
                { Name = "VEN_10EE DEV_0666", ObservedAt = past, FullPath = "[PCIe DMA / FPGA Hardware] Xilinx FPGA DMA", Provenance = "windows-pci-dma-registry" },
            new("log-cleaner-traces", "collected", "interception-driver")
                { Name = "interception", FullPath = "Non-standard filter driver on Mouse UpperFilters: interception", Provenance = "windows-input-filter-registry" },
            new("log-cleaner-traces", "collected", "kernel-service-installed")
                { Name = "kdmap_svc", ObservedAt = past, FullPath = @"\??\C:\Users\test\AppData\Local\Temp\kdmap.sys", Provenance = "windows-system-event-log" }
        ];

        var report = ExtendedReport(signals);
        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal("review_required", analysis.Overall);
        Assert.Contains(analysis.Indicators, i => i.Code == "foreign-injected-module" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "unbacked-executable-memory" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "streamproof-overlay-detected" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "suspicious-running-process" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "dns-flagged-domain" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "dps-memory-trace" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "binary-heuristic-match" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "packed-unsigned-binary" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "defender-exclusion-configured" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "dma-pcie-hardware" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "input-filter-driver" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "kernel-service-installed" && i.Severity == "review");
    }
}
