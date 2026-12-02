using System.Buffers.Binary;
using System.Text;
using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class ExpandedArtifactReportTests
{
    private static ScanReport Report(string version, params Evidence[] evidence)
    {
        var now = DateTimeOffset.UtcNow;
        return new(2, version, now, now, evidence)
        {
            Findings = [],
            Collectors = Scope.CollectorsFor(version).Select(id =>
            {
                var count = evidence.Count(e => e.Source == id);
                return new CollectorResult(id, count == 0 ? "absent" : "limited", count, count == 0 ? null : "scope_limited");
            }).ToArray()
        };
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
    public void Extended_18_collector_report_with_all_sources_passes_analysis()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        Evidence[] items =
        [
            new("windows-bam-dam", "collected", "execution-record") { Name = "game.exe", Provenance = "windows-bam-registry", ObservedAt = past, FullPath = @"\Device\HarddiskVolume3\Games\game.exe" },
            new("download-history", "collected", "executable-download") { Name = "setup.exe", Provenance = "windows-downloads-folder", ObservedAt = past, SizeBytes = 4096, FullPath = @"C:\Users\test\Downloads\setup.exe" },
            new("download-history", "collected", "recent-link") { Name = "archive.zip", Provenance = "windows-recent-folder", ObservedAt = past },
            new("log-cleaner-traces", "collected", "cleaner-prefetch") { Name = "CCLEANER64.EXE", Provenance = "windows-prefetch-directory", ObservedAt = past },
            new("log-cleaner-traces", "collected", "cleaner-installed") { Name = "BleachBit", Provenance = "windows-uninstall-registry" },
            new("eventlog-clear-audit", "collected", "security-log-cleared") { Provenance = "windows-security-event-log", ObservedAt = past, Code = "1102" },
            new("eventlog-clear-audit", "collected", "system-log-cleared") { Provenance = "windows-system-event-log", ObservedAt = past, Code = "104" },
            new("usb-file-activity", "collected", "usb-recent-link") { Name = "tool.exe", Provenance = "windows-recent-lnk", ObservedAt = past, LocationClass = "drive-E" },
            new("usb-file-activity", "collected", "usb-shellbag-navigation") { Provenance = "windows-shellbag-registry", LocationClass = "drive-F" },
            new("usb-file-activity", "collected", "recent-doc-open") { Name = "pack.zip", Provenance = "windows-recentdocs-registry" },
            new("usb-file-activity", "collected", "usb-storage-install") { Provenance = "windows-setupapi-log", ObservedAt = past },
            new("amcache-history", "collected", "application-file") { Name = "helper.exe", Provenance = "windows-amcache-hive", ObservedAt = past, Sha256 = new string('a', 40), FullPath = @"C:\Tools\helper.exe" },
            new("amcache-history", "collected", "appcompat-store") { Name = "loader.exe", Provenance = "windows-appcompat-store", FullPath = @"C:\Temp\loader.exe" },
            new("shimcache-history", "collected", "execution-path") { Name = "runner.exe", Provenance = "windows-shimcache-registry", ObservedAt = past, FullPath = @"C:\Temp\runner.exe" },
            new("userassist-history", "collected", "gui-launch") { Name = "app.exe", Provenance = "windows-userassist-registry", RunCount = 7, ObservedAt = past }
        ];
        var report = ExtendedReport(items);

        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal(18, analysis.TotalSources);
        Assert.Equal("1.2", analysis.RuleSetVersion);
        Assert.Equal("review_required", analysis.Overall);
        Assert.Contains(analysis.Indicators, i => i.Code == "log-cleaner-execution" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "log-cleaner-installed" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "eventlog-cleared" && i.Severity == "review");
    }

    [Fact]
    public void Extended_evidence_analysis_indicators_emit_expected_severities_and_gate_on_version()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        var usbExe = new Evidence("usb-file-activity", "collected", "usb-recent-link")
        {
            Name = "injector.exe",
            Provenance = "windows-recent-lnk",
            ObservedAt = past,
            LocationClass = "drive-E",
            FullPath = @"E:\Folder\injector.exe"
        };
        var usbDoc = new Evidence("usb-file-activity", "collected", "usb-recent-link")
        {
            Name = "notes.txt",
            Provenance = "windows-recent-lnk",
            ObservedAt = past,
            LocationClass = "drive-E"
        };
        var usnDeleted = new Evidence("windows-usn", "collected", "file-deleted")
        {
            Name = "EVIL.EXE-11223344.pf",
            ObservedAt = past,
            Provenance = "windows-usn-journal"
        };
        var usnCreated = new Evidence("windows-usn", "collected", "file-created")
        {
            Name = "helper.exe",
            ObservedAt = past,
            Provenance = "windows-usn-journal"
        };
        var tempPlugin = new Evidence("download-history", "collected", "plugin-download")
        {
            Name = "menu.dll",
            Provenance = "windows-temp-folder",
            ObservedAt = past,
            SizeBytes = 1024
        };
        var downloadsExe = new Evidence("download-history", "collected", "executable-download")
        {
            Name = "setup.exe",
            Provenance = "windows-downloads-folder",
            ObservedAt = past,
            SizeBytes = 1024
        };

        var report = ExtendedReport(usbExe, usbDoc, usnDeleted, usnCreated, tempPlugin, downloadsExe);
        var analysis = EvidenceAnalysis.Create(report);

        var usbIndicator = Assert.Single(analysis.Indicators, i => i.Code == "usb-executable-link");
        Assert.Equal("notice", usbIndicator.Severity);
        Assert.Equal(new[] { 0 }, usbIndicator.EvidenceIndexes);

        var usnIndicator = Assert.Single(analysis.Indicators, i => i.Code == "usn-binary-deleted");
        Assert.Equal("notice", usnIndicator.Severity);
        Assert.Equal(new[] { 2 }, usnIndicator.EvidenceIndexes);

        var tempIndicator = Assert.Single(analysis.Indicators, i => i.Code == "temp-executable-artifact");
        Assert.Equal("notice", tempIndicator.Severity);
        Assert.Equal(new[] { 4 }, tempIndicator.EvidenceIndexes);

        var legacyAnalysis = EvidenceAnalysis.Create(Report("0.5.0", usnDeleted));
        Assert.DoesNotContain(legacyAnalysis.Indicators, i => i.Code == "usn-binary-deleted");
    }

    [Fact]
    public void Usn_detailed_parsing_and_powershell_signal_sanitization_work()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        var nameBytes = Encoding.Unicode.GetBytes("sample.dll");
        var rec = new byte[60 + nameBytes.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(rec, (uint)rec.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(4), 2);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(32), past.ToFileTime());
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(40), 0x80000201u);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(52), 0x2u);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(56), (ushort)nameBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(58), 60);
        nameBytes.CopyTo(rec.AsSpan(60));

        var basicUsn = ArtifactParsing.UsnRecord(rec);
        var detailedUsn = ArtifactParsing.UsnRecordDetailed(rec);
        Assert.NotNull(basicUsn);
        Assert.NotNull(detailedUsn);
        Assert.Equal("file-deleted", basicUsn!.Value.Change);
        Assert.Equal("80000201", detailedUsn!.Value.ReasonHex);
        Assert.Equal("deleted-overwritten-hidden", detailedUsn.Value.DetailTokens);

        Assert.Equal("Set-MpPreference", PowerShellSignalClassifier.ExtractPrimaryCommand("Set-MpPreference -DisableRealtimeMonitoring $true"));
        Assert.Equal("Invoke-WebRequest", PowerShellSignalClassifier.ExtractPrimaryCommand("$x = Invoke-WebRequest 'https://example.invalid'; iex $x"));
        var preview = PowerShellSignalClassifier.SanitizePreview("Invoke-RestMethod\t'https://discord.com/api/webhooks/12345/superSecret'\r\n-Method Post");
        Assert.NotNull(preview);
        Assert.DoesNotContain("superSecret", preview, StringComparison.Ordinal);
        Assert.Contains("[redacted-webhook]", preview, StringComparison.Ordinal);
        Assert.DoesNotContain(preview!, char.IsControl);
        var longPreview = PowerShellSignalClassifier.SanitizePreview(new string('A', 600));
        Assert.True(longPreview!.Length <= 450);
    }

    [Fact]
    public void Forensic_service_tamper_byovd_inline_hook_and_recycle_bin_emit_indicators()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-15);

        var pca = new Evidence("amcache-history", "collected", "pca-app-launch")
        {
            Name = "loader.exe",
            FullPath = @"C:\Users\test\Desktop\loader.exe",
            ObservedAt = past,
            Provenance = "windows-pca-launch"
        };
        var radar = new Evidence("amcache-history", "collected", "radar-heap-diagnosed")
        {
            Name = "SampleApp.exe",
            ObservedAt = past,
            Provenance = "windows-radar-heap"
        };
        var mui = new Evidence("amcache-history", "collected", "muicache-entry")
        {
            Name = "injector.exe",
            FullPath = @"C:\Temp\injector.exe",
            Provenance = "windows-muicache-registry"
        };
        var appSwitched = new Evidence("userassist-history", "collected", "app-switched")
        {
            Name = "menu.exe",
            FullPath = @"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\menu.exe",
            RunCount = 4,
            Provenance = "windows-feature-appswitched"
        };
        var recycleExe = new Evidence("download-history", "collected", "recycle-bin-deleted")
        {
            Name = "mod.dll",
            FullPath = @"C:\Users\test\Downloads\mod.dll",
            SizeBytes = 65536,
            ObservedAt = past,
            Provenance = "windows-recycle-bin"
        };
        var recycleArchive = new Evidence("download-history", "collected", "recycle-bin-deleted")
        {
            Name = "backup.zip",
            FullPath = @"C:\Users\test\Downloads\backup.zip",
            SizeBytes = 1024,
            ObservedAt = past,
            Provenance = "windows-recycle-bin"
        };
        var svcStopped = new Evidence("log-cleaner-traces", "collected", "service-stopped")
        {
            Name = "SysMain",
            FullPath = "Telemetry service (SysMain) disabled (Start=4)",
            Provenance = "windows-service-tamper"
        };
        var svcRestarted = new Evidence("log-cleaner-traces", "collected", "service-restarted-recently")
        {
            Name = "EventLog",
            ObservedAt = past,
            FullPath = "Telemetry service (EventLog, PID 1234) restarted recently after boot",
            Provenance = "windows-service-tamper"
        };
        var byovd = new Evidence("log-cleaner-traces", "collected", "vulnerable-driver-trace")
        {
            Name = "iqvw64e.sys",
            FullPath = @"\??\C:\Users\test\AppData\Local\Temp\iqvw64e.sys",
            Provenance = "windows-kernel-driver"
        };
        var inlineHook = new Evidence("windows-processes", "collected", "inline-hook-detected")
        {
            Name = "NtQuerySystemInformation",
            FullPath = "Inline hook detected on ntdll.dll!NtQuerySystemInformation (0xE9)",
            Provenance = "windows-ntdll-hook-check"
        };
        var keyauthLocal = new Evidence("log-cleaner-traces", "collected", "cleaner-installed")
        {
            Name = "KeyAuth",
            Provenance = "windows-local-appdata"
        };

        var report = ExtendedReport(
            pca, radar, mui, appSwitched, recycleExe, recycleArchive,
            svcStopped, svcRestarted, byovd, inlineHook, keyauthLocal);

        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal("1.2", analysis.RuleSetVersion);
        Assert.Equal("review_required", analysis.Overall);

        var serviceIndicators = analysis.Indicators.Where(i => i.Code == "forensic-service-tamper").ToArray();
        Assert.Equal(2, serviceIndicators.Length);
        Assert.All(serviceIndicators, i => Assert.Equal("review", i.Severity));
        Assert.Equal(new[] { 6 }, serviceIndicators[0].EvidenceIndexes);
        Assert.Equal(new[] { 7 }, serviceIndicators[1].EvidenceIndexes);

        var byovdIndicator = Assert.Single(analysis.Indicators, i => i.Code == "byovd-driver-trace");
        Assert.Equal("review", byovdIndicator.Severity);
        Assert.Equal(new[] { 8 }, byovdIndicator.EvidenceIndexes);

        var hookIndicator = Assert.Single(analysis.Indicators, i => i.Code == "ntdll-inline-hook");
        Assert.Equal("review", hookIndicator.Severity);
        Assert.Equal(new[] { 9 }, hookIndicator.EvidenceIndexes);

        var recycleIndicator = Assert.Single(analysis.Indicators, i => i.Code == "recycle-bin-executable");
        Assert.Equal("notice", recycleIndicator.Severity);
        Assert.Equal(new[] { 4 }, recycleIndicator.EvidenceIndexes);

        var legacyAnalysis = EvidenceAnalysis.Create(Report("0.5.0", inlineHook));
        Assert.DoesNotContain(legacyAnalysis.Indicators, i => i.Code == "ntdll-inline-hook");
    }

    [Fact]
    public void System_utility_tool_detection_emits_informational_notices_without_duplicating_log_cleaner()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-10);
        var amcacheCe = new Evidence("amcache-history", "collected", "application-file")
        {
            Name = "cheatengine-x86_64.exe",
            Provenance = "windows-amcache-hive",
            ObservedAt = past,
            FullPath = @"C:\Program Files\Cheat Engine 7.5\cheatengine-x86_64.exe"
        };
        var bamAutoHotkey = new Evidence("windows-bam-dam", "collected", "execution-record")
        {
            Name = "AutoHotkeyU64.exe",
            Provenance = "windows-bam-registry",
            ObservedAt = past,
            FullPath = @"\Device\HarddiskVolume3\Tools\AutoHotkeyU64.exe"
        };
        var uaWireshark = new Evidence("userassist-history", "collected", "gui-launch")
        {
            Name = "Wireshark.exe",
            Provenance = "windows-userassist-registry",
            RunCount = 3,
            ObservedAt = past,
            FullPath = @"C:\Program Files\Wireshark\Wireshark.exe"
        };
        var cleanerSystemInformer = new Evidence("log-cleaner-traces", "collected", "cleaner-installed")
        {
            Name = "SystemInformer",
            Provenance = "windows-uninstall-registry"
        };
        var benignApp = new Evidence("windows-processes", "collected", "process")
        {
            Name = "notepad.exe",
            Provenance = "windows-process-api",
            ObservedAt = past,
            FullPath = @"C:\Windows\System32\notepad.exe"
        };

        var extendedReport = ExtendedReport(
            amcacheCe, bamAutoHotkey, uaWireshark,
            cleanerSystemInformer, benignApp);

        var analysis = EvidenceAnalysis.Create(extendedReport);
        Assert.Equal("1.2", analysis.RuleSetVersion);

        var toolIndicators = analysis.Indicators.Where(i => i.Code == "system-utility-tool").ToArray();
        Assert.Equal(3, toolIndicators.Length);

        var cleanerIndicator = Assert.Single(analysis.Indicators, i => i.EvidenceIndexes.Contains(3));
        Assert.Equal("log-cleaner-installed", cleanerIndicator.Code);
        Assert.DoesNotContain(analysis.Indicators, i => i.EvidenceIndexes.Contains(4));
    }

    [Fact]
    public void Notice_only_utility_across_collected_18_source_report_yields_informational_notices()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-10);
        var fiddlerShim = new Evidence("shimcache-history", "collected", "execution-path")
        {
            Name = "Fiddler.exe",
            Provenance = "windows-shimcache-registry",
            ObservedAt = past,
            FullPath = @"C:\Users\test\AppData\Local\Programs\Fiddler\Fiddler.exe"
        };
        var now = DateTimeOffset.UtcNow;
        var allCollected = new ScanReport(2, Scope.Version, now, now, [fiddlerShim])
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(id =>
                new CollectorResult(id, "collected", 1, null)).ToArray()
        };
        var noticeAnalysis = EvidenceAnalysis.Create(allCollected);
        var fiddlerIndicator = Assert.Single(noticeAnalysis.Indicators);
        Assert.Equal("system-utility-tool", fiddlerIndicator.Code);
        Assert.Equal("notice", fiddlerIndicator.Severity);
        Assert.Equal("no_indicators", noticeAnalysis.Overall);
        Assert.Equal("Informational Notices", noticeAnalysis.Title);
    }
}
