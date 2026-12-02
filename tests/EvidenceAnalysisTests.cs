using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class EvidenceAnalysisTests
{
    private static ScanReport Report(params Evidence[] evidence) => new(2, Scope.Version, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, evidence)
    {
        Collectors = Scope.ExtendedCollectors.Select(id => new CollectorResult(id, "absent", 0, null)).ToArray(),
        Findings = []
    };

    [Fact]
    public void ReviewIndicatorsAreLinkedToEvidenceAndRespectSeverity()
    {
        var report = Report(
            new Evidence("user-files", "collected", "executable") { Name = "plugin.asi", Signature = "unsigned", FullPath = @"C:\Users\demo\Downloads\plugin.asi" },
            new("defender-status", "collected", "disabled") { Name = "RealTimeProtectionEnabled" },
            new("user-files", "collected", "executable") { Name = "library.dll", Signature = "untrusted-offline", FullPath = @"C:\Users\demo\Downloads\library.dll" });

        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal("review_required", analysis.Overall);
        Assert.Contains(analysis.Indicators, i => i.Code == "unsigned-binary-review" && i.Severity == "notice" && i.EvidenceIndexes.SequenceEqual(new[] { 0 }));
        Assert.Contains(analysis.Indicators, i => i.Code == "protection-disabled" && i.Severity == "notice");
        Assert.Contains(analysis.Indicators, i => i.Code == "file-trust-review" && i.Severity == "review" && i.EvidenceIndexes.SequenceEqual(new[] { 2 }));
        Assert.DoesNotContain(analysis.Indicators, i => i.Severity == "critical");
    }

    [Fact]
    public void LegitimateSignedFileAndAbsentSourcesDoNotCreateReviewFinding()
    {
        var analysis = EvidenceAnalysis.Create(Report(new Evidence("user-files", "collected", "executable")
        {
            Name = "helper.dll",
            Signature = "trusted-offline",
            FullPath = @"C:\Program Files\SampleVendor\helper.dll"
        }));
        Assert.Empty(analysis.Indicators);
        Assert.Equal("coverage_limited", analysis.Overall);
        Assert.Equal(0, analysis.AssessedSources);
    }

    [Fact]
    public void RunningInstallRootResolvesLocalUserAppsAndExcludesWindowsAndUncPaths()
    {
        var appDir = Path.Combine(Path.GetTempPath(), "custom-app");
        var exe = Path.Combine(appDir, "SampleApp.exe");
        Assert.Equal(appDir, FileSelection.RunningInstallRoot(exe));
        Assert.Null(FileSelection.RunningInstallRoot(@"C:\Windows\System32\notepad.exe"));
        Assert.Null(FileSelection.RunningInstallRoot(@"\\server\share\SampleApp\SampleApp.exe"));
    }
}
