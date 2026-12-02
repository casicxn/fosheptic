using System.Text.Json;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class AdvancedEvidenceTests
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

    private static Evidence File(string signature) => new("user-files", "collected", "executable")
    {
        Name = "example.dll",
        Provenance = "user-profile-scan",
        SizeBytes = 1024,
        ObservedAt = DateTimeOffset.UtcNow.AddMinutes(-1),
        Sha256 = new string('A', 64),
        Signature = signature
    };

    private static Evidence Startup(string provenance = "windows-run-registry") => new("windows-autoruns", "collected", "autorun-entry")
    {
        Name = "example.exe",
        Provenance = provenance,
        Signature = "unsigned",
        LocationClass = "temporary"
    };

    private static Evidence Signal(string value) => new("powershell-metadata", "collected", value)
    {
        Provenance = "windows-powershell-history-file",
        ObservedAt = DateTimeOffset.UtcNow.AddMinutes(-1)
    };

    [Fact]
    public void Digest_mismatch_is_a_review_indicator_with_clear_context()
    {
        var analysis = EvidenceAnalysis.Create(Report(Scope.Version, File("digest-mismatch")));
        var indicator = Assert.Single(analysis.Indicators);
        Assert.Equal("file-digest-mismatch", indicator.Code);
        Assert.Equal("review", indicator.Severity);
        Assert.False(string.IsNullOrWhiteSpace(indicator.Description));
    }

    [Fact]
    public void Advanced_rules_preserve_raw_report_and_link_only_real_evidence_indices()
    {
        var crash = new Evidence("application-events", "collected", "application-crash")
        {
            Name = "SampleApp.exe",
            RelatedName = "example.dll",
            Code = "C0000005",
            Provenance = "windows-wer-report",
            ObservedAt = DateTimeOffset.UtcNow.AddMinutes(-1)
        };
        var report = Report(Scope.Version, File("digest-mismatch"), Startup(), Signal("eventlog-clear"), crash);
        var before = JsonSerializer.Serialize(report);
        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal(before, JsonSerializer.Serialize(report));
        Assert.Equal("1.2", analysis.RuleSetVersion);
        Assert.Contains(analysis.Indicators, i => i.Code == "powershell-eventlog-clear" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "startup-script-context" && i.EvidenceIndexes.SequenceEqual(new[] { 1, 2 }));
        Assert.Contains(analysis.Indicators, i => i.Code == "crash-module-context" && i.EvidenceIndexes.SequenceEqual(new[] { 3, 0 }));
        Assert.All(analysis.Indicators, i => Assert.All(i.EvidenceIndexes, index => Assert.InRange(index, 0, report.Evidence.Length - 1)));
        Assert.DoesNotContain(analysis.Indicators, i => i.Severity == "critical");
        Assert.Equal("review_required", analysis.Overall);
    }

    [Fact]
    public void Encoded_launch_and_unsigned_startup_alone_remain_informational()
    {
        var report = Report(Scope.Version, Signal("encoded-launch"), Startup());
        var analysis = EvidenceAnalysis.Create(report);
        var notice = Assert.Single(analysis.Indicators);
        Assert.Equal("notice", notice.Severity);
        Assert.Equal("powershell-encoded-launch", notice.Code);
        Assert.Equal("coverage_limited", analysis.Overall);
        Assert.Equal("Partial Collector Coverage", analysis.Title);
        Assert.Empty(EvidenceAnalysis.Create(Report(Scope.Version, Startup())).Indicators);
        var legacy = EvidenceAnalysis.Create(Report("0.5.0", File("unsigned") with { Name = "example.asi" }));
        Assert.Equal("1.0", legacy.RuleSetVersion);
        Assert.Single(legacy.Indicators);
        Assert.Equal("unsigned-binary-review", legacy.Indicators[0].Code);
    }
}
