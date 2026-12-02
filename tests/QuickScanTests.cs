using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class QuickScanTests
{
    [Fact]
    public void Extended_scope_has_18_unique_collectors_with_titles_and_status_labels()
    {
        Assert.Equal(18, Scope.ExtendedCollectors.Count);
        Assert.Equal(18, Scope.ExtendedCollectors.Distinct(StringComparer.Ordinal).Count());

        foreach (var id in Scope.ExtendedCollectors)
        {
            var title = EvidenceAnalysis.TitleFor(id);
            Assert.False(string.IsNullOrWhiteSpace(title));
            Assert.NotEqual(id, title);
        }

        foreach (var status in new[] { "collected", "limited", "absent", "restricted", "unavailable" })
        {
            Assert.False(string.IsNullOrWhiteSpace(EvidenceAnalysis.StatusLabel(status)));
        }
    }

    [Fact]
    public async Task Collect_respects_cancellation_token()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var scan = new QuickScan();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => scan.Collect(_ => Task.CompletedTask, cts.Token));
    }

    [Fact]
    public async Task Collect_completes_all_18_collectors_and_reports_monotonic_progress_on_windows()
    {
        if (!OperatingSystem.IsWindows()) return;

        var progressSteps = new List<int>();
        var scan = new QuickScan();
        var report = await scan.Collect(
            count =>
            {
                progressSteps.Add(count);
                return Task.CompletedTask;
            },
            TestContext.Current.CancellationToken);

        Assert.NotNull(report.Collectors);
        Assert.Equal(18, report.Collectors!.Length);
        Assert.Equal(18, progressSteps.Count);
        Assert.Equal(Enumerable.Range(1, 18), progressSteps);
        Assert.True(report.FinishedAt >= report.StartedAt);

        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal(18, analysis.TotalSources);

        var triage = SmartTriage.Evaluate(report, analysis);
        Assert.InRange(triage.RiskScore, 0, 100);
        Assert.False(string.IsNullOrWhiteSpace(triage.VerdictLabel));
    }
}
