using System.Diagnostics;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal enum ScanStage { Scanning, Analyzing, Completed }

internal sealed record ScanProgress(int Percent, string Message, ScanStage Stage);

internal static class ScanRunner
{
    internal static async Task<StoredScanRecord> RunAsync(
        Action<ScanProgress>? progress,
        CancellationToken token,
        LocalScanStore? store = null)
    {
        var sw = Stopwatch.StartNew();
        progress?.Invoke(new(2, "Preparing Windows system scan...", ScanStage.Scanning));

        var total = Scope.ExtendedCollectors.Count;

        Task CollectorProgress(int count)
        {
            var message = count switch
            {
                1 => "Inspecting running processes & loaded modules",
                2 => "Scanning user-space & startup executables",
                3 => "Analyzing Windows Prefetch execution history",
                4 => "Auditing Application & WER crash events",
                5 => "Checking Microsoft Defender status & exclusions",
                6 => "Auditing Windows security posture",
                7 => "Reading BAM / DAM execution records",
                8 => "Inspecting USB device history",
                9 => "Scanning startup & Autoruns entries",
                10 => "Analyzing PowerShell logs & command history",
                11 => "Reading NTFS USN file change journal",
                12 => "Scanning Downloads, Desktop & Temp folders",
                13 => "Checking system cleanup tools & kernel drivers",
                14 => "Auditing Windows event log clear records",
                15 => "Inspecting removable drive file activity",
                16 => "Reading Amcache application inventory",
                17 => "Reading ShimCache execution history",
                _ => "Finalizing UserAssist execution trace"
            };
            var percent = 14 + 78 * Math.Clamp(count, 0, total) / Math.Max(1, total);
            progress?.Invoke(new(percent, message, ScanStage.Scanning));
            return Task.CompletedTask;
        }

        var report = await new QuickScan().Collect(
            CollectorProgress,
            token,
            (pct, msg) => progress?.Invoke(new(pct, msg, ScanStage.Scanning)));

        token.ThrowIfCancellationRequested();

        progress?.Invoke(new(95, "Running file classification & anomaly analysis...", ScanStage.Analyzing));
        var (analysis, triage) = await Task.Run(() =>
        {
            var a = EvidenceAnalysis.Create(report);
            var t = SmartTriage.Evaluate(report, a);
            return (a, t);
        }, token);

        token.ThrowIfCancellationRequested();

        progress?.Invoke(new(98, "Saving scan results locally...", ScanStage.Analyzing));
        sw.Stop();
        var targetStore = store ?? new LocalScanStore();
        var saved = await Task.Run(() =>
            targetStore.Save(report, analysis, sw.Elapsed.TotalMilliseconds, triage.RiskScore, analysis.Overall, triage.VerdictLabel, triage.VerdictSummary),
            token);

        progress?.Invoke(new(100, "Scan completed.", ScanStage.Completed));
        return saved;
    }
}
