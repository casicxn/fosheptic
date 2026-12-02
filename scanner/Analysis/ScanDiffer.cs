using Fosheptic.Scanner.Storage;
using Fosheptic.Wire;

namespace Fosheptic.Scanner.Analysis;

internal sealed record CollectorStatusDelta(
    string CollectorId,
    string CollectorTitle,
    string BaselineStatus,
    int BaselineCount,
    string TargetStatus,
    int TargetCount);

internal sealed record ScanDiffResult(
    string BaselineId,
    DateTimeOffset BaselineAt,
    string TargetId,
    DateTimeOffset TargetAt,
    int BaselineRiskScore,
    int TargetRiskScore,
    int RiskScoreDelta,
    string BaselineVerdict,
    string TargetVerdict,
    bool VerdictChanged,
    IReadOnlyList<Evidence> AddedEvidence,
    IReadOnlyList<Evidence> RemovedEvidence,
    IReadOnlyList<EvidenceIndicator> NewIndicators,
    IReadOnlyList<EvidenceIndicator> ResolvedIndicators,
    IReadOnlyList<CollectorStatusDelta> CollectorChanges);

internal static class ScanDiffer
{
    internal static ScanDiffResult Compare(StoredScanRecord baseline, StoredScanRecord target)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(target);

        var baseEv = baseline.Report.Evidence ?? [];
        var targEv = target.Report.Evidence ?? [];

        var baseEvSet = new HashSet<string>(baseEv.Select(EvidenceKey), StringComparer.OrdinalIgnoreCase);
        var targEvSet = new HashSet<string>(targEv.Select(EvidenceKey), StringComparer.OrdinalIgnoreCase);

        var added = new List<Evidence>();
        var addedSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in targEv)
        {
            var k = EvidenceKey(e);
            if (!baseEvSet.Contains(k) && addedSeen.Add(k))
                added.Add(e);
        }

        var removed = new List<Evidence>();
        var removedSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in baseEv)
        {
            var k = EvidenceKey(e);
            if (!targEvSet.Contains(k) && removedSeen.Add(k))
                removed.Add(e);
        }

        var baseInds = baseline.Analysis.Indicators ?? [];
        var targInds = target.Analysis.Indicators ?? [];

        var baseIndSet = new HashSet<string>(baseInds.Select(IndicatorKey), StringComparer.OrdinalIgnoreCase);
        var targIndSet = new HashSet<string>(targInds.Select(IndicatorKey), StringComparer.OrdinalIgnoreCase);

        var newInds = targInds.Where(i => !baseIndSet.Contains(IndicatorKey(i))).ToList();
        var resolvedInds = baseInds.Where(i => !targIndSet.Contains(IndicatorKey(i))).ToList();

        var baseCov = (baseline.Analysis.Coverage ?? []).ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var targCov = (target.Analysis.Coverage ?? []).ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var allIds = baseCov.Keys.Union(targCov.Keys, StringComparer.OrdinalIgnoreCase).OrderBy(id => id, StringComparer.OrdinalIgnoreCase);

        var covDeltas = new List<CollectorStatusDelta>();
        foreach (var id in allIds)
        {
            baseCov.TryGetValue(id, out var b);
            targCov.TryGetValue(id, out var t);
            var bs = b?.Status ?? "absent";
            var bc = b?.Count ?? 0;
            var ts = t?.Status ?? "absent";
            var tc = t?.Count ?? 0;
            if (!string.Equals(bs, ts, StringComparison.OrdinalIgnoreCase) || bc != tc)
                covDeltas.Add(new(id, t?.Title ?? b?.Title ?? EvidenceAnalysis.TitleFor(id), bs, bc, ts, tc));
        }

        return new(
            baseline.Id,
            baseline.CreatedAt,
            target.Id,
            target.CreatedAt,
            baseline.RiskScore,
            target.RiskScore,
            target.RiskScore - baseline.RiskScore,
            baseline.VerdictTitle,
            target.VerdictTitle,
            !string.Equals(baseline.Verdict, target.Verdict, StringComparison.OrdinalIgnoreCase),
            added,
            removed,
            newInds,
            resolvedInds,
            covDeltas);
    }

    private static string EvidenceKey(Evidence e) =>
        $"{e.Source}|{e.Value ?? ""}|{e.Name ?? ""}|{e.FullPath ?? ""}|{e.Signature ?? ""}";

    private static string IndicatorKey(EvidenceIndicator i) =>
        $"{i.Code}|{i.Source}|{i.Title}";
}
