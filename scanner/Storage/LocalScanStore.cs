using System.IO;
using System.Text.Json;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.SystemTools;
using Fosheptic.Wire;

namespace Fosheptic.Scanner.Storage;

internal sealed record StoredScanSummary(
    string Id,
    DateTimeOffset CreatedAt,
    double DurationMs,
    string MachineName,
    string Verdict,
    string VerdictTitle,
    string Summary,
    int RiskScore,
    int EvidenceCount,
    int IndicatorCount,
    int AssessedCollectors,
    int TotalCollectors,
    string FilePath);

internal sealed record StoredScanRecord(
    string Id,
    DateTimeOffset CreatedAt,
    double DurationMs,
    string MachineName,
    string Verdict,
    string VerdictTitle,
    string Summary,
    int EvidenceCount,
    int IndicatorCount,
    int AssessedCollectors,
    int TotalCollectors,
    ScanReport Report,
    EvidenceAnalysis Analysis)
{
    public int RiskScore { get; init; }
}

internal sealed class LocalScanStore
{
    internal const int MaxStoredScans = 30;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    internal string StorageDirectory { get; }

    internal LocalScanStore(string? directory = null)
    {
        StorageDirectory = string.IsNullOrWhiteSpace(directory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "scans")
            : directory;
    }

    internal StoredScanRecord Save(
        ScanReport report,
        EvidenceAnalysis analysis,
        double durationMs,
        int? riskScore = null,
        string? verdict = null,
        string? verdictTitle = null,
        string? summary = null)
    {
        Directory.CreateDirectory(StorageDirectory);
        var created = report.FinishedAt == default ? DateTimeOffset.UtcNow : report.FinishedAt;
        var id = $"{created.ToUniversalTime():yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}";

        SmartTriageResult? computedTriage = null;
        if (riskScore is null || verdict is null || verdictTitle is null || summary is null)
            computedTriage = SmartTriage.Evaluate(report, analysis);

        var finalRisk = riskScore ?? computedTriage!.RiskScore;
        var finalVerdict = verdict ?? analysis.Overall;
        var finalTitle = verdictTitle ?? computedTriage?.VerdictLabel ?? analysis.Title;
        var finalSummary = summary ?? analysis.Summary;

        var record = new StoredScanRecord(
            id,
            created,
            Math.Round(Math.Max(0, durationMs), 1),
            Environment.MachineName,
            finalVerdict,
            finalTitle,
            finalSummary,
            report.Evidence?.Length ?? 0,
            analysis.Indicators?.Length ?? 0,
            analysis.AssessedSources,
            analysis.TotalSources,
            report,
            analysis)
        {
            RiskScore = finalRisk
        };

        var targetPath = PathForId(id);
        WriteAtomicJson(targetPath, record);
        PruneOldScans();
        return record;
    }

    internal IReadOnlyList<StoredScanSummary> ListSummaries()
    {
        if (!Directory.Exists(StorageDirectory)) return [];
        var list = new List<StoredScanSummary>();
        foreach (var file in Directory.EnumerateFiles(StorageDirectory, "*.json"))
        {
            try
            {
                using var stream = File.OpenRead(file);
                var rec = JsonSerializer.Deserialize<StoredScanRecord>(stream, JsonOptions);
                if (rec is null || string.IsNullOrWhiteSpace(rec.Id) || rec.Report is null) continue;
                list.Add(new(
                    rec.Id,
                    rec.CreatedAt,
                    rec.DurationMs,
                    rec.MachineName ?? "",
                    rec.Verdict ?? "unknown",
                    rec.VerdictTitle ?? "",
                    rec.Summary ?? "",
                    rec.RiskScore,
                    rec.EvidenceCount,
                    rec.IndicatorCount,
                    rec.AssessedCollectors,
                    rec.TotalCollectors,
                    file));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
        }
        return list.OrderByDescending(s => s.CreatedAt).ThenByDescending(s => s.Id, StringComparer.Ordinal).ToList();
    }

    internal StoredScanRecord? Load(string id)
    {
        if (!IsSafeId(id)) return null;
        var path = PathForId(id);
        if (!File.Exists(path)) return null;
        try
        {
            using var stream = File.OpenRead(path);
            return JsonSerializer.Deserialize<StoredScanRecord>(stream, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    internal bool Delete(string id)
    {
        if (!IsSafeId(id)) return false;
        var path = PathForId(id);
        if (!File.Exists(path)) return false;
        try
        {
            File.Delete(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static string BuildClearedLogKey(string? source, string? name, string? fullPath, string? value = null) =>
        FindingCleaner.BuildClearedLogKey(source, name, fullPath, value);

    internal int RemoveItemsFromAllStoredScans(IReadOnlyCollection<string> normalizedKeys)
    {
        if (normalizedKeys is null || normalizedKeys.Count == 0 || !Directory.Exists(StorageDirectory))
            return 0;

        var keySet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in normalizedKeys)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var trimmed = raw.Trim();
            keySet.Add(trimmed);
            keySet.Add(trimmed.Replace('/', '\\'));
        }

        if (keySet.Count == 0)
            return 0;

        var updatedCount = 0;

        foreach (var file in Directory.EnumerateFiles(StorageDirectory, "*.json"))
        {
            try
            {
                StoredScanRecord? rec;
                using (var stream = File.OpenRead(file))
                {
                    rec = JsonSerializer.Deserialize<StoredScanRecord>(stream, JsonOptions);
                }

                if (rec is null || string.IsNullOrWhiteSpace(rec.Id) || rec.Report is null)
                    continue;

                var oldEvidence = rec.Report.Evidence ?? [];
                var keptEvidence = new List<Evidence>(oldEvidence.Length);
                var oldToNewIndex = new Dictionary<int, int>(oldEvidence.Length);
                var removedAnyEvidence = false;

                for (var i = 0; i < oldEvidence.Length; i++)
                {
                    var e = oldEvidence[i];
                    if (MatchesClearedKey(e, keySet))
                    {
                        removedAnyEvidence = true;
                        continue;
                    }

                    oldToNewIndex[i] = keptEvidence.Count;
                    keptEvidence.Add(e);
                }

                var oldIndicators = rec.Analysis?.Indicators ?? [];
                var keptIndicators = new List<EvidenceIndicator>(oldIndicators.Length);
                var removedAnyIndicator = false;

                foreach (var ind in oldIndicators)
                {
                    if (MatchesClearedIndicator(ind, keySet))
                    {
                        removedAnyIndicator = true;
                        continue;
                    }

                    var oldIdxs = ind.EvidenceIndexes ?? [];
                    if (oldIdxs.Length > 0)
                    {
                        var mapped = oldIdxs
                            .Where(idx => oldToNewIndex.ContainsKey(idx))
                            .Select(idx => oldToNewIndex[idx])
                            .ToArray();

                        if (mapped.Length == 0)
                        {
                            removedAnyIndicator = true;
                            continue;
                        }

                        if (mapped.Length != oldIdxs.Length)
                            removedAnyIndicator = true;

                        keptIndicators.Add(ind with { EvidenceIndexes = mapped });
                    }
                    else
                    {
                        keptIndicators.Add(ind);
                    }
                }

                if (!removedAnyEvidence && !removedAnyIndicator)
                    continue;

                var updatedReport = rec.Report with { Evidence = keptEvidence.ToArray() };
                var recomputedAnalysis = EvidenceAnalysis.Create(updatedReport);
                var finalAnalysis = rec.Analysis is not null
                    ? rec.Analysis with
                    {
                        Indicators = keptIndicators.ToArray(),
                        Overall = recomputedAnalysis.Overall,
                        Title = recomputedAnalysis.Title,
                        Summary = recomputedAnalysis.Summary
                    }
                    : recomputedAnalysis;

                var triage = SmartTriage.Evaluate(updatedReport, finalAnalysis);
                var updatedRecord = rec with
                {
                    EvidenceCount = keptEvidence.Count,
                    IndicatorCount = finalAnalysis.Indicators.Length,
                    Verdict = finalAnalysis.Overall,
                    VerdictTitle = triage.VerdictLabel,
                    Summary = finalAnalysis.Summary,
                    Report = updatedReport,
                    Analysis = finalAnalysis,
                    RiskScore = triage.RiskScore
                };

                WriteAtomicJson(file, updatedRecord);
                updatedCount++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                // Skip unreadable/corrupt scan record files safely.
            }
        }

        return updatedCount;
    }

    private static bool MatchesClearedKey(Evidence e, HashSet<string> keySet)
    {
        if (!string.IsNullOrWhiteSpace(e.Name) && keySet.Contains(e.Name.Trim()))
            return true;

        if (!string.IsNullOrWhiteSpace(e.FullPath))
        {
            var normPath = e.FullPath.Trim().Replace('/', '\\');
            if (keySet.Contains(normPath))
                return true;
        }

        if (!string.IsNullOrWhiteSpace(e.Value) && keySet.Contains(e.Value.Trim()))
            return true;

        if (keySet.Contains(BuildClearedLogKey(e.Source, e.Name, e.FullPath, e.Value)))
            return true;

        if (keySet.Contains(FindingCleaner.BuildClearedLogKey(e.Source, e.Name, e.FullPath)))
            return true;

        if (keySet.Contains(FindingCleaner.BuildTraceKey(e.FullPath, e.Name, e.Source)))
            return true;

        return false;
    }

    private static bool MatchesClearedIndicator(EvidenceIndicator ind, HashSet<string> keySet) =>
        (!string.IsNullOrWhiteSpace(ind.Title) && keySet.Contains(ind.Title.Trim())) ||
        (!string.IsNullOrWhiteSpace(ind.Code) && keySet.Contains(ind.Code.Trim()));

    internal void ExportToFile(StoredScanRecord record, string path)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("Geçerli bir dosya yolu belirtin.", nameof(path));
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        WriteAtomicJson(path, record);
    }

    internal StoredScanRecord ImportFromFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new FileNotFoundException("İçe aktarılacak tarama JSON dosyası bulunamadı.", path);

        var json = File.ReadAllText(path);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Geçersiz tarama JSON biçimi.");

        // 1. Native StoredScanRecord shape
        if (HasProperty(root, "report", out var reportEl) && reportEl.ValueKind == JsonValueKind.Object)
        {
            var report = reportEl.Deserialize<ScanReport>(JsonOptions)
                ?? throw new InvalidDataException("Rapor verisi okunamadı.");
            if (report.Evidence is null)
                throw new InvalidDataException("Rapor kanıt dizisi eksik.");

            EvidenceAnalysis? analysis = null;
            if (HasProperty(root, "analysis", out var analysisEl) && analysisEl.ValueKind == JsonValueKind.Object)
                analysis = analysisEl.Deserialize<EvidenceAnalysis>(JsonOptions);
            analysis ??= EvidenceAnalysis.Create(report);

            var triage = SmartTriage.Evaluate(report, analysis);
            var id = GetString(root, "id");
            if (!IsSafeId(id))
                id = $"import-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}";

            var created = GetDate(root, "createdAt") ?? (report.FinishedAt == default ? DateTimeOffset.UtcNow : report.FinishedAt);
            var duration = GetDouble(root, "durationMs") ?? Math.Max(0, (report.FinishedAt - report.StartedAt).TotalMilliseconds);
            var machine = GetString(root, "machineName") ?? "İçe Aktarılan";
            var riskScore = GetInt(root, "riskScore") ?? triage.RiskScore;
            var verdict = GetString(root, "verdict") ?? analysis.Overall;
            var verdictTitle = GetString(root, "verdictTitle") ?? triage.VerdictLabel;
            var summary = GetString(root, "summary") ?? analysis.Summary;

            return new StoredScanRecord(
                id!,
                created,
                Math.Round(duration, 1),
                machine,
                verdict,
                verdictTitle,
                summary,
                report.Evidence.Length,
                analysis.Indicators.Length,
                analysis.AssessedSources,
                analysis.TotalSources,
                report,
                analysis)
            {
                RiskScore = riskScore
            };
        }

        // 2. Raw ScanReport JSON shape
        if (HasProperty(root, "evidence", out var evEl) && evEl.ValueKind == JsonValueKind.Array)
        {
            var report = JsonSerializer.Deserialize<ScanReport>(json, JsonOptions)
                ?? throw new InvalidDataException("Ham tarama raporu okunamadı.");
            var analysis = EvidenceAnalysis.Create(report);
            var triage = SmartTriage.Evaluate(report, analysis);
            var created = report.FinishedAt == default ? DateTimeOffset.UtcNow : report.FinishedAt;
            var duration = Math.Max(0, (report.FinishedAt - report.StartedAt).TotalMilliseconds);
            var id = $"import-{created.ToUniversalTime():yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}";

            return new StoredScanRecord(
                id,
                created,
                Math.Round(duration, 1),
                "İçe Aktarılan",
                analysis.Overall,
                triage.VerdictLabel,
                analysis.Summary,
                report.Evidence?.Length ?? 0,
                analysis.Indicators.Length,
                analysis.AssessedSources,
                analysis.TotalSources,
                report,
                analysis)
            {
                RiskScore = triage.RiskScore
            };
        }

        throw new InvalidDataException("File does not contain a valid FOSHEPTIC scan report.");
    }

    private string PathForId(string id) => Path.Combine(StorageDirectory, id + ".json");

    private static bool IsSafeId(string? id) =>
        !string.IsNullOrWhiteSpace(id) &&
        id.Length <= 80 &&
        id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static void WriteAtomicJson<T>(string path, T value)
    {
        var tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }

    private void PruneOldScans()
    {
        try
        {
            var summaries = ListSummaries();
            if (summaries.Count <= MaxStoredScans) return;
            foreach (var old in summaries.Skip(MaxStoredScans))
            {
                try { File.Delete(old.FilePath); } catch { }
            }
        }
        catch { }
    }

    private static bool HasProperty(JsonElement obj, string name, out JsonElement value)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }
        value = default;
        return false;
    }

    private static string? GetString(JsonElement obj, string name) =>
        HasProperty(obj, name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static int? GetInt(JsonElement obj, string name) =>
        HasProperty(obj, name, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var v) ? v : null;

    private static double? GetDouble(JsonElement obj, string name) =>
        HasProperty(obj, name, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out var v) ? v : null;

    private static DateTimeOffset? GetDate(JsonElement obj, string name) =>
        HasProperty(obj, name, out var el) && el.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(el.GetString(), out var d) ? d : null;
}
