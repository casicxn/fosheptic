using System.Globalization;
using System.Windows.Media;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;
using Fosheptic.Wire;

namespace Fosheptic.Scanner.UI;

internal sealed record CollectorHealthVm(
    string Id,
    string Title,
    string StatusLabel,
    int Count,
    string Explanation,
    Brush StatusBg,
    Brush StatusBorder,
    Brush StatusFg);

internal sealed record FindingRowVm(
    string Kind,
    FileClassification Classification,
    string SourceId,
    string SeverityLabel,
    Brush SeverityBg,
    Brush SeverityBorder,
    Brush SeverityFg,
    string ClassificationLabel,
    Brush ClassBg,
    Brush ClassBorder,
    Brush ClassFg,
    string ClassificationReason,
    string Title,
    string WhyDangerous,
    string ActionHint,
    string DetailNote,
    string DetectionMethod,
    string VerifySteps,
    string Path,
    string Publisher,
    string SignatureStatus,
    string Sha256,
    string Provenance,
    string ObservedAtText,
    string SourceLabel,
    string Extension,
    string? VerifyExplorerCmd,
    string? VerifyPsCmd,
    string? VerifyUsnCmd,
    int OccurrenceCount = 1)
{
    public bool HasPath => !string.IsNullOrWhiteSpace(Path);
    public bool HasMultiple => OccurrenceCount > 1;
    public string OccurrenceBadge => OccurrenceCount > 1 ? $"×{OccurrenceCount}" : string.Empty;

    public static FindingRowVm From(TriageFindingItem f)
    {
        var sev = ShellHelpers.GetSeverityVisual(f.Severity);
        var cls = ShellHelpers.GetClassificationVisual(f.Classification.ToString());
        var path = !string.IsNullOrWhiteSpace(f.FullPath) ? f.FullPath : (f.Path ?? string.Empty);
        var cmds = ForensicIntelDb.BuildVerificationCommands(path, f.Title);
        return new FindingRowVm(
            f.Kind,
            f.Classification,
            f.SourceId,
            sev.Label, sev.Bg, sev.Border, sev.Fg,
            string.IsNullOrWhiteSpace(f.ClassificationLabel) ? cls.Label : f.ClassificationLabel,
            cls.Bg, cls.Border, cls.Fg,
            f.ClassificationReason ?? string.Empty,
            f.Title,
            f.WhyDangerous,
            f.ActionHint,
            f.DetailNote,
            f.DetectionMethod,
            f.VerifySteps,
            path,
            string.IsNullOrWhiteSpace(f.Publisher) ? "—" : f.Publisher,
            SmartTriage.SignatureLabel(f.SignatureStatus),
            string.IsNullOrWhiteSpace(f.Sha256) ? "—" : f.Sha256,
            string.IsNullOrWhiteSpace(f.Provenance) ? "—" : f.Provenance,
            f.ObservedAt.HasValue ? ShellHelpers.FormatTimestamp(f.ObservedAt.Value) : "—",
            string.IsNullOrWhiteSpace(f.SourceTitle) ? f.SourceLabel : f.SourceTitle,
            string.IsNullOrWhiteSpace(f.Extension) ? "—" : f.Extension,
            cmds.ExplorerCommand,
            cmds.PowerShellCommand,
            cmds.UsnQueryCommand);
    }

    public static FindingRowVm FromIndicator(EvidenceIndicator ind, int count)
    {
        var sev = ShellHelpers.GetSeverityVisual(ind.Severity);
        var cls = ShellHelpers.GetClassificationVisual("suspicious");
        return new FindingRowVm(
            "indicator",
            FileClassification.Suspicious,
            ind.Source,
            sev.Label, sev.Bg, sev.Border, sev.Fg,
            cls.Label, cls.Bg, cls.Border, cls.Fg,
            ind.Description,
            ind.Title,
            ind.Description,
            UiText.Pick("İlgili toplayıcı kayıtlarını inceleyin.", "Review related collector records."),
            $"{UiText.Pick("Kural", "Rule")}: {ind.Code} · {UiText.Pick("Eşleşen kanıt", "Matched records")}: {count}",
            UiText.Pick("Kural tabanlı sistem değerlendirmesi", "Rule-based system evaluation"),
            UiText.Pick("İlgili kaydın konumunu ve zaman damgasını doğrulayın.", "Verify the path and timestamp of the related record."),
            string.Empty,
            "—",
            "—",
            "—",
            "—",
            "—",
            EvidenceAnalysis.TitleFor(ind.Source),
            "—",
            null, null, null);
    }
}

internal sealed record EvidenceRowVm(
    int Index,
    FileClassification Classification,
    string SourceId,
    string SourceLabel,
    string Title,
    string ValueLabel,
    string Description,
    string Extension,
    string ClassificationLabel,
    Brush ClassBg,
    Brush ClassBorder,
    Brush ClassFg,
    string ClassificationReason,
    string Publisher,
    string SignatureLabel,
    string Sha256,
    string ProvenanceLabel,
    string FullPath,
    string ObservedAtText)
{
    public bool HasPath => !string.IsNullOrWhiteSpace(FullPath);

    public static EvidenceRowVm From(EvidenceRow r)
    {
        var cls = ShellHelpers.GetClassificationVisual(r.Classification.ToString());
        var fullPath = !string.IsNullOrWhiteSpace(r.FullPath) ? r.FullPath : (r.Item.FullPath ?? string.Empty);
        var observed = r.ObservedAt.HasValue
            ? ShellHelpers.FormatTimestamp(r.ObservedAt.Value)
            : (r.Item.ObservedAt.HasValue ? ShellHelpers.FormatTimestamp(r.Item.ObservedAt.Value) : "—");

        return new EvidenceRowVm(
            r.Index,
            r.Classification,
            r.SourceId,
            string.IsNullOrWhiteSpace(r.SourceTitle) ? r.SourceLabel : r.SourceTitle,
            r.Title,
            r.ValueLabel,
            r.Description,
            string.IsNullOrWhiteSpace(r.Extension) ? "—" : r.Extension,
            string.IsNullOrWhiteSpace(r.ClassificationLabel) ? cls.Label : r.ClassificationLabel,
            cls.Bg, cls.Border, cls.Fg,
            r.ClassificationReason ?? string.Empty,
            string.IsNullOrWhiteSpace(r.Publisher) ? "—" : r.Publisher,
            string.IsNullOrWhiteSpace(r.SignatureStatus) ? r.SignatureLabel : SmartTriage.SignatureLabel(r.SignatureStatus),
            string.IsNullOrWhiteSpace(r.Sha256) ? "—" : r.Sha256,
            string.IsNullOrWhiteSpace(r.Provenance) ? r.ProvenanceLabel : r.Provenance,
            fullPath,
            observed);
    }
}

internal sealed record ThirdPartyAppVm(
    string DisplayName,
    string Extension,
    string ClassificationLabel,
    Brush ClassBg,
    Brush ClassBorder,
    Brush ClassFg,
    string ClassificationReason,
    string Publisher,
    string SourcesText,
    string BestPath,
    string Signature,
    string Sha256,
    string Provenance,
    string RunCountText,
    string LastObservedText,
    int Count)
{
    public bool HasPath => !string.IsNullOrWhiteSpace(BestPath);

    public static ThirdPartyAppVm From(ThirdPartyAppGroup g)
    {
        var cls = ShellHelpers.GetClassificationVisual(g.Classification.ToString());
        var sources = string.Join(", ", g.Sources.Select(EvidenceAnalysis.TitleFor).Distinct(StringComparer.OrdinalIgnoreCase));
        var bestPath = !string.IsNullOrWhiteSpace(g.FullPath) ? g.FullPath : (g.BestPath ?? string.Empty);
        return new ThirdPartyAppVm(
            g.DisplayName,
            string.IsNullOrWhiteSpace(g.Extension) ? "—" : g.Extension,
            string.IsNullOrWhiteSpace(g.ClassificationLabel) ? cls.Label : g.ClassificationLabel,
            cls.Bg, cls.Border, cls.Fg,
            g.ClassificationReason ?? string.Empty,
            string.IsNullOrWhiteSpace(g.Publisher) ? "—" : g.Publisher,
            sources,
            bestPath,
            SmartTriage.SignatureLabel(string.IsNullOrWhiteSpace(g.SignatureStatus) ? g.Signature : g.SignatureStatus),
            string.IsNullOrWhiteSpace(g.Sha256) ? "—" : g.Sha256,
            string.IsNullOrWhiteSpace(g.Provenance) ? "—" : g.Provenance,
            g.RunCount.HasValue ? g.RunCount.Value.ToString(CultureInfo.InvariantCulture) : "—",
            g.LastObservedAt.HasValue ? ShellHelpers.FormatTimestamp(g.LastObservedAt.Value) : "—",
            g.Count);
    }
}

internal sealed record UsbDeviceVm(
    string Name,
    string Vendor,
    string VidPidDisplay,
    string RiskBadgeText,
    Brush RiskBg,
    Brush RiskBorder,
    Brush RiskFg,
    string FirstSeen,
    string LastSeen,
    string Summary,
    string Provenance)
{
    public static UsbDeviceVm From(UsbDeviceEntry d)
    {
        (string label, Brush bg, Brush border, Brush fg) badge;
        if (d.IsDmaBridge)
            badge = ShellHelpers.GetSeverityVisual("critical") with { Label = "DMA / FPGA" };
        else if (d.IsSuspiciousHid)
            badge = ShellHelpers.GetSeverityVisual("high") with { Label = UiText.Pick("ŞÜPHELİ HID", "SUSPICIOUS HID") };
        else
            badge = ShellHelpers.GetSeverityVisual("info") with { Label = "NORMAL" };

        return new UsbDeviceVm(
            d.Item.Name ?? "USB Device",
            d.Vendor,
            string.IsNullOrWhiteSpace(d.VidPidDisplay) ? "—" : d.VidPidDisplay,
            badge.label, badge.bg, badge.border, badge.fg,
            string.IsNullOrWhiteSpace(d.FirstSeenDisplay) ? "—" : d.FirstSeenDisplay,
            string.IsNullOrWhiteSpace(d.LastSeenDisplay) ? "—" : d.LastSeenDisplay,
            d.Summary,
            d.ProvenanceText);
    }
}

internal sealed record ExternalActivityVm(
    string TypeLabel,
    string NameOrDrive,
    string Extension,
    string FullPath,
    string ObservedAtText)
{
    public bool HasPath => !string.IsNullOrWhiteSpace(FullPath);

    public static ExternalActivityVm From(ExternalDriveActivityEntry e) =>
        new(
            e.TypeLabel,
            e.NameOrDrive,
            string.IsNullOrWhiteSpace(e.Extension) ? "—" : e.Extension,
            e.FullPath ?? string.Empty,
            e.ObservedAt.HasValue ? ShellHelpers.FormatTimestamp(e.ObservedAt.Value) : "—");
}

internal sealed record IntelSignatureVm(
    string Id,
    string Name,
    string Category,
    string CategoryLabel,
    string SeverityLabel,
    Brush SeverityBg,
    Brush SeverityBorder,
    Brush SeverityFg,
    string AliasesText,
    string ExtensionsText,
    string CollectorsText,
    string Description,
    string DetectionMethod,
    string VerifySteps)
{
    public static IntelSignatureVm From(IntelSignature s)
    {
        var sev = ShellHelpers.GetSeverityVisual(s.Severity);
        return new IntelSignatureVm(
            s.Id,
            s.Name,
            s.Category,
            s.CategoryLabel,
            sev.Label, sev.Bg, sev.Border, sev.Fg,
            string.Join(", ", s.Aliases),
            string.Join(" ", s.Extensions),
            string.Join(", ", s.Collectors.Select(EvidenceAnalysis.TitleFor)),
            s.Description,
            s.DetectionMethod,
            s.VerifySteps);
    }
}

internal sealed record ScanHistoryItemVm(
    string Id,
    string DisplayLabel,
    string CreatedAtText,
    string DurationText,
    string MachineName,
    string VerdictLabel,
    Brush VerdictBg,
    Brush VerdictBorder,
    Brush VerdictFg,
    int RiskScore,
    int EvidenceCount,
    int IndicatorCount,
    string CollectorsText,
    string Summary,
    string FilePath)
{
    public override string ToString() => DisplayLabel;

    public static ScanHistoryItemVm From(StoredScanSummary s)
    {
        var v = ShellHelpers.GetVerdictVisual(s.Verdict);
        var label = string.IsNullOrWhiteSpace(s.VerdictTitle) ? v.Label : s.VerdictTitle;
        var ts = ShellHelpers.FormatTimestamp(s.CreatedAt);
        var unit = UiText.Pick("kayıt", "items");
        return new ScanHistoryItemVm(
            s.Id,
            $"{ts} · {label} ({s.EvidenceCount} {unit})",
            ts,
            ShellHelpers.FormatDuration(s.DurationMs),
            s.MachineName,
            label, v.Bg, v.Border, v.Fg,
            s.RiskScore,
            s.EvidenceCount,
            s.IndicatorCount,
            $"{s.AssessedCollectors}/{s.TotalCollectors}",
            s.Summary,
            s.FilePath);
    }
}

internal sealed record CollectorOptionVm(string Id, string Label)
{
    public override string ToString() => Label;
}

internal sealed record CategoryOptionVm(string Key, string Label)
{
    public override string ToString() => Label;
}

internal sealed record DiffEvidenceVm(
    string ChangeLabel,
    Brush ChangeBg,
    Brush ChangeBorder,
    Brush ChangeFg,
    string SourceLabel,
    string Name,
    string ValueLabel,
    string FullPath)
{
    public static DiffEvidenceVm From(Evidence e, bool added)
    {
        var vis = added
            ? ShellHelpers.GetCollectorStatusVisual("ok") with { Label = UiText.Pick("EKLENDİ", "ADDED") }
            : ShellHelpers.GetSeverityVisual("high") with { Label = UiText.Pick("KALDIRILDI", "REMOVED") };
        return new DiffEvidenceVm(
            vis.Label, vis.Bg, vis.Border, vis.Fg,
            EvidenceAnalysis.TitleFor(e.Source),
            e.Name ?? "—",
            SmartTriage.ValueLabel(e.Value),
            e.FullPath ?? "—");
    }
}

internal sealed record CollectorDeltaVm(
    string CollectorTitle,
    string BaselineText,
    string TargetText,
    string DeltaText)
{
    public static CollectorDeltaVm From(CollectorStatusDelta d)
    {
        var delta = d.TargetCount - d.BaselineCount;
        var sign = delta > 0 ? "+" : string.Empty;
        return new CollectorDeltaVm(
            d.CollectorTitle,
            $"{EvidenceAnalysis.StatusLabel(d.BaselineStatus)} ({d.BaselineCount})",
            $"{EvidenceAnalysis.StatusLabel(d.TargetStatus)} ({d.TargetCount})",
            $"{sign}{delta}");
    }
}

internal sealed class CacheCategoryVm
{
    public bool IsSelected { get; set; }
    public bool IsProtected { get; init; }
    public string Id { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public int FileCount { get; init; }
    public string ExistsText { get; init; } = string.Empty;

    public static CacheCategoryVm From(CacheCategoryPreview c, bool isProtected = false) =>
        new()
        {
            IsSelected = c.Exists && c.Bytes > 0 && !isProtected,
            IsProtected = isProtected,
            Id = c.Id,
            Label = c.Label,
            Description = c.Description,
            Path = c.Path,
            SizeText = ShellHelpers.FormatBytes(c.Bytes),
            FileCount = c.FileCount,
            ExistsText = isProtected
                ? UiText.Pick("Korunuyor", "Protected")
                : (c.Exists ? UiText.Pick("Mevcut", "Present") : UiText.Pick("Yok", "Absent"))
        };
}

internal sealed record StartupEntryVm(
    StartupEntry Entry,
    string Name,
    string Scope,
    string StatusLabel,
    Brush StatusBg,
    Brush StatusBorder,
    Brush StatusFg,
    string SignatureLabel,
    Brush SigBg,
    Brush SigBorder,
    Brush SigFg,
    string Command)
{
    public static StartupEntryVm From(StartupEntry e)
    {
        var st = e.Enabled
            ? ShellHelpers.GetCollectorStatusVisual("ok") with { Label = UiText.Pick("ETKİN", "ENABLED") }
            : ShellHelpers.GetCollectorStatusVisual("absent") with { Label = UiText.Pick("DEVRE DIŞI", "DISABLED") };

        var sigStr = SmartTriage.SignatureLabel(e.SignatureStatus);
        var sigVis = (e.SignatureStatus ?? string.Empty).ToLowerInvariant() switch
        {
            "trusted-offline" or "signed" or "valid" => ShellHelpers.GetCollectorStatusVisual("ok"),
            "unsigned" or "untrusted-offline" or "digest-mismatch" => ShellHelpers.GetSeverityVisual("medium"),
            _ => ShellHelpers.GetCollectorStatusVisual("absent")
        };

        return new StartupEntryVm(
            e,
            e.Name,
            e.RegistryRoot,
            st.Label, st.Bg, st.Border, st.Fg,
            sigStr, sigVis.Bg, sigVis.Border, sigVis.Fg,
            e.Command);
    }
}

internal sealed record DiskHealthVm(
    string Name,
    string VolumeLabel,
    string Format,
    string FreeText,
    string TotalText,
    string UsedPercentText)
{
    public static DiskHealthVm From(DiskHealthInfo d) =>
        new(
            d.Name,
            string.IsNullOrWhiteSpace(d.VolumeLabel) ? "—" : d.VolumeLabel,
            d.DriveFormat,
            $"{d.FreeGb.ToString("0.0", CultureInfo.InvariantCulture)} GB",
            $"{d.TotalGb.ToString("0.0", CultureInfo.InvariantCulture)} GB",
            $"{d.UsedPercent.ToString("0.0", CultureInfo.InvariantCulture)}%");
}

// =========================================================================
// V0.9.0 DEEP INSPECT, S.M.A.R.T., CLEANERS, PRIVACY, BASELINE & ALLOWLIST VMs
// =========================================================================

internal sealed record SmartDiskVm(
    string Model,
    string MediaBusText,
    string HealthStatus,
    Brush HealthBg,
    Brush HealthBorder,
    Brush HealthFg,
    string TempText,
    string WearText,
    string PowerOnText,
    string ErrorsText,
    string WarningSummary)
{
    public static SmartDiskVm From(SmartDiskSnapshot s)
    {
        var healthy = string.Equals(s.HealthStatus, "Healthy", StringComparison.OrdinalIgnoreCase);
        var warn = string.Equals(s.HealthStatus, "Warning", StringComparison.OrdinalIgnoreCase);
        var vis = healthy
            ? ShellHelpers.GetCollectorStatusVisual("ok") with { Label = s.HealthStatus }
            : warn
                ? ShellHelpers.GetSeverityVisual("medium") with { Label = s.HealthStatus }
                : ShellHelpers.GetSeverityVisual("high") with { Label = string.IsNullOrWhiteSpace(s.HealthStatus) ? "Unknown" : s.HealthStatus };

        var temp = s.TemperatureC.HasValue ? $"{s.TemperatureC.Value} °C" : "—";
        var wear = s.WearPercent.HasValue ? $"{s.WearPercent.Value}%" : "—";
        var poh = s.PowerOnHours.HasValue ? $"{s.PowerOnHours.Value}h" : "—";
        var errs = (s.ReadErrorsTotal.HasValue || s.WriteErrorsTotal.HasValue)
            ? $"R:{s.ReadErrorsTotal ?? 0} / W:{s.WriteErrorsTotal ?? 0}"
            : "—";

        return new SmartDiskVm(
            string.IsNullOrWhiteSpace(s.Model) ? "Physical Disk" : s.Model,
            $"{s.MediaType} · {s.BusType}",
            vis.Label, vis.Bg, vis.Border, vis.Fg,
            temp, wear, poh, errs,
            string.IsNullOrWhiteSpace(s.WarningSummary) ? "—" : s.WarningSummary);
    }
}

internal sealed record LiveNetConnVm(
    string Protocol,
    string LocalEndpoint,
    string RemoteEndpoint,
    string State,
    int Pid,
    string ProcessName,
    string ClassificationLabel,
    Brush ClassBg,
    Brush ClassBorder,
    Brush ClassFg,
    string ExecutablePath,
    string SignatureStatus,
    string Publisher)
{
    public static LiveNetConnVm From(NetworkConnectionEntry c)
    {
        var cls = ShellHelpers.GetClassificationVisual(c.Classification.ToString());
        return new LiveNetConnVm(
            c.Protocol,
            $"{c.LocalAddress}:{c.LocalPort}",
            string.IsNullOrWhiteSpace(c.RemoteAddress) ? "—" : $"{c.RemoteAddress}:{c.RemotePort}",
            string.IsNullOrWhiteSpace(c.State) ? "—" : c.State,
            c.Pid,
            string.IsNullOrWhiteSpace(c.ProcessName) ? $"PID {c.Pid}" : c.ProcessName,
            string.IsNullOrWhiteSpace(c.ClassificationLabel) ? cls.Label : c.ClassificationLabel,
            cls.Bg, cls.Border, cls.Fg,
            c.ExecutablePath ?? string.Empty,
            SmartTriage.SignatureLabel(c.SignatureStatus),
            string.IsNullOrWhiteSpace(c.Publisher) ? "—" : c.Publisher);
    }
}

internal sealed record KernelDriverVm(
    string StatusLabel,
    Brush StatusBg,
    Brush StatusBorder,
    Brush StatusFg,
    string DriverName,
    string Signer,
    string SignatureStatus,
    string NormalizedPath,
    string RawDevicePath,
    string BaseAddressHex,
    string Sha256,
    string ByovdReason)
{
    public static KernelDriverVm From(KernelDriverEntry d)
    {
        var vis = d.IsKnownVulnerableByovd
            ? ShellHelpers.GetSeverityVisual("critical") with { Label = "BYOVD RISK" }
            : d.IsUnsignedOrUntrusted
                ? ShellHelpers.GetSeverityVisual("medium") with { Label = UiText.Pick("İMZASIZ", "UNSIGNED") }
                : ShellHelpers.GetCollectorStatusVisual("ok") with { Label = d.IsWindowsSigned ? "WINDOWS" : "SIGNED" };

        return new KernelDriverVm(
            vis.Label, vis.Bg, vis.Border, vis.Fg,
            d.DriverName,
            string.IsNullOrWhiteSpace(d.Signer) ? "—" : d.Signer,
            SmartTriage.SignatureLabel(d.SignatureStatus),
            d.NormalizedPath ?? string.Empty,
            d.RawDevicePath ?? string.Empty,
            d.BaseAddressHex ?? "—",
            string.IsNullOrWhiteSpace(d.Sha256) ? "—" : d.Sha256,
            string.IsNullOrWhiteSpace(d.ByovdMatchReason) ? "—" : d.ByovdMatchReason);
    }
}

internal sealed record MemoryAnomalyVm(
    string KindLabel,
    Brush KindBg,
    Brush KindBorder,
    Brush KindFg,
    int Pid,
    string ProcessName,
    string AddressHex,
    string SizeText,
    string Protection,
    string Summary,
    string ExecutablePath)
{
    public static MemoryAnomalyVm From(MemoryAnomalyEntry m)
    {
        var vis = string.Equals(m.AnomalyKind, "unbacked-pe-header", StringComparison.OrdinalIgnoreCase)
            ? ShellHelpers.GetSeverityVisual("critical") with { Label = "UNBACKED PE" }
            : ShellHelpers.GetSeverityVisual("high") with { Label = "PRIVATE RWX" };

        return new MemoryAnomalyVm(
            vis.Label, vis.Bg, vis.Border, vis.Fg,
            m.Pid,
            m.ProcessName,
            m.AddressHex,
            ShellHelpers.FormatBytes(m.RegionSizeBytes),
            m.Protection,
            m.Summary,
            m.ExecutablePath ?? string.Empty);
    }
}

internal sealed record ProcessTreeRowVm(
    string IndentedName,
    int Pid,
    int ParentPid,
    string ClassificationLabel,
    Brush ClassBg,
    Brush ClassBorder,
    Brush ClassFg,
    string ExecutablePath)
{
    public static List<ProcessTreeRowVm> Flatten(IReadOnlyList<ProcessNode> roots)
    {
        var list = new List<ProcessTreeRowVm>();
        void Visit(ProcessNode node, int depth)
        {
            var indent = depth == 0 ? string.Empty : new string(' ', Math.Min(depth, 8) * 3) + "└─ ";
            var cls = ShellHelpers.GetClassificationVisual(node.Classification.ToString());
            list.Add(new ProcessTreeRowVm(
                indent + node.Name,
                node.Pid,
                node.ParentPid,
                string.IsNullOrWhiteSpace(node.ClassificationLabel) ? cls.Label : node.ClassificationLabel,
                cls.Bg, cls.Border, cls.Fg,
                node.ExecutablePath ?? string.Empty));
            foreach (var child in node.Children)
                Visit(child, depth + 1);
        }
        foreach (var root in roots) Visit(root, 0);
        return list;
    }
}

internal sealed record FileLockRowVm(
    int Pid,
    string AppName,
    string ServiceShortName,
    string AppType,
    string ExecutablePath)
{
    public static FileLockRowVm From(FileLockingProcess p) =>
        new(
            p.Pid,
            p.AppName,
            string.IsNullOrWhiteSpace(p.ServiceShortName) ? "—" : p.ServiceShortName,
            p.AppType,
            string.IsNullOrWhiteSpace(p.ExecutablePath) ? "—" : p.ExecutablePath);
}

internal sealed class SelectableAppCacheVm
{
    public string Id { get; init; } = string.Empty;
    public bool IsSelected { get; set; }
    public string AppName { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public int FileCount { get; init; }
    public string Path { get; init; } = string.Empty;

    public static SelectableAppCacheVm From(AppCacheTarget t) =>
        new()
        {
            Id = t.Id,
            IsSelected = t.Exists && t.SizeBytes > 0,
            AppName = t.AppName,
            Category = t.Category,
            SizeText = ShellHelpers.FormatBytes(t.SizeBytes),
            FileCount = t.FileCount,
            Path = t.Path
        };
}

internal sealed class OrphanRowVm
{
    public bool IsSelected { get; set; }
    public string FolderName { get; init; } = string.Empty;
    public string RootCategory { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public string LastModifiedText { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;

    public static OrphanRowVm From(OrphanCandidate o) =>
        new()
        {
            IsSelected = false,
            FolderName = o.FolderName,
            RootCategory = o.RootCategory,
            SizeText = ShellHelpers.FormatBytes(o.SizeBytes),
            LastModifiedText = ShellHelpers.FormatTimestamp(o.LastModified),
            Reason = o.Reason,
            Path = o.Path
        };
}

internal sealed class EditableHostsRowVm
{
    public int LineNumber { get; init; }
    public bool IsEnabled { get; set; }
    public string IpAddress { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string Comment { get; set; } = string.Empty;
    public string RawLine { get; init; } = string.Empty;

    public static EditableHostsRowVm From(HostsEntry e) =>
        new()
        {
            LineNumber = e.LineNumber,
            IsEnabled = e.IsEnabled,
            IpAddress = e.IpAddress,
            Hostname = e.Hostname,
            Comment = e.Comment ?? string.Empty,
            RawLine = e.RawLine
        };

    public HostsEntry ToEntry() =>
        new(LineNumber, IpAddress, Hostname, Comment, IsEnabled, RawLine);
}

internal sealed record AllowlistRuleVm(
    string Id,
    string KindLabel,
    string Value,
    string Note,
    string CreatedAtText)
{
    public static AllowlistRuleVm From(AllowlistRule r) =>
        new(
            r.Id,
            r.Kind.ToString(),
            r.Value,
            string.IsNullOrWhiteSpace(r.Note) ? "—" : r.Note,
            ShellHelpers.FormatTimestamp(r.CreatedAt));
}

internal sealed record DeepTweakRowVm(
    string Id,
    DeepTweakCategory Category,
    string CategoryLabel,
    string Title,
    string Note,
    string CurrentDetail,
    bool IsApplied,
    string StatusLabel,
    Brush StatusBg,
    Brush StatusBorder,
    Brush StatusFg,
    string PresetTag,
    string RestartTag,
    System.Windows.Visibility RestartVisibility,
    string ActionButtonLabel)
{
    public static string CategoryTitle(DeepTweakCategory cat) => cat switch
    {
        DeepTweakCategory.CpuScheduler => UiText.Pick("CPU & Zamanlayıcı", "CPU & Scheduler"),
        DeepTweakCategory.GpuDisplay => UiText.Pick("GPU & Ekran", "GPU & Display"),
        DeepTweakCategory.NetworkLatency => UiText.Pick("Ağ Gecikmesi", "Network Latency"),
        DeepTweakCategory.StorageMemory => UiText.Pick("Depolama & Bellek", "Storage & Memory"),
        DeepTweakCategory.SafeServices => UiText.Pick("Güvenli Servisler", "Safe Services"),
        DeepTweakCategory.InputVisual => UiText.Pick("Giriş & Görsel", "Input & Visual"),
        _ => cat.ToString()
    };

    public static DeepTweakRowVm From(DeepTweakState st)
    {
        var d = st.Definition;
        var vis = st.IsApplied
            ? ShellHelpers.GetCollectorStatusVisual("ok") with { Label = UiText.Pick("UYGULANDI", "APPLIED") }
            : ShellHelpers.GetCollectorStatusVisual("absent") with { Label = UiText.Pick("VARSAYILAN", "DEFAULT") };

        var presetTag = d.InSafePreset
            ? UiText.Pick("Güvenli + Oyun", "Safe + Gaming")
            : d.InGamingPreset
                ? UiText.Pick("Oyun Profili", "Gaming Preset")
                : UiText.Pick("İsteğe Bağlı", "Opt-in");

        return new DeepTweakRowVm(
            d.Id,
            d.Category,
            CategoryTitle(d.Category),
            UiText.IsTurkish ? d.TitleTr : d.TitleEn,
            UiText.IsTurkish ? d.NoteTr : d.NoteEn,
            string.IsNullOrWhiteSpace(st.CurrentDetail) ? "—" : st.CurrentDetail,
            st.IsApplied,
            vis.Label, vis.Bg, vis.Border, vis.Fg,
            presetTag,
            UiText.Pick("Yeniden Başlatma Gerekir", "Restart Required"),
            d.RequiresRestart ? System.Windows.Visibility.Visible : System.Windows.Visibility.Collapsed,
            st.IsApplied ? UiText.Pick("Geri Al", "Revert") : UiText.Pick("Uygula", "Apply"));
    }
}

// =========================================================================
// NEW SUITES VIEWMODELS (Security Center, Anti-Cheat, Storage, Net/Game/BSOD)
// =========================================================================

internal sealed record PersistenceFindingRowVm(
    string Category,
    string Target,
    string Detail,
    string Reason,
    IfeoHijackEntry? Ifeo = null,
    WmiSubscriptionEntry? Wmi = null);

internal sealed record IocScanRowVm(
    string FilePath,
    string FileName,
    string RuleName,
    string Severity,
    string MatchedIndicators,
    string TrustStatus);

internal sealed record QuarantineRowVm(
    string Id,
    string FileName,
    string OriginalPath,
    string Reason,
    string QuarantinedAtText,
    string Sha256);

internal sealed record AntiCheatTargetRowVm(
    string TargetName,
    string ReadyLabel,
    int Score,
    string Summary,
    Brush StatusBg,
    Brush StatusBorder,
    Brush StatusFg,
    string ChecksSummary);

internal sealed record KernelServiceRowVm(
    string ServiceName,
    string NormalizedPath,
    string SignatureStatus,
    string FlagsText,
    string FindingReason,
    KernelServiceRemnantEntry Raw);

internal sealed record GameRemnantRowVm(
    string FileName,
    string Platform,
    string Kind,
    string SignatureStatus,
    string FilePath,
    string Reason,
    GameRemnantFinding Raw);

internal sealed record RemnantRollbackRowVm(
    string RollbackId,
    string ModeText,
    string OriginalPath,
    string RemovedAtText,
    string RestoredText);

internal sealed record DiskFolderRowVm(
    string Name,
    string SizeText,
    int FileCount,
    string Path);

internal sealed record DiskLargeFileRowVm(
    string Name,
    string CategoryText,
    string SizeText,
    string ModifiedText,
    string Path);

internal sealed class DuplicateFileRowVm
{
    public bool IsSelected { get; set; }
    public string FileName { get; init; } = string.Empty;
    public string Directory { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public string Sha256Short { get; init; } = string.Empty;
    public string KeepBadge { get; init; } = string.Empty;
    public string FullPath { get; init; } = string.Empty;
}

internal sealed class DeepCleanTargetRowVm
{
    public bool IsSelected { get; set; } = true;
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public int FileCount { get; init; }
    public string Path { get; init; } = string.Empty;
}

internal sealed record AppxPackageRowVm(
    string Name,
    string Publisher,
    string Version,
    string ProtectionText,
    bool IsProtectedSystem,
    string PackageFullName);

internal sealed record ScheduledTaskRowVm(
    string TaskName,
    string TaskPath,
    string StateText,
    string Author,
    string ActionCommand,
    ScheduledTaskEntry Raw);

internal sealed record ContextMenuRowVm(
    string Name,
    string RegistryRoot,
    string Clsid,
    string StateText,
    string DllPath,
    ContextMenuExtensionEntry Raw);

internal sealed record DnsBenchmarkRowVm(
    string ProviderName,
    string PrimaryIpv4,
    string SecondaryIpv4,
    string AvgLatencyText,
    string JitterText,
    string PacketLossText,
    string ReachableText,
    DnsProviderPreset Provider);

internal sealed record MinidumpRowVm(
    string FileName,
    string TimestampText,
    string SizeText,
    string Format,
    string Summary,
    string FilePath);

internal sealed record CrashEventRowVm(
    string Source,
    int EventId,
    string TimestampText,
    string BugCheckText,
    string Summary);

internal sealed record ThirdPartyDriverRowVm(
    string PublishedName,
    string OriginalName,
    string ProviderName,
    string ClassName,
    string DriverVersion,
    string SignerName);
