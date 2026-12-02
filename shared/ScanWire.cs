using System.Text.Json.Serialization;

namespace Fosheptic.Wire;

internal sealed record Evidence(string Source, string Coverage, string? Value)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Name { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Provenance { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public DateTimeOffset? ObservedAt { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? SizeBytes { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Sha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Signature { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? RunCount { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RelatedName { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Code { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? LocationClass { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FullPath { get; init; }
}

internal sealed record CollectorResult(string Id, string Status, int EvidenceCount, string? Limitation);
internal sealed record Finding(string Code, string Confidence, string Message);

internal sealed record WireNetworkConnection(
    string Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string State,
    int Pid,
    string ProcessName,
    string ExecutablePath,
    string ClassificationLabel);

internal sealed record WireMemoryAnomaly(
    int Pid,
    string ProcessName,
    string ExecutablePath,
    string AddressHex,
    long RegionSizeBytes,
    string Protection,
    string AnomalyKind,
    string Summary);

internal sealed record WireKernelDriver(
    string DriverName,
    string NormalizedPath,
    string BaseAddressHex,
    string SignatureStatus,
    string? Signer,
    bool IsKnownVulnerableByovd,
    string? ByovdMatchReason,
    string ClassificationLabel);

internal sealed record ScanReport(int Schema, string ScannerVersion, DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt, Evidence[] Evidence)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public CollectorResult[]? Collectors { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public Finding[]? Findings { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RuleSetVersion { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public WireNetworkConnection[]? NetworkConnections { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public WireMemoryAnomaly[]? MemoryAnomalies { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public WireKernelDriver[]? KernelDrivers { get; init; }
}

internal static class Scope
{
    internal const string Quick = "windows-system-quick-v1";
    internal const string Version = "0.9.0";
    internal static IReadOnlyList<string> LegacyQuickCollectors { get; } =
        ["windows-processes", "user-files", "windows-prefetch", "application-events", "defender-status", "windows-security"];
    internal static IReadOnlyList<string> QuickCollectors { get; } =
        [.. LegacyQuickCollectors, "windows-bam-dam", "windows-usb-history", "windows-autoruns", "powershell-metadata", "windows-usn"];
    internal static IReadOnlyList<string> ExtendedCollectors { get; } =
        [.. QuickCollectors, "download-history", "log-cleaner-traces", "eventlog-clear-audit", "usb-file-activity", "amcache-history", "shimcache-history", "userassist-history"];
    internal static IReadOnlyList<string> CollectorsFor(string version) =>
        version is "0.5.0" or "0.6.0" or "0.7.0" or "0.8.0" or Version ? QuickCollectors : LegacyQuickCollectors;
}
