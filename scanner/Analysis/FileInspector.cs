using System.IO;
using System.Security.Cryptography;

namespace Fosheptic.Scanner.Analysis;

internal sealed record FileInspectionResult(
    string FullPath,
    string FileName,
    long SizeBytes,
    DateTimeOffset CreatedUtc,
    DateTimeOffset ModifiedUtc,
    string Sha256,
    string Md5,
    string TrustStatus,
    string? Signer,
    BinaryHeuristicResult? Heuristics,
    DiskTamperFinding? DiskTamper,
    IReadOnlyList<IntelSignature> IntelMatches,
    string VirusTotalUrl,
    FileClassification Classification,
    string ClassificationLabel,
    string ClassificationReason,
    PeDeepProfile? PeProfile = null);

internal static class FileInspector
{
    internal static FileInspectionResult Inspect(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("File path cannot be empty.", nameof(path));
        var fullPath = Path.GetFullPath(path);
        var info = new FileInfo(fullPath);
        if (!info.Exists)
            throw new FileNotFoundException("Target file was not found.", fullPath);

        var (sha256, md5) = ComputeHashes(fullPath);
        var (trustStatus, signer) = FileTrust.CheckDetailed(fullPath);

        var heuristicBudget = FileHeuristics.DefaultInspectBytesPerFile;
        var heuristics = FileHeuristics.InspectBinary(fullPath, ref heuristicBudget);

        var tamperBudget = FileHeuristics.DefaultInspectBytesPerFile;
        var diskTamper = BinaryTamperAnalyzer.InspectDiskBinaryTamper(fullPath, trustStatus, signer, ref tamperBudget);

        var ext = info.Extension;
        var peProfile = ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".scr", StringComparison.OrdinalIgnoreCase)
            ? PeDeepProfiler.AnalyzeFile(fullPath)
            : null;

        var matches = MatchIntel(info.Name, fullPath);
        var vtUrl = $"https://www.virustotal.com/gui/file/{sha256.ToLowerInvariant()}";
        var (cls, clsLabel, clsReason) = ClassifyInspectedFile(fullPath, trustStatus, signer, heuristics, diskTamper, matches);

        return new(
            fullPath,
            info.Name,
            info.Length,
            new DateTimeOffset(info.CreationTimeUtc, TimeSpan.Zero),
            new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero),
            sha256,
            md5,
            trustStatus,
            signer,
            heuristics,
            diskTamper,
            matches,
            vtUrl,
            cls,
            clsLabel,
            clsReason,
            peProfile);
    }

    private static (FileClassification Classification, string Label, string Reason) ClassifyInspectedFile(
        string fullPath,
        string trustStatus,
        string? signer,
        BinaryHeuristicResult? heuristics,
        DiskTamperFinding? diskTamper,
        IReadOnlyList<IntelSignature> matches)
    {
        if (diskTamper is not null || trustStatus == "digest-mismatch")
        {
            return (FileClassification.Suspicious, SmartTriage.ClassificationLabel(FileClassification.Suspicious),
                diskTamper?.Detail ?? "Embedded Authenticode digest does not match file bytes on disk.");
        }

        if (trustStatus == "trusted-offline" &&
            (FileTrust.IsMicrosoftSigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(fullPath)))
        {
            return (FileClassification.WindowsOS, SmartTriage.ClassificationLabel(FileClassification.WindowsOS),
                $"Verified Windows / Microsoft signed file{(signer is not null ? $" ({signer})" : "")}.");
        }

        if (trustStatus == "trusted-offline")
        {
            if (matches.Any(m => m.Category == "debugger-sniffer" || m.Category == "macro-automation"))
            {
                return (FileClassification.SystemUtility, SmartTriage.ClassificationLabel(FileClassification.SystemUtility),
                    $"Signed system, debugging, or automation utility ({signer ?? "Trusted Publisher"}).");
            }
            return (FileClassification.TrustedThirdParty, SmartTriage.ClassificationLabel(FileClassification.TrustedThirdParty),
                $"Valid offline Authenticode signature from {signer ?? "trusted publisher"}.");
        }

        if (heuristics is { IsHeuristicMatch: true })
        {
            return (FileClassification.Suspicious, SmartTriage.ClassificationLabel(FileClassification.Suspicious),
                $"Unsigned binary matched static heuristic indicators ({heuristics.SafeRuleSummary}).");
        }

        if (matches.Any(m => m.Severity == "critical"))
        {
            return (FileClassification.Suspicious, SmartTriage.ClassificationLabel(FileClassification.Suspicious),
                $"Matched high-confidence forensic indicator ({matches[0].Name}).");
        }

        if (heuristics is { IsPackedHighEntropy: true } && FileHeuristics.IsSuspiciousUserPath(fullPath))
        {
            return (FileClassification.Suspicious, SmartTriage.ClassificationLabel(FileClassification.Suspicious),
                $"Unsigned packed/high-entropy binary inside user staging path ({heuristics.SafeRuleSummary}).");
        }

        if (matches.Count > 0)
        {
            return (FileClassification.SystemUtility, SmartTriage.ClassificationLabel(FileClassification.SystemUtility),
                $"Matched utility catalog ({matches[0].Name}) without tamper anomalies.");
        }

        return (FileClassification.UnsignedSoftware, SmartTriage.ClassificationLabel(FileClassification.UnsignedSoftware),
            "No Authenticode signature detected; no concrete tamper or malware indicators found.");
    }

    private static (string Sha256, string Md5) ComputeHashes(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var buffer = new byte[65536];
        int read;
        while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
        {
            sha.AppendData(buffer, 0, read);
            md5.AppendData(buffer, 0, read);
        }
        return (Convert.ToHexString(sha.GetHashAndReset()), Convert.ToHexString(md5.GetHashAndReset()));
    }

    private static IReadOnlyList<IntelSignature> MatchIntel(string fileName, string fullPath)
    {
        var lowerName = fileName.Trim().ToLowerInvariant();
        var isWindowsSys = FileTrust.IsWindowsSystemDirectoryPath(fullPath);
        var lowerPath = fullPath.Trim().ToLowerInvariant().Replace('/', '\\');

        var hits = new List<IntelSignature>();
        foreach (var sig in ForensicIntelDb.AllSignatures)
        {
            if (sig.SystemDll && isWindowsSys) continue;
            var matched = sig.Aliases.Any(rawAlias =>
            {
                var alias = rawAlias.ToLowerInvariant();
                if (alias.Length <= 4 && !alias.StartsWith('.'))
                    return string.Equals(Path.GetFileNameWithoutExtension(lowerName), alias, StringComparison.Ordinal)
                           || string.Equals(lowerName, alias, StringComparison.Ordinal);
                return lowerName.Contains(alias, StringComparison.Ordinal)
                       || lowerPath.Contains(alias, StringComparison.Ordinal);
            });
            if (matched) hits.Add(sig);
        }
        return hits;
    }
}
