using System.IO;
using System.Security.Cryptography;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private const long MaxBytes = 512L * 1024 * 1024;

    private async Task<Collection> FileEvidence(CancellationToken token)
    {
        var records = new List<Evidence>();
        const int maxCandidates = 80;
        const int maxEntriesPerDirectory = 256;
        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var limit = false;

        bool AddCandidate(string path, string root, string provenance)
        {
            if (!FileSelection.IsWithinLocalRoot(path, root)) { limit = true; return false; }
            path = Path.GetFullPath(path);
            if (!File.Exists(path)) return true;
            if (FileTrust.IsWindowsSystemDirectoryPath(path)) return true;
            if (paths.ContainsKey(path)) return true;
            if (paths.Count >= 512) { limit = true; return false; }
            paths.Add(path, provenance);
            return true;
        }

        void ScanDirectory(string folder, string root, string provenance, int depth = 0)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) return;
                if (FileTrust.IsWindowsSystemDirectoryPath(folder)) return;
                if (!FileSelection.IsWithinLocalRoot(Path.Combine(folder, "probe"), root) || HasReparsePoint(folder))
                {
                    limit = true;
                    return;
                }
                var entries = 0;
                foreach (var path in Directory.EnumerateFiles(folder))
                {
                    token.ThrowIfCancellationRequested();
                    if (++entries > maxEntriesPerDirectory) { limit = true; break; }
                    if (!IsExecutableOrScriptArtifact(path)) continue;
                    if (!AddCandidate(path, root, provenance)) break;
                }
                if (depth > 0)
                {
                    var subCount = 0;
                    foreach (var sub in Directory.EnumerateDirectories(folder))
                    {
                        if (++subCount > 24) { limit = true; break; }
                        ScanDirectory(sub, root, provenance, depth - 1);
                    }
                }
            }
            catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException) { limit = true; }
        }

        // 1. Running user-space executable install directories
        var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var executable in _runningExecutables.Take(8))
        {
            var appRoot = FileSelection.RunningInstallRoot(executable);
            if (appRoot is null) continue;
            AddCandidate(executable, appRoot, "running-process-install");
            if (seenRoots.Add(appRoot))
                ScanDirectory(appRoot, appRoot, "running-process-install", depth: 0);
        }

        // 2. General Windows user-space directories (Startup, Desktop, Downloads, Temp, LocalAppData\Programs, ProgramData)
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var commonApp = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var startupDir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        var tempDir = Path.GetTempPath().TrimEnd('\\', '/');

        var userRoots = new (string Path, string Provenance, int Depth)[]
        {
            (startupDir, "windows-startup-folder", 0),
            (Path.Combine(userProfile, "Downloads"), "windows-downloads-folder", 1),
            (Path.Combine(userProfile, "Desktop"), "windows-desktop-folder", 0),
            (tempDir, "windows-temp-folder", 1),
            (Path.Combine(localApp, "Programs"), "windows-local-programs", 1),
            (commonApp, "windows-programdata", 0)
        };

        foreach (var (dir, prov, depth) in userRoots)
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            ScanDirectory(dir, dir, prov, depth);
        }

        var prioritizedPaths = paths
            .Select(kvp =>
            {
                var p = kvp.Key;
                var fileName = Path.GetFileName(p);
                var isRiskName = FileHeuristics.IsKnownThreatName(fileName) || FileHeuristics.IsKnownThreatName(p);
                var isTemp = kvp.Value == "windows-temp-folder";
                var priority = isRiskName ? 0
                    : isTemp ? 1
                    : kvp.Value == "windows-startup-folder" ? 2
                    : 3;
                DateTime modUtc = DateTime.MinValue;
                try { modUtc = File.GetLastWriteTimeUtc(p); } catch { }
                return (Path: p, Provenance: kvp.Value, Priority: priority, ModifiedUtc: modUtc);
            })
            .OrderBy(x => x.Priority)
            .ThenByDescending(x => x.ModifiedUtc)
            .ToArray();

        if (prioritizedPaths.Length > maxCandidates) limit = true;

        var bytesRemaining = MaxBytes;
        long heuristicBudget = FileHeuristics.DefaultTotalInspectBudget;
        foreach (var item in prioritizedPaths.Take(maxCandidates))
        {
            var path = item.Path;
            var provenance = item.Provenance;
            token.ThrowIfCancellationRequested();
            var name = SafeName(Path.GetFileName(path));
            if (name is null) { limit = true; continue; }
            var fullPath = path.Length <= 512 && !path.Any(char.IsControl) ? path : null;
            var locationClass = StartupProjection06.Location(path);
            try
            {
                if (HasReparsePoint(path)) { limit = true; continue; }
                await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                    65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                var nowUtc = DateTime.UtcNow;
                var rawModified = File.GetLastWriteTimeUtc(path);
                var modified = rawModified > nowUtc ? nowUtc : rawModified;
                var size = stream.Length;
                if (size > bytesRemaining)
                {
                    limit = true;
                    records.Add(new("user-files", "limited", "hash_budget")
                    {
                        Name = name, Provenance = provenance, ObservedAt = modified, SizeBytes = size,
                        FullPath = fullPath, LocationClass = locationClass
                    });
                    continue;
                }
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[65536];
                long readTotal = 0;
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    var allowed = FileSelection.AllowedRead(bytesRemaining, readTotal, buffer.Length);
                    if (allowed == 0) break;
                    var read = await stream.ReadAsync(buffer.AsMemory(0, allowed), token);
                    if (read == 0) break;
                    readTotal += read;
                    if (readTotal > bytesRemaining) break;
                    hasher.AppendData(buffer, 0, read);
                }
                bytesRemaining -= Math.Min(readTotal, bytesRemaining);
                if (readTotal != size || stream.Length != size)
                {
                    limit = true;
                    records.Add(new("user-files", "limited", "hash_budget")
                    {
                        Name = name, Provenance = provenance, ObservedAt = modified, SizeBytes = size,
                        FullPath = fullPath, LocationClass = locationClass
                    });
                    continue;
                }
                var hash = Convert.ToHexString(hasher.GetHashAndReset());
                var (signature, signer) = FileTrust.CheckDetailed(path);
                var evidenceValue = "executable";
                string? relatedName = signer;

                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith(".scr", StringComparison.OrdinalIgnoreCase))
                {
                    var diskTamper = BinaryTamperAnalyzer.InspectDiskBinaryTamper(path, signature, signer, ref heuristicBudget);
                    if (diskTamper is not null)
                    {
                        evidenceValue = diskTamper.Kind;
                        relatedName = SafeName(diskTamper.Summary);
                    }
                    else if (signature != "trusted-offline")
                    {
                        var heuristic = FileHeuristics.InspectBinary(path, ref heuristicBudget);
                        if (heuristic is { IsHeuristicMatch: true })
                        {
                            evidenceValue = "binary-heuristic-match";
                            relatedName = SafeName(heuristic.SafeRuleSummary);
                        }
                        else if (heuristic is { IsPackedHighEntropy: true })
                        {
                            evidenceValue = "packed-unsigned-binary";
                            relatedName = SafeName(heuristic.SafeRuleSummary);
                        }
                        else if (size <= 24L * 1024 * 1024)
                        {
                            var pe = PeDeepProfiler.AnalyzeFile(path);
                            if (pe.IsValidPe && pe.RiskyImportFlags.Any(f => f.Severity == "high"))
                            {
                                evidenceValue = "pe-risky-imports";
                                relatedName = $"{pe.DetectedCompilerOrPacker} · {string.Join(", ", pe.RiskyImportFlags.Select(f => f.Category))}";
                            }
                            else if (pe.IsValidPe && relatedName is null)
                            {
                                relatedName = string.IsNullOrEmpty(pe.Imphash)
                                    ? pe.DetectedCompilerOrPacker
                                    : $"{pe.DetectedCompilerOrPacker} · imphash:{pe.Imphash[..12]}";
                            }
                        }
                    }
                }

                records.Add(new("user-files", "collected", evidenceValue)
                {
                    Name = name,
                    Provenance = provenance,
                    ObservedAt = modified,
                    SizeBytes = size,
                    Sha256 = hash,
                    Signature = signature,
                    RelatedName = relatedName,
                    FullPath = fullPath,
                    LocationClass = locationClass
                });
            }
            catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException)
            {
                limit = true;
                records.Add(new("user-files", "unavailable", "access_or_io")
                {
                    Name = name, Provenance = provenance, FullPath = fullPath, LocationClass = locationClass
                });
            }
        }
        return limit ? new("limited", records, "file_access_or_budget") :
            new(records.Count == 0 ? "absent" : "collected", records);
    }

    private static bool IsExecutableOrScriptArtifact(string path)
    {
        var extension = Path.GetExtension(path);
        return extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".vbs", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".msi", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<Collection> PrefetchEvidence(CancellationToken token)
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        var records = new List<Evidence>();
        var unsupported = false;
        var directoryLimited = false;
        try
        {
            if (HasReparsePoint(folder)) return new("limited", [], "reparse_point");
            var candidates = Directory.EnumerateFiles(folder, "*.pf").Take(2049).ToArray();
            directoryLimited = candidates.Length > 2048;
            var prioritized = candidates.Take(2048)
                .Select(path =>
                {
                    var fileName = Path.GetFileName(path);
                    var tier = FileHeuristics.IsKnownThreatName(fileName) ? 0
                        : FileHeuristics.IsWindowsSystemNoise(fileName, path) ? 2 : 1;
                    DateTime mtime = DateTime.MinValue;
                    try { mtime = File.GetLastWriteTimeUtc(path); } catch { }
                    return (Path: path, Tier: tier, LastWriteUtc: mtime);
                })
                .OrderBy(x => x.Tier)
                .ThenByDescending(x => x.LastWriteUtc);

            foreach (var item in prioritized)
            {
                var path = item.Path;
                token.ThrowIfCancellationRequested();
                if (records.Count == 64) return new("limited", records, "record_limit");
                var file = new FileInfo(path);
                if ((file.Attributes & FileAttributes.ReparsePoint) != 0) { unsupported = true; continue; }
                var name = SafeName(file.Name);
                if (name is null) { unsupported = true; continue; }
                var fullPath = path.Length <= 512 && !path.Any(char.IsControl) ? path : null;
                (DateTimeOffset LastRun, uint RunCount)? parsed = null;
                try
                {
                    await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                        65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                    var size = input.Length;
                    if (size >= 8 && size <= PrefetchParsing.MaxBytes)
                    {
                        var bytes = new byte[(int)size];
                        await input.ReadExactlyAsync(bytes, token);
                        if (input.Length == size) parsed = PrefetchParsing.Parse(bytes);
                    }
                }
                catch (IOException) { unsupported = true; }
                if (parsed is { } summary)
                    records.Add(new("windows-prefetch", "collected", "execution-summary")
                    {
                        Name = name, SizeBytes = file.Length, ObservedAt = summary.LastRun,
                        RunCount = summary.RunCount, FullPath = fullPath, Provenance = "windows-prefetch-directory"
                    });
                else
                {
                    unsupported = true;
                    records.Add(new("windows-prefetch", "collected", "file_metadata")
                    {
                        Name = name, SizeBytes = file.Length,
                        ObservedAt = file.LastWriteTimeUtc > DateTime.UtcNow ? DateTime.UtcNow : file.LastWriteTimeUtc,
                        FullPath = fullPath, Provenance = "windows-prefetch-directory"
                    });
                }
            }
        }
        catch (DirectoryNotFoundException) { return new("unavailable", [], "source_missing"); }
        return directoryLimited ? new("limited", records, "query_limit") : unsupported ? new("limited", records, "unsupported_format") :
            new(records.Count == 0 ? "absent" : "collected", records);
    }

    private static bool HasReparsePoint(string path)
    {
        for (var current = path; current is not null; current = Path.GetDirectoryName(current))
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return true;
        return false;
    }
}
