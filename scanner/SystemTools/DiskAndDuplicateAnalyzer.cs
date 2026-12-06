using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using Fosheptic.Scanner.Analysis;

namespace Fosheptic.Scanner.SystemTools;

internal enum LargeFileCategory
{
    All,
    Videos,
    Archives,
    DiskImages,
    Installers,
    Documents,
    Images,
    Audio,
    CodeAndData,
    Other
}

internal sealed record FolderSizeEntry(
    string Path,
    string Name,
    long SizeBytes,
    int FileCount,
    int SubdirectoryCount);

internal sealed record LargeFileEntry(
    string Path,
    string Name,
    string Extension,
    LargeFileCategory Category,
    long SizeBytes,
    DateTime LastModifiedUtc);

internal sealed record DiskAnalysisProgress(
    string CurrentPath,
    long ScannedFiles,
    long ScannedBytes);

internal sealed record DiskAnalysisResult(
    IReadOnlyList<FolderSizeEntry> LargestFolders,
    IReadOnlyList<LargeFileEntry> LargeFiles,
    long TotalScannedFiles,
    long TotalScannedBytes,
    int SkippedAccessErrors,
    bool Cancelled);

internal sealed record DuplicateFileItem(
    string Path,
    string Directory,
    long SizeBytes,
    DateTime LastModifiedUtc,
    bool IsRecommendedKeep);

internal sealed record DuplicateGroup(
    string Sha256,
    long FileSizeBytes,
    long ReclaimableBytes,
    IReadOnlyList<DuplicateFileItem> Files);

internal sealed record DuplicateScanProgress(
    string Stage,
    int CandidateFiles,
    int ProcessedFiles,
    string CurrentPath);

internal sealed record DuplicateScanResult(
    IReadOnlyList<DuplicateGroup> Groups,
    long TotalReclaimableBytes,
    int TotalDuplicateFiles,
    int SkippedFiles,
    bool Cancelled);

internal sealed record DuplicateCleanResult(
    int MovedCount,
    int FailedCount,
    long FreedBytes,
    IReadOnlyList<string> MovedPaths,
    IReadOnlyList<string> Errors);

internal sealed class DiskAndDuplicateAnalyzer
{
    internal const int PartialHashByteCount = 16 * 1024; // 16 KB

    private static readonly Dictionary<string, LargeFileCategory> ExtensionCategories =
        new(StringComparer.OrdinalIgnoreCase)
        {
            [".mp4"] = LargeFileCategory.Videos,
            [".mkv"] = LargeFileCategory.Videos,
            [".avi"] = LargeFileCategory.Videos,
            [".mov"] = LargeFileCategory.Videos,
            [".wmv"] = LargeFileCategory.Videos,
            [".webm"] = LargeFileCategory.Videos,
            [".m4v"] = LargeFileCategory.Videos,
            [".flv"] = LargeFileCategory.Videos,

            [".zip"] = LargeFileCategory.Archives,
            [".7z"] = LargeFileCategory.Archives,
            [".rar"] = LargeFileCategory.Archives,
            [".tar"] = LargeFileCategory.Archives,
            [".gz"] = LargeFileCategory.Archives,
            [".bz2"] = LargeFileCategory.Archives,
            [".xz"] = LargeFileCategory.Archives,
            [".zst"] = LargeFileCategory.Archives,

            [".iso"] = LargeFileCategory.DiskImages,
            [".img"] = LargeFileCategory.DiskImages,
            [".vhd"] = LargeFileCategory.DiskImages,
            [".vhdx"] = LargeFileCategory.DiskImages,
            [".vmdk"] = LargeFileCategory.DiskImages,
            [".wim"] = LargeFileCategory.DiskImages,
            [".esd"] = LargeFileCategory.DiskImages,

            [".exe"] = LargeFileCategory.Installers,
            [".msi"] = LargeFileCategory.Installers,
            [".msix"] = LargeFileCategory.Installers,
            [".appx"] = LargeFileCategory.Installers,
            [".cab"] = LargeFileCategory.Installers,

            [".pdf"] = LargeFileCategory.Documents,
            [".docx"] = LargeFileCategory.Documents,
            [".doc"] = LargeFileCategory.Documents,
            [".xlsx"] = LargeFileCategory.Documents,
            [".pptx"] = LargeFileCategory.Documents,
            [".txt"] = LargeFileCategory.Documents,
            [".log"] = LargeFileCategory.Documents,

            [".png"] = LargeFileCategory.Images,
            [".jpg"] = LargeFileCategory.Images,
            [".jpeg"] = LargeFileCategory.Images,
            [".webp"] = LargeFileCategory.Images,
            [".bmp"] = LargeFileCategory.Images,
            [".tiff"] = LargeFileCategory.Images,
            [".psd"] = LargeFileCategory.Images,
            [".raw"] = LargeFileCategory.Images,

            [".mp3"] = LargeFileCategory.Audio,
            [".wav"] = LargeFileCategory.Audio,
            [".flac"] = LargeFileCategory.Audio,
            [".aac"] = LargeFileCategory.Audio,
            [".ogg"] = LargeFileCategory.Audio,
            [".m4a"] = LargeFileCategory.Audio,

            [".json"] = LargeFileCategory.CodeAndData,
            [".xml"] = LargeFileCategory.CodeAndData,
            [".csv"] = LargeFileCategory.CodeAndData,
            [".sql"] = LargeFileCategory.CodeAndData,
            [".db"] = LargeFileCategory.CodeAndData,
            [".sqlite"] = LargeFileCategory.CodeAndData,
            [".parquet"] = LargeFileCategory.CodeAndData,
            [".bak"] = LargeFileCategory.CodeAndData
        };

    private readonly Func<string, FindingCleanResult> _recycleMover;

    internal DiskAndDuplicateAnalyzer(Func<string, FindingCleanResult>? recycleMoverOverride = null)
    {
        _recycleMover = recycleMoverOverride ?? FindingCleaner.MoveFindingToRecycleBin;
    }

    internal static LargeFileCategory ClassifyCategory(string? extension)
    {
        if (string.IsNullOrWhiteSpace(extension))
            return LargeFileCategory.Other;

        var norm = extension.StartsWith('.') ? extension : "." + extension;
        return ExtensionCategories.GetValueOrDefault(norm, LargeFileCategory.Other);
    }

    internal Task<DiskAnalysisResult> AnalyzeAsync(
        string rootPath,
        long largeFileThresholdBytes = 100L * 1024 * 1024,
        LargeFileCategory categoryFilter = LargeFileCategory.All,
        int maxFolders = 25,
        int maxLargeFiles = 100,
        IProgress<DiskAnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(rootPath))
            throw new ArgumentException("Root path is required.", nameof(rootPath));

        var normalizedRoot = Path.GetFullPath(rootPath.Trim());
        if (!Directory.Exists(normalizedRoot))
        {
            return Task.FromResult(new DiskAnalysisResult([], [], 0, 0, 0, false));
        }

        var threshold = Math.Max(0, largeFileThresholdBytes);
        var folderCap = Math.Max(1, maxFolders);
        var fileCap = Math.Max(1, maxLargeFiles);

        return Task.Run(() =>
        {
            var prevPriority = Thread.CurrentThread.Priority;
            try
            {
                Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
            }
            catch
            {
                // Ignore if thread priority adjustment is restricted.
            }

            try
            {
                return AnalyzeCore(
                    normalizedRoot,
                    threshold,
                    categoryFilter,
                    folderCap,
                    fileCap,
                    progress,
                    cancellationToken);
            }
            finally
            {
                try
                {
                    Thread.CurrentThread.Priority = prevPriority;
                }
                catch
                {
                    // Ignore restore failure.
                }
            }
        }, cancellationToken);
    }

    private static DiskAnalysisResult AnalyzeCore(
        string normalizedRoot,
        long threshold,
        LargeFileCategory categoryFilter,
        int folderCap,
        int fileCap,
        IProgress<DiskAnalysisProgress>? progress,
        CancellationToken ct)
    {
        var folderTotals = new Dictionary<string, (long Bytes, int Files, int Subdirs)>(StringComparer.OrdinalIgnoreCase);
        var largeFiles = new List<LargeFileEntry>();
        long totalFiles = 0;
        long totalBytes = 0;
        var skippedErrors = 0;
        var cancelled = false;

        // Post-order traversal using two stacks so child folder sizes aggregate cleanly into parents.
        var visitStack = new Stack<string>();
        var postOrder = new List<string>();
        visitStack.Push(normalizedRoot);

        while (visitStack.Count > 0)
        {
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
                break;
            }

            var dir = visitStack.Pop();
            postOrder.Add(dir);

            try
            {
                var dirInfo = new DirectoryInfo(dir);
                if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                    continue;

                var subdirs = dirInfo.GetDirectories();
                var validSubdirs = 0;
                foreach (var sub in subdirs)
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    visitStack.Push(sub.FullName);
                    validSubdirs++;
                }

                long directBytes = 0;
                var directFiles = 0;

                foreach (var file in dirInfo.EnumerateFiles())
                {
                    if (ct.IsCancellationRequested)
                    {
                        cancelled = true;
                        break;
                    }

                    if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    long len;
                    DateTime mtime;
                    try
                    {
                        len = file.Length;
                        mtime = file.LastWriteTimeUtc;
                    }
                    catch
                    {
                        skippedErrors++;
                        continue;
                    }

                    directBytes += len;
                    directFiles++;
                    totalBytes += len;
                    totalFiles++;

                    if (len >= threshold)
                    {
                        var category = ClassifyCategory(file.Extension);
                        if (categoryFilter == LargeFileCategory.All || category == categoryFilter)
                        {
                            largeFiles.Add(new LargeFileEntry(
                                file.FullName,
                                file.Name,
                                file.Extension,
                                category,
                                len,
                                mtime));
                        }
                    }

                    if (totalFiles % 500 == 0)
                        progress?.Report(new DiskAnalysisProgress(dir, totalFiles, totalBytes));
                }

                folderTotals[dir] = (directBytes, directFiles, validSubdirs);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                skippedErrors++;
            }
        }

        // Propagate child folder totals up to parents in reverse discovery order.
        for (var i = postOrder.Count - 1; i >= 0; i--)
        {
            var dir = postOrder[i];
            if (!folderTotals.TryGetValue(dir, out var current))
                continue;

            var parent = Path.GetDirectoryName(dir);
            if (!string.IsNullOrEmpty(parent) &&
                !dir.Equals(normalizedRoot, StringComparison.OrdinalIgnoreCase) &&
                folderTotals.TryGetValue(parent, out var parentTotals))
            {
                folderTotals[parent] = (
                    parentTotals.Bytes + current.Bytes,
                    parentTotals.Files + current.Files,
                    parentTotals.Subdirs);
            }
        }

        progress?.Report(new DiskAnalysisProgress(normalizedRoot, totalFiles, totalBytes));

        var largestFolders = folderTotals
            .Where(kv => !kv.Key.Equals(normalizedRoot, StringComparison.OrdinalIgnoreCase) && kv.Value.Bytes > 0)
            .OrderByDescending(kv => kv.Value.Bytes)
            .Take(folderCap)
            .Select(kv => new FolderSizeEntry(
                kv.Key,
                Path.GetFileName(kv.Key),
                kv.Value.Bytes,
                kv.Value.Files,
                kv.Value.Subdirs))
            .ToList();

        var topLargeFiles = largeFiles
            .OrderByDescending(f => f.SizeBytes)
            .ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase)
            .Take(fileCap)
            .ToList();

        return new DiskAnalysisResult(
            largestFolders,
            topLargeFiles,
            totalFiles,
            totalBytes,
            skippedErrors,
            cancelled);
    }

    internal Task<DuplicateScanResult> FindDuplicatesAsync(
        string rootPath,
        long minFileSizeBytes = 1024,
        IProgress<DuplicateScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(rootPath))
            throw new ArgumentException("Root path is required.", nameof(rootPath));

        var normalizedRoot = Path.GetFullPath(rootPath.Trim());
        if (!Directory.Exists(normalizedRoot))
            return Task.FromResult(new DuplicateScanResult([], 0, 0, 0, false));

        var minSize = Math.Max(1, minFileSizeBytes);

        return Task.Run(() =>
        {
            var prevPriority = Thread.CurrentThread.Priority;
            try
            {
                Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
            }
            catch
            {
                // Ignore if restricted.
            }

            try
            {
                return FindDuplicatesCore(normalizedRoot, minSize, progress, cancellationToken);
            }
            finally
            {
                try
                {
                    Thread.CurrentThread.Priority = prevPriority;
                }
                catch
                {
                    // Ignore restore failure.
                }
            }
        }, cancellationToken);
    }

    private static DuplicateScanResult FindDuplicatesCore(
        string normalizedRoot,
        long minSize,
        IProgress<DuplicateScanProgress>? progress,
        CancellationToken ct)
    {
        var bySize = new Dictionary<long, List<FileInfo>>();
        var skipped = 0;
        var cancelled = false;
        var scannedCount = 0;

        // Stage 1: Enumerate files and group by exact byte length.
        progress?.Report(new DuplicateScanProgress("Scanning", 0, 0, normalizedRoot));
        var stack = new Stack<string>();
        stack.Push(normalizedRoot);

        while (stack.Count > 0)
        {
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
                break;
            }

            var dir = stack.Pop();
            if (FileTrust.IsWindowsSystemDirectoryPath(dir))
                continue;

            try
            {
                var dirInfo = new DirectoryInfo(dir);
                if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                    continue;

                foreach (var sub in dirInfo.GetDirectories())
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                        stack.Push(sub.FullName);
                }

                foreach (var file in dirInfo.EnumerateFiles())
                {
                    if (ct.IsCancellationRequested)
                    {
                        cancelled = true;
                        break;
                    }

                    if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    try
                    {
                        scannedCount++;
                        if (scannedCount % 500 == 0)
                            progress?.Report(new DuplicateScanProgress("Scanning", scannedCount, scannedCount, dir));

                        var len = file.Length;
                        if (len < minSize)
                            continue;

                        if (!bySize.TryGetValue(len, out var list))
                        {
                            list = [];
                            bySize[len] = list;
                        }
                        list.Add(file);
                    }
                    catch
                    {
                        skipped++;
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                skipped++;
            }
        }

        if (cancelled)
            return new DuplicateScanResult([], 0, 0, skipped, true);

        var sizeCandidates = bySize.Values.Where(list => list.Count >= 2).SelectMany(list => list).ToList();
        progress?.Report(new DuplicateScanProgress("PartialHash", sizeCandidates.Count, 0, normalizedRoot));

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 4),
            CancellationToken = ct
        };

        // Stage 2: Head 16KB + Tail 16KB partial SHA-256 hash (bounded parallel).
        var byPartial = new ConcurrentDictionary<string, ConcurrentBag<FileInfo>>(StringComparer.Ordinal);
        var processed = 0;

        try
        {
            Parallel.ForEach(sizeCandidates, parallelOptions, file =>
            {
                var count = Interlocked.Increment(ref processed);
                if (count % 50 == 0)
                    progress?.Report(new DuplicateScanProgress("PartialHash", sizeCandidates.Count, count, file.FullName));

                if (!TryComputePartialHash(file.FullName, file.Length, out var partialHex))
                {
                    Interlocked.Increment(ref skipped);
                    return;
                }

                var key = $"{file.Length}:{partialHex}";
                var bag = byPartial.GetOrAdd(key, static _ => []);
                bag.Add(file);
            });
        }
        catch (OperationCanceledException)
        {
            return new DuplicateScanResult([], 0, 0, skipped, true);
        }

        var fullHashCandidates = byPartial.Values.Where(list => list.Count >= 2).SelectMany(list => list).ToList();
        progress?.Report(new DuplicateScanProgress("FullHash", fullHashCandidates.Count, 0, normalizedRoot));

        // Stage 3: Full SHA-256 hash (bounded parallel).
        var byFullHash = new ConcurrentDictionary<string, ConcurrentBag<FileInfo>>(StringComparer.Ordinal);
        processed = 0;

        try
        {
            Parallel.ForEach(fullHashCandidates, parallelOptions, file =>
            {
                var count = Interlocked.Increment(ref processed);
                if (count % 20 == 0)
                    progress?.Report(new DuplicateScanProgress("FullHash", fullHashCandidates.Count, count, file.FullName));

                if (!TryComputeFullSha256(file.FullName, out var fullHex))
                {
                    Interlocked.Increment(ref skipped);
                    return;
                }

                var key = $"{file.Length}:{fullHex}";
                var bag = byFullHash.GetOrAdd(key, static _ => []);
                bag.Add(file);
            });
        }
        catch (OperationCanceledException)
        {
            return new DuplicateScanResult([], 0, 0, skipped, true);
        }

        var groups = new List<DuplicateGroup>();
        long totalReclaimable = 0;
        var totalDuplicateFiles = 0;

        foreach (var kv in byFullHash)
        {
            if (kv.Value.Count < 2)
                continue;

            var sha = kv.Key.Split(':', 2)[1];

            // Keep the oldest file (or shortest path on tie) by default.
            var ordered = kv.Value
                .OrderBy(f => f.LastWriteTimeUtc)
                .ThenBy(f => f.FullName.Length)
                .ThenBy(f => f.FullName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var size = ordered[0].Length;

            var items = ordered
                .Select((f, idx) => new DuplicateFileItem(
                    f.FullName,
                    f.DirectoryName ?? string.Empty,
                    size,
                    f.LastWriteTimeUtc,
                    IsRecommendedKeep: idx == 0))
                .ToList();

            var reclaimable = size * (items.Count - 1);
            totalReclaimable += reclaimable;
            totalDuplicateFiles += items.Count - 1;
            groups.Add(new DuplicateGroup(sha, size, reclaimable, items));
        }

        groups.Sort((a, b) => b.ReclaimableBytes.CompareTo(a.ReclaimableBytes));

        return new DuplicateScanResult(
            groups,
            totalReclaimable,
            totalDuplicateFiles,
            skipped,
            false);
    }

    internal DuplicateCleanResult MoveSelectedDuplicatesToRecycleBin(
        IEnumerable<DuplicateGroup> groups,
        IEnumerable<string> selectedPathsToRemove)
    {
        ArgumentNullException.ThrowIfNull(groups);
        ArgumentNullException.ThrowIfNull(selectedPathsToRemove);

        var selectedSet = new HashSet<string>(
            selectedPathsToRemove.Where(p => !string.IsNullOrWhiteSpace(p)).Select(Path.GetFullPath),
            StringComparer.OrdinalIgnoreCase);

        if (selectedSet.Count == 0)
            return new DuplicateCleanResult(0, 0, 0, [], []);

        var movedPaths = new List<string>();
        var errors = new List<string>();
        var moved = 0;
        var failed = 0;
        long freedBytes = 0;

        foreach (var group in groups)
        {
            var groupPaths = group.Files.Select(f => Path.GetFullPath(f.Path)).ToList();
            var toDeleteInGroup = groupPaths.Where(selectedSet.Contains).ToList();
            if (toDeleteInGroup.Count == 0)
                continue;

            // Safety guard: never delete every copy in a duplicate group.
            if (toDeleteInGroup.Count >= groupPaths.Count)
            {
                var keepPath = group.Files.FirstOrDefault(f => f.IsRecommendedKeep)?.Path ?? groupPaths[0];
                keepPath = Path.GetFullPath(keepPath);
                toDeleteInGroup = toDeleteInGroup
                    .Where(p => !p.Equals(keepPath, StringComparison.OrdinalIgnoreCase))
                    .ToList();

                if (toDeleteInGroup.Count == 0)
                {
                    errors.Add($"Skipped deleting all copies in duplicate group {group.Sha256[..Math.Min(8, group.Sha256.Length)]}.");
                    continue;
                }
            }

            foreach (var path in toDeleteInGroup)
            {
                var res = _recycleMover(path);
                if (res.Success)
                {
                    moved++;
                    freedBytes += group.FileSizeBytes;
                    movedPaths.Add(path);
                }
                else
                {
                    failed++;
                    errors.Add(res.Message);
                }
            }
        }

        return new DuplicateCleanResult(moved, failed, freedBytes, movedPaths, errors);
    }

    internal static bool TryComputePartialHash(string filePath, long fileLength, out string sha256Hex)
    {
        sha256Hex = string.Empty;
        try
        {
            using var fs = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                PartialHashByteCount,
                FileOptions.SequentialScan);

            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var headCount = (int)Math.Min(PartialHashByteCount, fileLength);
            var buffer = new byte[PartialHashByteCount];

            if (headCount > 0)
            {
                var headRead = ReadExactUpTo(fs, buffer, headCount);
                hasher.AppendData(buffer.AsSpan(0, headRead));
            }

            if (fileLength > PartialHashByteCount)
            {
                var tailOffset = Math.Max(PartialHashByteCount, fileLength - PartialHashByteCount);
                var tailCount = (int)(fileLength - tailOffset);
                if (tailCount > 0)
                {
                    fs.Seek(tailOffset, SeekOrigin.Begin);
                    var tailRead = ReadExactUpTo(fs, buffer, tailCount);
                    hasher.AppendData(buffer.AsSpan(0, tailRead));
                }
            }

            sha256Hex = Convert.ToHexString(hasher.GetHashAndReset());
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static int ReadExactUpTo(FileStream fs, byte[] buffer, int count)
    {
        var totalRead = 0;
        while (totalRead < count)
        {
            var read = fs.Read(buffer, totalRead, count - totalRead);
            if (read == 0) break;
            totalRead += read;
        }
        return totalRead;
    }

    internal static bool TryComputeFullSha256(string filePath, out string sha256Hex)
    {
        sha256Hex = string.Empty;
        try
        {
            using var fs = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                256 * 1024,
                FileOptions.SequentialScan);

            var hash = SHA256.HashData(fs);
            sha256Hex = Convert.ToHexString(hash);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
