using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    // ── 1. DOWNLOAD HISTORY ──────────────────────────────────────────────────
    // Collects recent download activity from:
    //   a) %USERPROFILE%\Downloads folder (top directory + up to 16 subdirectories)
    //   b) %USERPROFILE%\Desktop and %TEMP% folders (actionable extensions)
    //   c) %AppData%\Microsoft\Windows\Recent\ LNK files (target name, path, time)
    //   d) Fixed NTFS Recycle Bin $I* deletion metadata (actionable extensions)
    // Computes bounded SHA-256 hashes (<= 16 MiB each, 128 MiB budget) for executables/plugins/scripts.
    private static async Task<Collection> DownloadHistoryEvidence(CancellationToken token)
    {
        var records = new List<Evidence>();
        var limited = false;
        const int limit = 120;
        const long maxSingleHashBytes = 16L * 1024 * 1024;
        long hashBudgetRemaining = 128L * 1024 * 1024;

        var downloadsActionable = new List<DownloadCandidate>();
        var downloadsGeneric = new List<DownloadCandidate>();
        var desktopActionable = new List<DownloadCandidate>();
        var tempActionable = new List<DownloadCandidate>();
        var publicActionable = new List<DownloadCandidate>();
        var recentLinks = new List<RecentLinkCandidate>();
        var recycleDeleted = new List<RecycleBinCandidate>();

        // a) Downloads folder (top directory + up to 16 immediate subdirectories)
        try
        {
            var downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            CollectFolderCandidates(downloads, "windows-downloads-folder", includeSubdirectories: true, includeGeneric: true,
                downloadsActionable, downloadsGeneric, ref limited, token);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        // b) Desktop folder (actionable extensions)
        try
        {
            var desktop = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Desktop");
            CollectFolderCandidates(desktop, "windows-desktop-folder", includeSubdirectories: true, includeGeneric: false,
                desktopActionable, null, ref limited, token);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        // c) Temp folder (top directory + up to 24 newest unpacked subdirectories)
        try
        {
            var temp = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
            CollectFolderCandidates(temp, "windows-temp-folder", includeSubdirectories: true, includeGeneric: false,
                tempActionable, null, ref limited, token, maxSubdirs: 24);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException) { limited = true; }

        // c2) C:\Users\Public & C:\Users\Public\Downloads (common staging paths)
        try
        {
            var publicRoot = Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments);
            var usersPublic = !string.IsNullOrEmpty(publicRoot) ? Path.GetDirectoryName(publicRoot) : @"C:\Users\Public";
            if (!string.IsNullOrEmpty(usersPublic) && Directory.Exists(usersPublic))
            {
                CollectFolderCandidates(usersPublic, "windows-public-folder", includeSubdirectories: false, includeGeneric: false,
                    publicActionable, null, ref limited, token);
                var pubDl = Path.Combine(usersPublic, "Downloads");
                CollectFolderCandidates(pubDl, "windows-public-folder", includeSubdirectories: true, includeGeneric: false,
                    publicActionable, null, ref limited, token, maxSubdirs: 8);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        // d) Recent folder: LNK files with actionable target extensions
        try
        {
            var recent = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Recent));
            if (Directory.Exists(recent) && !HasReparsePoint(recent))
            {
                var recentFiles = Directory.EnumerateFiles(recent, "*.lnk", SearchOption.TopDirectoryOnly)
                    .Select(f => (Path: f, ModifiedUtc: SafeLastWriteTimeUtc(f)))
                    .OrderByDescending(x => x.ModifiedUtc)
                    .Take(256);
                foreach (var (lnk, modifiedUtc) in recentFiles)
                {
                    token.ThrowIfCancellationRequested();
                    if (recentLinks.Count >= 40) { limited = true; break; }
                    string? targetPath = null;
                    try
                    {
                        if (!HasReparsePoint(lnk))
                        {
                            using var fs = new FileStream(lnk, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
                            if (fs.Length is >= 76 and <= 65536)
                            {
                                var bytes = new byte[(int)Math.Min(fs.Length, 32768)];
                                var read = fs.Read(bytes, 0, bytes.Length);
                                if (read >= 76)
                                    targetPath = ExtractLnkTargetPath(bytes.AsSpan(0, read));
                            }
                        }
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }

                    var linkName = Path.GetFileNameWithoutExtension(lnk);
                    var ext = Path.GetExtension(linkName);
                    if (string.IsNullOrEmpty(ext) && targetPath is not null)
                        ext = Path.GetExtension(targetPath);
                    if (!IsRecentLinkExtension(ext)) continue;

                    var targetLeaf = targetPath is not null ? Path.GetFileName(targetPath) : null;
                    var candidateName = !string.IsNullOrEmpty(Path.GetExtension(linkName)) || string.IsNullOrEmpty(targetLeaf)
                        ? linkName
                        : targetLeaf;
                    var safeName = SafeName(candidateName);
                    if (safeName is null) continue;

                    DateTimeOffset? accessed = modifiedUtc > DateTime.MinValue && modifiedUtc <= DateTime.UtcNow ? modifiedUtc : null;
                    var cleanTarget = targetPath is { Length: <= 512 } && !targetPath.Any(char.IsControl) ? targetPath : null;
                    recentLinks.Add(new(safeName, accessed, cleanTarget, "windows-recent-folder"));
                }

                // d2) Windows JumpLists (AutomaticDestinations): extract embedded UTF-16LE paths for deleted/moved executables
                CollectJumpListCandidates(Path.Combine(recent, "AutomaticDestinations"), recentLinks, ref limited, token);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        // e) Recycle Bin $I metadata parser (read-only)
        CollectRecycleBinCandidates(recycleDeleted, ref limited, token);

        // Prioritize threat-named candidates first, then newest-first within each group
        downloadsActionable.Sort((a, b) => CompareDownloadCandidates(a, b));
        desktopActionable.Sort((a, b) => CompareDownloadCandidates(a, b));
        tempActionable.Sort((a, b) => CompareDownloadCandidates(a, b));
        publicActionable.Sort((a, b) => CompareDownloadCandidates(a, b));

        // Reserve slots across actionable sources first so generic Downloads files never crowd out Desktop/Temp/Public/Recent/RecycleBin artifacts.
        var selectedFiles = new List<DownloadCandidate>(limit);
        var selectedRecent = new List<RecentLinkCandidate>(40);
        var selectedRecycle = new List<RecycleBinCandidate>(32);
        int dAct = 0, deskAct = 0, tempAct = 0, pubAct = 0, recIdx = 0, recycIdx = 0, dGen = 0;

        int SelectedCount() => selectedFiles.Count + selectedRecent.Count + selectedRecycle.Count;

        void TakeFiles(List<DownloadCandidate> source, ref int cursor, int count)
        {
            while (cursor < source.Count && count > 0 && SelectedCount() < limit)
            {
                selectedFiles.Add(source[cursor++]);
                count--;
            }
        }
        void TakeRecent(int count)
        {
            while (recIdx < recentLinks.Count && count > 0 && SelectedCount() < limit)
            {
                selectedRecent.Add(recentLinks[recIdx++]);
                count--;
            }
        }
        void TakeRecycle(int count)
        {
            while (recycIdx < recycleDeleted.Count && count > 0 && SelectedCount() < limit)
            {
                selectedRecycle.Add(recycleDeleted[recycIdx++]);
                count--;
            }
        }

        TakeFiles(downloadsActionable, ref dAct, 25);
        TakeFiles(desktopActionable, ref deskAct, 18);
        TakeFiles(tempActionable, ref tempAct, 22);
        TakeFiles(publicActionable, ref pubAct, 12);
        TakeRecent(18);
        TakeRecycle(25);
        TakeFiles(downloadsActionable, ref dAct, limit);
        TakeFiles(desktopActionable, ref deskAct, limit);
        TakeFiles(tempActionable, ref tempAct, limit);
        TakeFiles(publicActionable, ref pubAct, limit);
        TakeRecent(limit);
        TakeRecycle(limit);
        TakeFiles(downloadsGeneric, ref dGen, limit);

        if (dAct < downloadsActionable.Count || deskAct < desktopActionable.Count ||
            tempAct < tempActionable.Count || pubAct < publicActionable.Count ||
            recIdx < recentLinks.Count || recycIdx < recycleDeleted.Count || dGen < downloadsGeneric.Count)
            limited = true;

        long heuristicBudget = FileHeuristics.DefaultTotalInspectBudget;
        foreach (var item in selectedFiles)
        {
            token.ThrowIfCancellationRequested();
            var safeName = SafeName(Path.GetFileName(item.Path));
            if (safeName is null) { limited = true; continue; }

            DateTimeOffset? modified = null;
            long? size = null;
            string? sha256 = null;
            var evidenceValue = item.Category;
            string? relatedName = null;
            try
            {
                if (HasReparsePoint(item.Path)) { limited = true; continue; }
                var info = new FileInfo(item.Path);
                var dt = info.LastWriteTimeUtc;
                if (dt <= DateTime.UtcNow) modified = dt;
                size = info.Length;

                if (item.Category is "executable-download" or "plugin-download" or "script-download" &&
                    size <= maxSingleHashBytes)
                {
                    if (size <= hashBudgetRemaining)
                    {
                        var (hash, consumed, hashLimited) = await TryComputeSha256Async(item.Path, size.Value, hashBudgetRemaining, token);
                        sha256 = hash;
                        hashBudgetRemaining -= Math.Min(consumed, hashBudgetRemaining);
                        if (hashLimited) limited = true;
                    }
                    else
                    {
                        limited = true;
                    }

                    if (item.Category is "executable-download" or "plugin-download" &&
                        (safeName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                         safeName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                         safeName.EndsWith(".asi", StringComparison.OrdinalIgnoreCase)) &&
                        FileTrust.Check(item.Path) != "trusted-offline")
                    {
                        var heuristic = FileHeuristics.InspectBinary(item.Path, ref heuristicBudget);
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
                    }
                }
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { continue; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }

            records.Add(new("download-history", "collected", evidenceValue)
            {
                Name = safeName,
                ObservedAt = modified,
                SizeBytes = size,
                Sha256 = sha256,
                RelatedName = relatedName,
                FullPath = item.Path.Length <= 512 && !item.Path.Any(char.IsControl) ? item.Path : null,
                Provenance = item.Provenance
            });
        }

        foreach (var link in selectedRecent)
        {
            records.Add(new("download-history", "collected", "recent-link")
            {
                Name = link.Name,
                ObservedAt = link.ObservedAt,
                FullPath = link.FullPath,
                Provenance = link.Provenance
            });
        }

        foreach (var deleted in selectedRecycle)
        {
            records.Add(new("download-history", "collected", "recycle-bin-deleted")
            {
                Name = deleted.Name,
                FullPath = deleted.FullPath,
                SizeBytes = deleted.SizeBytes,
                ObservedAt = deleted.ObservedAt,
                Provenance = "windows-recycle-bin"
            });
        }

        return records.Count == 0 && !limited
            ? new Collection("absent", records)
            : new Collection(limited ? "limited" : "collected", records,
                limited ? (records.Count >= limit ? "record_limit" : "source_error") : null);
    }

    private sealed record DownloadCandidate(string Path, string Category, string Provenance, DateTime ModifiedUtc);
    private sealed record RecentLinkCandidate(string Name, DateTimeOffset? ObservedAt, string? FullPath, string Provenance);
    private sealed record RecycleBinCandidate(string Name, string? FullPath, long? SizeBytes, DateTimeOffset? ObservedAt);

    private static int CompareDownloadCandidates(DownloadCandidate a, DownloadCandidate b)
    {
        var tA = FileHeuristics.IsKnownThreatName(Path.GetFileName(a.Path)) ? 0 : 1;
        var tB = FileHeuristics.IsKnownThreatName(Path.GetFileName(b.Path)) ? 0 : 1;
        if (tA != tB) return tA.CompareTo(tB);
        return b.ModifiedUtc.CompareTo(a.ModifiedUtc);
    }

    private static void CollectJumpListCandidates(
        string autoDestDir,
        List<RecentLinkCandidate> recentLinks,
        ref bool limited,
        CancellationToken token)
    {
        try
        {
            if (!Directory.Exists(autoDestDir) || HasReparsePoint(autoDestDir)) return;
            var seen = new HashSet<string>(recentLinks.Select(r => r.FullPath ?? r.Name), StringComparer.OrdinalIgnoreCase);
            var files = Directory.EnumerateFiles(autoDestDir, "*.automaticDestinations-ms", SearchOption.TopDirectoryOnly)
                .Select(f => (Path: f, ModifiedUtc: SafeLastWriteTimeUtc(f)))
                .OrderByDescending(x => x.ModifiedUtc)
                .Take(24);
            foreach (var (file, modifiedUtc) in files)
            {
                token.ThrowIfCancellationRequested();
                if (recentLinks.Count >= 40) { limited = true; break; }
                try
                {
                    if (HasReparsePoint(file)) continue;
                    var info = new FileInfo(file);
                    if (info.Length is < 64 or > 262144) continue;
                    var bytes = File.ReadAllBytes(file);
                    var accessed = modifiedUtc > DateTime.MinValue && modifiedUtc <= DateTime.UtcNow ? (DateTimeOffset?)modifiedUtc : null;
                    foreach (var target in ExtractEmbeddedUtf16WindowsPaths(bytes))
                    {
                        var ext = Path.GetExtension(target);
                        if (!IsRecentLinkExtension(ext)) continue;
                        var safeName = SafeName(Path.GetFileName(target));
                        if (safeName is null || !seen.Add(target)) continue;
                        var clean = target.Length <= 512 && !target.Any(char.IsControl) ? target : null;
                        recentLinks.Add(new(safeName, accessed, clean, "windows-jumplist-folder"));
                        if (recentLinks.Count >= 40) break;
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static IEnumerable<string> ExtractEmbeddedUtf16WindowsPaths(byte[] bytes)
    {
        var found = new List<string>();
        // Match UTF-16LE "X:\" prefix: [A-Z], 0, ':', 0, '\', 0
        for (var i = 0; i <= bytes.Length - 14 && found.Count < 16; i += 2)
        {
            if (bytes[i + 1] != 0 || bytes[i + 2] != (byte)':' || bytes[i + 3] != 0 ||
                bytes[i + 4] != (byte)'\\' || bytes[i + 5] != 0)
                continue;
            var drive = (char)bytes[i];
            if (!char.IsAsciiLetter(drive)) continue;
            var charEnd = i;
            while (charEnd + 1 < bytes.Length && charEnd - i < 520)
            {
                var ch = (char)(bytes[charEnd] | (bytes[charEnd + 1] << 8));
                if (ch == '\0' || char.IsControl(ch) || ch is '"' or '<' or '>' or '|') break;
                charEnd += 2;
            }
            if (charEnd - i >= 12)
            {
                var text = Encoding.Unicode.GetString(bytes, i, charEnd - i).Trim();
                if (Path.IsPathFullyQualified(text) && text.IndexOf('.') > 3)
                    found.Add(text);
                i = Math.Max(i, charEnd - 2);
            }
        }
        return found;
    }

    private static void CollectRecycleBinCandidates(
        List<RecycleBinCandidate> candidates,
        ref bool limited,
        CancellationToken token)
    {
        var recycleRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (drive.IsReady && drive.DriveType == DriveType.Fixed &&
                        string.Equals(drive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                    {
                        recycleRoots.Add(Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin"));
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or DriveNotFoundException) { }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }

        if (recycleRoots.Count == 0)
        {
            var sysRoot = Path.GetPathRoot(Environment.SystemDirectory);
            if (!string.IsNullOrEmpty(sysRoot))
                recycleRoots.Add(Path.Combine(sysRoot, "$Recycle.Bin"));
        }

        var metaFiles = new List<(string Path, DateTime ModifiedUtc)>();
        foreach (var recycleRoot in recycleRoots.Take(4))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (!Directory.Exists(recycleRoot) || HasReparsePoint(recycleRoot)) continue;
                foreach (var sidDir in Directory.EnumerateDirectories(recycleRoot))
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        if (HasReparsePoint(sidDir)) continue;
                        foreach (var file in Directory.EnumerateFiles(sidDir, "$I*", SearchOption.TopDirectoryOnly).Take(256))
                        {
                            token.ThrowIfCancellationRequested();
                            metaFiles.Add((file, SafeLastWriteTimeUtc(file)));
                        }
                    }
                    catch (Exception e) when (e is UnauthorizedAccessException or IOException or System.Security.SecurityException)
                    {
                        // Other users' or SYSTEM SID directories in $Recycle.Bin normally deny access.
                    }
                }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException or System.Security.SecurityException) { }
        }

        var orderedFiles = metaFiles.OrderByDescending(x => x.ModifiedUtc).Take(64);
        if (metaFiles.Count > 64) limited = true;

        var parsed = new List<RecycleBinCandidate>(64);
        var bytes = new byte[4096];
        foreach (var (iFile, _) in orderedFiles)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (HasReparsePoint(iFile)) continue;
                using var fs = new FileStream(iFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
                var readLen = 0;
                while (readLen < bytes.Length)
                {
                    var n = fs.Read(bytes, readLen, bytes.Length - readLen);
                    if (n == 0) break;
                    readLen += n;
                }
                if (readLen < 28) continue;

                var version = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(0, 8));
                long origSize;
                string? origPath = null;
                if (version == 2 && readLen >= 28)
                {
                    origSize = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(8, 8));
                    var charCount = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(24, 4));
                    if (charCount is > 0 and <= 520 && 28 + charCount * 2 <= readLen)
                        origPath = Encoding.Unicode.GetString(bytes, 28, charCount * 2).TrimEnd('\0');
                }
                else if (version == 1 && readLen >= 544)
                {
                    origSize = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(8, 8));
                    var raw = Encoding.Unicode.GetString(bytes, 24, Math.Min(520, readLen - 24));
                    var nul = raw.IndexOf('\0');
                    origPath = nul >= 0 ? raw[..nul] : raw;
                }
                else
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(origPath) || origPath.Any(char.IsControl)) continue;
                var ext = Path.GetExtension(origPath);
                if (!IsRecycleBinActionableExtension(ext)) continue;

                var safeName = SafeName(Path.GetFileName(origPath));
                if (safeName is null) continue;

                var deletedTime = ArtifactParsing.FileTime(bytes.AsSpan(16, 8));
                var cleanPath = origPath.Length <= 512 && (Path.IsPathFullyQualified(origPath) || origPath.Contains('\\'))
                    ? origPath
                    : null;
                long? validSize = origSize is >= 0 and <= 1_099_511_627_776L ? origSize : null;
                parsed.Add(new(safeName, cleanPath, validSize, deletedTime));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }

        candidates.AddRange(parsed.OrderByDescending(p => p.ObservedAt ?? DateTimeOffset.MinValue));
    }

    private static bool IsRecycleBinActionableExtension(string ext) =>
        ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".lua", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".pf", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".rar", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".7z", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".vbs", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".jar", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".py", StringComparison.OrdinalIgnoreCase);

    private static void CollectFolderCandidates(
        string root,
        string provenance,
        bool includeSubdirectories,
        bool includeGeneric,
        List<DownloadCandidate> actionable,
        List<DownloadCandidate>? generic,
        ref bool limited,
        CancellationToken token,
        int maxSubdirs = 16)
    {
        if (!Directory.Exists(root) || HasReparsePoint(root)) return;

        var dirs = new List<string> { root };
        if (includeSubdirectories)
        {
            try
            {
                var subDirs = Directory.EnumerateDirectories(root)
                    .Where(sub => !HasReparsePoint(sub))
                    .Select(sub => (Dir: sub, ModifiedUtc: SafeLastWriteTimeUtc(sub)))
                    .OrderByDescending(x => x.ModifiedUtc)
                    .Take(maxSubdirs + 1)
                    .ToArray();
                if (subDirs.Length > maxSubdirs) limited = true;
                foreach (var x in subDirs.Take(maxSubdirs))
                {
                    token.ThrowIfCancellationRequested();
                    dirs.Add(x.Dir);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
        }

        var maxPerDir = includeSubdirectories ? 512 : 2048;
        var gatheredActionable = new List<DownloadCandidate>();
        var gatheredGeneric = generic is null ? null : new List<DownloadCandidate>();

        foreach (var dir in dirs)
        {
            try
            {
                var scanned = 0;
                foreach (var file in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
                {
                    token.ThrowIfCancellationRequested();
                    if (++scanned > maxPerDir) { limited = true; break; }
                    var category = DownloadCategory(Path.GetExtension(file), includeGeneric);
                    if (category is null) continue;
                    var modified = SafeLastWriteTimeUtc(file);
                    var candidate = new DownloadCandidate(file, category, provenance, modified);
                    if (category == "file-download")
                        gatheredGeneric?.Add(candidate);
                    else
                        gatheredActionable.Add(candidate);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
        }

        actionable.AddRange(gatheredActionable.OrderByDescending(c => c.ModifiedUtc).Take(120));
        if (gatheredActionable.Count > 120) limited = true;
        if (generic is not null && gatheredGeneric is not null)
        {
            generic.AddRange(gatheredGeneric.OrderByDescending(c => c.ModifiedUtc).Take(120));
            if (gatheredGeneric.Count > 120) limited = true;
        }
    }

    private static DateTime SafeLastWriteTimeUtc(string path)
    {
        try { return File.GetLastWriteTimeUtc(path); }
        catch { return DateTime.MinValue; }
    }

    private static string? DownloadCategory(string ext, bool includeGeneric)
    {
        if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".com", StringComparison.OrdinalIgnoreCase))
            return "executable-download";
        if (ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".asi", StringComparison.OrdinalIgnoreCase))
            return "plugin-download";
        if (ext.Equals(".lua", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".vbs", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".py", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".jar", StringComparison.OrdinalIgnoreCase))
            return "script-download";
        if (ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".rar", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".7z", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".gz", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".iso", StringComparison.OrdinalIgnoreCase))
            return "archive-download";
        return includeGeneric ? "file-download" : null;
    }

    private static bool IsRecentLinkExtension(string ext) =>
        ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".lua", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".rar", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".7z", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".vbs", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".iso", StringComparison.OrdinalIgnoreCase);

    private static async Task<(string? Hash, long Consumed, bool Limited)> TryComputeSha256Async(
        string path, long expectedSize, long budgetRemaining, CancellationToken token)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var size = stream.Length;
            if (size != expectedSize || size > budgetRemaining) return (null, 0, true);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[65536];
            long readTotal = 0;
            while (true)
            {
                token.ThrowIfCancellationRequested();
                var allowed = FileSelection.AllowedRead(budgetRemaining, readTotal, buffer.Length);
                if (allowed == 0) break;
                var read = await stream.ReadAsync(buffer.AsMemory(0, allowed), token);
                if (read == 0) break;
                readTotal += read;
                hasher.AppendData(buffer, 0, read);
            }
            if (readTotal != size || stream.Length != size) return (null, readTotal, true);
            return (Convert.ToHexString(hasher.GetHashAndReset()), readTotal, false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return (null, 0, true);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr hService,
        int infoLevel,
        ref SERVICE_STATUS_PROCESS lpBuffer,
        int cbBufSize,
        out int pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    // ── 2. LOG CLEANER TRACES ─────────────────────────────────────────────────
    // Detects evidence of log-cleaning tool usage, critical forensic service tampering,
    // and known BYOVD/mapper kernel driver traces:
    //   - Forensic service stopped/restarted (SysMain, DPS, PcaSvc, DiagTrack, EventLog)
    //   - Known BYOVD/mapper kernel driver traces in Services registry
    //   - Known cleaner / anti-forensic / process tools in Prefetch, Uninstall, LocalAppData
    // Does NOT read cleaner tool logs, settings, or run them.
    private static Task<Collection> LogCleanerTracesEvidence(CancellationToken token)
    {
        const int limit = 60;
        var records = new List<Evidence>();
        var limited = false;

        // a) Check critical forensic services for tampering / recent restart
        CollectServiceTamperTraces(records, limit, token);

        // b) Check Services registry for BYOVD / mapper kernel driver traces
        if (records.Count < limit)
            CollectByovdDriverTraces(records, limit, ref limited, token);

        // b2) Check Keyboard/Mouse UpperFilters & Interception / HidHide input drivers
        if (records.Count < limit)
            CollectInputFilterDriverTraces(records, limit, token);

        // b3) Check Event ID 7045 recent kernel driver / non-standard service installs (last 7 days)
        if (records.Count < limit)
            CollectKernelServiceInstalls(records, limit, token);

        // Known log/trace cleaners and diagnostic / memory / process tools
        var knownCleaners = new[] {
            "CCleaner", "CCleaner64", "CCleanerBrowser",
            "BleachBit", "bleachbit",
            "Eraser", "Eraser64",
            "MiniTool Partition Wizard",
            "PrivaZer", "privazer",
            "Wise Disk Cleaner", "WiseDiskCleaner",
            "Wise Registry Cleaner",
            "DBAN",
            "O&O SafeErase", "SafeErase",
            "FileShredder",
            "Glary Utilities",
            "Advanced SystemCare",
            "CrystalDiskInfo",
            "TFC", "TempFileCleaner",
            "MalwareBytes AntiMalware", "mbam",
            "RogueKiller",
            "ProcessHacker", "Process Hacker",
            "SystemInformer", "System Informer",
            "CheatEngine", "Cheat Engine", "cheatengine-x86_64", "cheatengine-x86_64-SSE4-AVX2", "cheatengine-i386",
            "x64dbg", "x32dbg",
            "HTTPDebugger", "HTTP Debugger", "HTTPDebuggerUI", "HTTPDebuggerPro",
            "Fiddler",
            "Wireshark",
            "SDelete", "sdelete64",
            "BCWipe",
            "Cipher",
            "RevoUninstaller", "Revo Uninstaller", "RevoUninstallerPro",
            "IObitUninstaller", "IObit Uninstaller",
            "R-Wipe", "EvidenceEliminator", "SystemNinja", "CleanMgrPlus",
            "WinPrefetchView", "LastActivityView", "ExecutedProgramsList",
            "USBDeview", "USBOblivion", "HxD",
            "Eulen", "redENGINE", "Skript", "Susano", "Macho", "Gosth",
            "TZProject", "Lumia", "Keyser", "Xenos", "Xenos64", "ExtremeInjector",
            "ReClass", "kdmapper", "drvmap", "PCILeech", "Kmbox", "Makcu",
            "AutoHotkey", "AutoHotkeyU64", "TinyTask", "Clumsy", "NetLimiter",
            "keyauth"
        };

        // c) Check Prefetch for cleaner / tool / loader executables (up to 2048 files newest-first)
        try
        {
            var prefetch = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            if (Directory.Exists(prefetch) && !HasReparsePoint(prefetch))
            {
                foreach (var pf in Directory.EnumerateFiles(prefetch, "*.pf", SearchOption.TopDirectoryOnly)
                    .Select(p => (Path: p, LastWrite: SafeLastWriteTimeUtc(p)))
                    .OrderByDescending(x => x.LastWrite)
                    .Take(2048))
                {
                    token.ThrowIfCancellationRequested();
                    if (records.Count >= limit) { limited = true; break; }
                    var pfPath = pf.Path;
                    var pfName = Path.GetFileNameWithoutExtension(pfPath); // e.g. "CCLEANER64.EXE-ABCDEF01"
                    var exeNameEnd = pfName.LastIndexOf('-');
                    var exeBase = exeNameEnd > 0 ? pfName[..exeNameEnd] : pfName;
                    var exeNoExt = exeBase.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? exeBase[..^4] : exeBase;
                    if (!knownCleaners.Any(c => exeNoExt.Equals(c, StringComparison.OrdinalIgnoreCase) ||
                            exeNoExt.Contains(c.Replace(" ", ""), StringComparison.OrdinalIgnoreCase)) &&
                        !FileHeuristics.IsKnownThreatName(exeBase))
                        continue;
                    var safeName = SafeName(exeBase);
                    if (safeName is null) continue;
                    DateTimeOffset? lastRun = pf.LastWrite > DateTime.MinValue && pf.LastWrite <= DateTime.UtcNow ? pf.LastWrite : null;
                    records.Add(new("log-cleaner-traces", "collected", "cleaner-prefetch")
                    {
                        Name = safeName,
                        ObservedAt = lastRun,
                        Provenance = "windows-prefetch-directory"
                    });
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or DirectoryNotFoundException) { limited = true; }

        // d) Check Uninstall registry for cleaner software
        foreach (var hive in new[] { Registry.LocalMachine, Registry.CurrentUser })
        foreach (var regPath in new[] {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
        {
            if (records.Count >= limit) { limited = true; break; }
            try
            {
                using var uninstall = hive.OpenSubKey(regPath);
                if (uninstall is null) continue;
                foreach (var appKey in ArtifactNames(uninstall, false, token, () => limited = true).Take(256))
                {
                    if (records.Count >= limit) { limited = true; break; }
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        using var app = uninstall.OpenSubKey(appKey);
                        if (app is null) continue;
                        var displayName = app.GetValue("DisplayName") as string;
                        if (displayName is null) continue;
                        if (!knownCleaners.Any(c => !c.Equals("Cipher", StringComparison.OrdinalIgnoreCase) &&
                            displayName.Contains(c, StringComparison.OrdinalIgnoreCase))) continue;
                        var sanitized = new string(displayName
                            .Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' ')
                            .Take(64)
                            .ToArray()).Trim();
                        var safeName = SafeName(sanitized) ?? "cleaner";
                        records.Add(new("log-cleaner-traces", "collected", "cleaner-installed")
                        {
                            Name = safeName,
                            Provenance = "windows-uninstall-registry"
                        });
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }
        }

        // e) Check LocalAppData for KeyAuth loader artifacts
        if (records.Count < limit)
        {
            try
            {
                var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrEmpty(localAppData) && Directory.Exists(localAppData) && !HasReparsePoint(localAppData))
                {
                    foreach (var entry in Directory.EnumerateFileSystemEntries(localAppData, "*", SearchOption.TopDirectoryOnly).Take(256))
                    {
                        token.ThrowIfCancellationRequested();
                        if (records.Count >= limit) { limited = true; break; }
                        var leaf = Path.GetFileName(entry);
                        if (string.IsNullOrEmpty(leaf) || !leaf.Contains("keyauth", StringComparison.OrdinalIgnoreCase)) continue;
                        var safeName = SafeName(leaf) ?? "KeyAuth";
                        records.Add(new("log-cleaner-traces", "collected", "cleaner-installed")
                        {
                            Name = safeName,
                            Provenance = "windows-local-appdata"
                        });
                    }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }
        }

        return Task.FromResult(records.Count == 0 && !limited
            ? new Collection("absent", records)
            : new Collection(limited ? "limited" : "collected", records,
                limited ? (records.Count >= limit ? "record_limit" : "query_limit") : null));
    }

    private static void CollectServiceTamperTraces(List<Evidence> records, int limit, CancellationToken token)
    {
        const uint scManagerConnect = 0x0001;
        const uint serviceQueryStatus = 0x0004;
        const int scStatusProcessInfo = 0;
        const uint serviceStopped = 1;
        const uint serviceRunning = 4;
        string[] criticalServices = ["SysMain", "DPS", "PcaSvc", "DiagTrack", "EventLog"];

        var scm = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, scManagerConnect);
            if (scm == IntPtr.Zero) return;

            var now = DateTimeOffset.UtcNow;
            var osBoot = now - TimeSpan.FromMilliseconds(Environment.TickCount64);
            var uptimeMinutes = (now - osBoot).TotalMinutes;

            foreach (var svc in criticalServices)
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= limit) break;

                var svcHandle = IntPtr.Zero;
                try
                {
                    svcHandle = OpenServiceW(scm, svc, serviceQueryStatus);
                    if (svcHandle == IntPtr.Zero) continue;

                    var status = new SERVICE_STATUS_PROCESS();
                    if (!QueryServiceStatusEx(svcHandle, scStatusProcessInfo, ref status,
                            Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out _))
                        continue;

                    string startMode = "?";
                    try
                    {
                        using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{svc}");
                        if (svcKey is not null && RegistryDword06(svcKey, "Start") is uint startDword)
                            startMode = startDword.ToString(CultureInfo.InvariantCulture);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }

                    if (status.dwCurrentState == serviceStopped)
                    {
                        records.Add(new("log-cleaner-traces", "collected", "service-stopped")
                        {
                            Name = svc,
                            FullPath = $"Kritik adli iz servisi ({svc}) durdurulmuş (Start={startMode})",
                            Provenance = "windows-service-tamper"
                        });
                    }
                    else if (status.dwCurrentState == serviceRunning && status.dwProcessId > 0)
                    {
                        DateTimeOffset? procStart = null;
                        try
                        {
                            using var proc = Process.GetProcessById((int)status.dwProcessId);
                            procStart = proc.StartTime.ToUniversalTime();
                        }
                        catch (Exception e) when (e is ArgumentException or Win32Exception or InvalidOperationException or NotSupportedException) { }

                        if (procStart is { } ps &&
                            uptimeMinutes > 20 &&
                            (ps - osBoot).TotalMinutes > 10 &&
                            (now - ps).TotalMinutes <= 90)
                        {
                            records.Add(new("log-cleaner-traces", "collected", "service-restarted-recently")
                            {
                                Name = svc,
                                ObservedAt = ps <= now ? ps : null,
                                FullPath = $"Adli servis ({svc}, PID {status.dwProcessId}) sistem açılışından sonra yakın zamanda yeniden başlatılmış",
                                Provenance = "windows-service-tamper"
                            });
                        }
                    }
                }
                finally
                {
                    if (svcHandle != IntPtr.Zero) CloseServiceHandle(svcHandle);
                }
            }
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or UnauthorizedAccessException) { }
        finally
        {
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    private static void CollectByovdDriverTraces(
        List<Evidence> records,
        int limit,
        ref bool limited,
        CancellationToken token)
    {
        string[] knownSysDrivers = [
            "iqvw64e.sys", "capcom.sys", "gdrv.sys", "rtcore64.sys",
            "dbutil_2_3.sys", "winring0x64.sys", "asio64.sys", "physmem.sys",
            "naldrv.sys", "elrawdisk.sys", "ene.sys", "amifldrv64.sys",
            "asupio64.sys", "asio2.sys", "asio3.sys", "gio.sys",
            "eneio64.sys", "msio64.sys", "glckio2.sys", "phymemx64.sys",
            "zam64.sys", "truesight.sys", "echodrv.sys", "neacsafe64.sys",
            "mhyprot2.sys", "procexp152.sys", "throttlestop.sys",
            "kprocesshacker.sys", "dbk64.sys"
        ];
        string[] mapperTokens = ["kdmapper", "drvmap", "kprocesshacker", "dbk64", "echodrv"];
        string[] directCheckNames = [
            "iqvw64e", "iqvw64e.sys", "capcom", "capcom.sys", "gdrv", "gdrv.sys",
            "rtcore64", "rtcore64.sys", "dbutil_2_3", "dbutil_2_3.sys",
            "WinRing0_1_2_0", "winring0x64", "winring0x64.sys",
            "asio64", "asio64.sys", "physmem", "physmem.sys",
            "naldrv", "naldrv.sys", "elrawdisk", "elrawdisk.sys",
            "ene", "ene.sys", "amifldrv64", "amifldrv64.sys",
            "AsUpIO64", "AsUpIO64.sys", "AsIO2", "AsIO2.sys", "AsIO3", "AsIO3.sys",
            "GIO", "gio.sys", "EneIo64", "eneio64.sys", "MsIo64", "msio64.sys",
            "GLCKIo2", "glckio2.sys", "PhyMemx64", "phymemx64.sys", "Zam64", "zam64.sys",
            "TrueSight", "truesight.sys", "EchoDrv", "echodrv.sys", "NeacSafe64", "neacsafe64.sys",
            "mhyprot2", "mhyprot2.sys", "PROCEXP152", "procexp152.sys",
            "ThrottleStop", "throttlestop.sys", "kprocesshacker", "kprocesshacker.sys",
            "dbk64", "dbk64.sys", "kdmapper", "drvmap"
        ];

        var seenServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void InspectServiceSubkey(RegistryKey servicesRoot, string subkeyName, bool requireKernelTypeWhenUnmatched)
        {
            if (records.Count >= limit || !seenServices.Add(subkeyName)) return;
            try
            {
                using var svcKey = servicesRoot.OpenSubKey(subkeyName);
                if (svcKey is null) return;

                var serviceType = RegistryDword06(svcKey, "Type");
                var nameMatched = IsByovdServiceOrFileMatch(subkeyName, knownSysDrivers, mapperTokens);
                if (requireKernelTypeWhenUnmatched && !nameMatched && serviceType is not (1 or 2))
                    return;

                var imagePath = RegistryText06(svcKey, "ImagePath");
                var fileName = ExtractDriverFileName(imagePath);
                var fileMatched = !string.IsNullOrEmpty(fileName) &&
                    IsByovdServiceOrFileMatch(fileName, knownSysDrivers, mapperTokens);

                if (!nameMatched && !fileMatched) return;

                var safeDriverName = SafeName(!string.IsNullOrEmpty(fileName) ? fileName : subkeyName)
                    ?? SafeName(subkeyName)
                    ?? "vulnerable-driver";
                var cleanImagePath = !string.IsNullOrWhiteSpace(imagePath) && imagePath.Length <= 512 && !imagePath.Any(char.IsControl)
                    ? imagePath.Trim()
                    : null;

                records.Add(new("log-cleaner-traces", "collected", "vulnerable-driver-trace")
                {
                    Name = safeDriverName,
                    FullPath = cleanImagePath,
                    Provenance = "windows-kernel-driver"
                });
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }

        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is null) return;

            foreach (var directName in directCheckNames)
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= limit) { limited = true; return; }
                InspectServiceSubkey(services, directName, requireKernelTypeWhenUnmatched: false);
            }

            for (uint i = 0; i <= 1024; i++)
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= limit) { limited = true; break; }
                if (i == 1024) break;
                var buffer = new StringBuilder(257);
                uint length = 256;
                var code = RegEnumKeyEx(services.Handle, i, buffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (code == 259) break; // ERROR_NO_MORE_ITEMS
                if (code == 234) continue; // ERROR_MORE_DATA
                if (code != 0) break;
                InspectServiceSubkey(services, buffer.ToString(), requireKernelTypeWhenUnmatched: true);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            limited = true;
        }
    }

    private static bool IsByovdServiceOrFileMatch(string candidate, string[] knownSysDrivers, string[] mapperTokens)
    {
        if (string.IsNullOrWhiteSpace(candidate)) return false;
        foreach (var drv in knownSysDrivers)
        {
            if (candidate.Equals(drv, StringComparison.OrdinalIgnoreCase)) return true;
            var stem = drv[..^4];
            if (candidate.Equals(stem, StringComparison.OrdinalIgnoreCase)) return true;
        }
        foreach (var mapper in mapperTokens)
        {
            if (candidate.Contains(mapper, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static string? ExtractDriverFileName(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)) return null;
        var clean = imagePath.Trim().TrimEnd('\0');
        if (clean.StartsWith('"'))
        {
            var end = clean.IndexOf('"', 1);
            clean = end > 1 ? clean[1..end] : clean.Trim('"');
        }
        else
        {
            var space = clean.IndexOfAny([' ', '\t']);
            if (space > 0 && !clean.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
            {
                var sysIdx = clean.IndexOf(".sys", StringComparison.OrdinalIgnoreCase);
                if (sysIdx > 0) clean = clean[..(sysIdx + 4)];
            }
        }
        var slash = clean.LastIndexOfAny(['\\', '/']);
        return slash >= 0 ? clean[(slash + 1)..] : clean;
    }

    private static void CollectInputFilterDriverTraces(List<Evidence> records, int limit, CancellationToken token)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var classGuids = new[]
        {
            ("{4D36E96B-E325-11CE-BFC1-08002BE10318}", "kbdclass", "Keyboard"),
            ("{4D36E96F-E325-11CE-BFC1-08002BE10318}", "mouclass", "Mouse")
        };

        foreach (var (guid, defaultFilter, kind) in classGuids)
        {
            if (records.Count >= limit) break;
            token.ThrowIfCancellationRequested();
            try
            {
                using var classKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\Class\{guid}");
                if (classKey?.GetValue("UpperFilters") is not string[] filters) continue;
                foreach (var filter in filters)
                {
                    if (records.Count >= limit) break;
                    if (string.IsNullOrWhiteSpace(filter) || filter.Equals(defaultFilter, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var cleanFilter = SafeName(filter.Trim());
                    if (cleanFilter is null || !seen.Add(cleanFilter)) continue;
                    records.Add(new("log-cleaner-traces", "collected", "interception-driver")
                    {
                        Name = cleanFilter,
                        FullPath = $"{kind} UpperFilters üzerinde standart dışı sürücü filtresi: {filter}",
                        Provenance = "windows-input-filter-registry"
                    });
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }

        foreach (var svcName in new[] { "keyboard", "mouse", "interception", "HidHide", "rawaccel" })
        {
            if (records.Count >= limit) break;
            token.ThrowIfCancellationRequested();
            if (seen.Contains(svcName)) continue;
            try
            {
                using var svc = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{svcName}");
                if (svc is null) continue;
                var img = RegistryText06(svc, "ImagePath");
                var safe = SafeName(svcName) ?? "input-filter";
                seen.Add(safe);
                records.Add(new("log-cleaner-traces", "collected", "interception-driver")
                {
                    Name = safe,
                    FullPath = !string.IsNullOrWhiteSpace(img) && img.Length <= 512 && !img.Any(char.IsControl)
                        ? img.Trim()
                        : $@"SYSTEM\CurrentControlSet\Services\{svcName}",
                    Provenance = "windows-input-filter-registry"
                });
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }
    }

    private static void CollectKernelServiceInstalls(List<Evidence> records, int limit, CancellationToken token)
    {
        const string filter = "*[System[(EventID=7045) and TimeCreated[timediff(@SystemTime)<=604800000]]]";
        var sysDriversPrefix = Path.Combine(Environment.SystemDirectory, "drivers") + @"\";
        var added = 0;
        try
        {
            var query = new EventLogQuery("System", PathType.LogName, filter) { ReverseDirection = true };
            using var reader = new EventLogReader(query) { BatchSize = 12 };
            for (var i = 0; i < 48 && added < 8 && records.Count < limit; i++)
            {
                token.ThrowIfCancellationRequested();
                using var ev = reader.ReadEvent(TimeSpan.FromMilliseconds(150));
                if (ev is null) break;
                var serviceName = ev.Properties.Count > 0 ? ev.Properties[0].Value?.ToString() : null;
                var imagePath = ev.Properties.Count > 1 ? ev.Properties[1].Value?.ToString() : null;
                var serviceType = ev.Properties.Count > 2 ? ev.Properties[2].Value?.ToString() : null;
                if (string.IsNullOrWhiteSpace(imagePath)) continue;

                var isKernelType = !string.IsNullOrWhiteSpace(serviceType) &&
                    (serviceType.Contains("kernel", StringComparison.OrdinalIgnoreCase) ||
                     serviceType.Contains("driver", StringComparison.OrdinalIgnoreCase) ||
                     imagePath.Trim().EndsWith(".sys", StringComparison.OrdinalIgnoreCase));
                var isStandardSys32 = imagePath.Contains(@"\System32\drivers\", StringComparison.OrdinalIgnoreCase) ||
                    imagePath.Contains(@"\system32\DriverStore\", StringComparison.OrdinalIgnoreCase) ||
                    imagePath.StartsWith(sysDriversPrefix, StringComparison.OrdinalIgnoreCase);
                var isThreat = FileHeuristics.IsKnownThreatName(serviceName) || FileHeuristics.IsKnownThreatName(imagePath);
                var isSuspPath = FileHeuristics.IsSuspiciousUserPath(imagePath) ||
                    imagePath.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase);

                if ((!isKernelType && !isThreat) || (isStandardSys32 && !isThreat)) continue;
                if (!isThreat && !isSuspPath && isStandardSys32) continue;

                var safeSvc = SafeName(serviceName ?? ExtractDriverFileName(imagePath)) ?? "kernel-service";
                var created = ev.TimeCreated?.ToUniversalTime();
                var cleanPath = new string(imagePath.Where(c => !char.IsControl(c)).ToArray()).Trim();
                if (cleanPath.Length > 512) cleanPath = cleanPath[..512];
                records.Add(new("log-cleaner-traces", "collected", "kernel-service-installed")
                {
                    Name = safeSvc,
                    ObservedAt = created <= DateTimeOffset.UtcNow ? created : null,
                    FullPath = cleanPath,
                    Provenance = "windows-system-event-log"
                });
                added++;
            }
        }
        catch (EventLogException) { }
        catch (UnauthorizedAccessException) { }
    }

    // ── 3. EVENT LOG CLEAR AUDIT ──────────────────────────────────────────────
    // Detects Windows event log clearing events:
    //   EventID 1102 (Security log cleared) in Security log
    //   EventID 104 (System log cleared) in System log
    // These are reliable indicators of deliberate log wiping.
    private static Task<Collection> EventLogClearEvidence(CancellationToken token)
    {
        var records = new List<Evidence>();
        var limited = false;
        var denied = false;
        var anySource = false;

        foreach (var (channel, eventId) in new[] {
            ("Security", 1102),
            ("System", 104) })
        {
            if (records.Count >= 40) { limited = true; break; }
            try
            {
                // No time filter — log clears from any time are relevant
                var query = $"*[System[EventID={eventId}]]";
                var logQuery = new EventLogQuery(channel, PathType.LogName, query) { ReverseDirection = true };
                using var reader = new EventLogReader(logQuery) { BatchSize = 8 };
                anySource = true;
                for (var i = 0; i < 20; i++)
                {
                    token.ThrowIfCancellationRequested();
                    if (records.Count >= 40) { limited = true; break; }
                    using var ev = reader.ReadEvent(TimeSpan.FromMilliseconds(200));
                    if (ev is null) break;
                    if (i == 19) limited = true;
                    var created = ev.TimeCreated?.ToUniversalTime();
                    records.Add(new("eventlog-clear-audit", "collected", channel == "Security" ? "security-log-cleared" : "system-log-cleared")
                    {
                        ObservedAt = created <= DateTimeOffset.UtcNow ? created : null,
                        Provenance = $"windows-{channel.ToLowerInvariant()}-event-log",
                        Code = eventId.ToString(System.Globalization.CultureInfo.InvariantCulture)
                    });
                }
            }
            catch (UnauthorizedAccessException) { limited = true; denied = true; }
            catch (EventLogException e)
            {
                if (e is not EventLogNotFoundException) limited = true;
            }
        }

        return Task.FromResult(!anySource
            ? new Collection("unavailable", records, denied ? "access_denied" : "source_missing")
            : records.Count == 0
                ? new Collection(limited ? "limited" : "absent", records, limited ? (denied ? "access_denied" : "event_log_error") : null)
                : new Collection(limited ? "limited" : "collected", records,
                    limited ? "record_limit" : null));
    }
}
