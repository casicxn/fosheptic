using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Text;
using Microsoft.Win32;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    // ── AMCACHE & APPCOMPAT STORE ─────────────────────────────────────────────
    // Reads Amcache.hve read-only directly from stream (never copying or RegLoadKey),
    // and reads Compatibility Assistant\Store, Win11 PCA, RADAR, and MuiCache read-only.
    private static Task<Collection> AmcacheEvidence(CancellationToken token)
    {
        const int amcacheLimit = 120;
        var records = new List<Evidence>();
        var overflow = new List<Evidence>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var limited = false;
        var hiveDenied = false;
        var hiveMissing = false;
        var hiveError = false;
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windowsDir)) windowsDir = @"C:\Windows";
        var hivePath = Path.Combine(windowsDir, "appcompat", "Programs", "Amcache.hve");

        try
        {
            if (!File.Exists(hivePath))
            {
                hiveMissing = true;
            }
            else
            {
                using var fs = new FileStream(hivePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var rawEntries = ArtifactParsing.ReadAmcacheHive(fs, 1024, out var hiveLimited, out var missingRoot, token);
                if (hiveLimited) limited = true;
                if (missingRoot && rawEntries.Count == 0) hiveError = true;

                var orderedHive = rawEntries
                    .Select(e => (
                        Entry: e,
                        SafeName: SafeName(e.Name),
                        Tier: FileHeuristics.GetArtifactPriorityTier(e.Name, e.FullPath)))
                    .Where(x => x.SafeName is not null)
                    .OrderBy(x => x.Tier)
                    .ThenByDescending(x => x.Entry.LinkDate ?? DateTimeOffset.MinValue);

                const int hiveQuota = 45;
                foreach (var item in orderedHive)
                {
                    token.ThrowIfCancellationRequested();
                    var ev = new Evidence("amcache-history", "collected", "application-file")
                    {
                        Name = item.SafeName!,
                        ObservedAt = item.Entry.LinkDate,
                        Sha256 = item.Entry.Sha1Hex,
                        FullPath = item.Entry.FullPath,
                        Provenance = "windows-amcache-hive"
                    };
                    if (records.Count < hiveQuota)
                    {
                        if (item.Entry.FullPath is not null) seenPaths.Add(item.Entry.FullPath);
                        records.Add(ev);
                    }
                    else
                    {
                        overflow.Add(ev);
                    }
                }
            }
        }
        catch (UnauthorizedAccessException) { hiveDenied = true; }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { hiveMissing = true; }
        catch (IOException) { hiveDenied = true; }

        var storeFound = false;
        // Reserved quotas so Amcache.hve never starves PCA, AppCompat Store, RADAR, or MuiCache:
        // Amcache: up to 45 (+ overflow backfill), PCA: up to 30, Store: up to 20, RADAR: up to 10, MuiCache: up to 15.
        CollectPcaLaunchEntries(records, seenPaths, Math.Min(amcacheLimit, records.Count + 30), ref storeFound, ref limited, token);

        var storeCandidates = new List<(int Tier, Evidence Item)>();
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            try
            {
                using var store = hive.OpenSubKey(@"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store");
                if (store is null) continue;
                storeFound = true;
                foreach (var exePath in ArtifactNames(store, true, token, () => limited = true))
                {
                    token.ThrowIfCancellationRequested();
                    if (exePath.Length < 3 || exePath.Any(char.IsControl)) continue;
                    var cleanPath = exePath.Length <= 512 && (Path.IsPathFullyQualified(exePath) || exePath.Contains('\\')) ? exePath : null;
                    var safeName = SafeName(Path.GetFileName(exePath));
                    if (safeName is null) { limited = true; continue; }
                    var tier = FileHeuristics.GetArtifactPriorityTier(safeName, cleanPath);
                    storeCandidates.Add((tier, new("amcache-history", "collected", "appcompat-store")
                    {
                        Name = safeName,
                        FullPath = cleanPath,
                        Provenance = "windows-appcompat-store"
                    }));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                limited = true;
            }
        }
        var storeCap = Math.Min(amcacheLimit, records.Count + 20);
        foreach (var cand in storeCandidates.OrderBy(c => c.Tier))
        {
            if (records.Count >= storeCap) { limited = true; break; }
            if (!seenPaths.Add(cand.Item.FullPath ?? cand.Item.Name!)) continue;
            records.Add(cand.Item);
        }

        CollectRadarHeapEntries(records, Math.Min(amcacheLimit, records.Count + 10), ref storeFound, ref limited, token);

        CollectMuiCacheEntries(records, seenPaths, Math.Min(amcacheLimit, records.Count + 15), ref storeFound, ref limited, token);

        // Backfill remaining capacity from prioritized Amcache.hve overflow
        foreach (var extra in overflow)
        {
            if (records.Count >= amcacheLimit) { limited = true; break; }
            if (extra.FullPath is not null && !seenPaths.Add(extra.FullPath)) continue;
            records.Add(extra);
        }

        if (records.Count == 0)
        {
            if (hiveDenied) return Task.FromResult(new Collection("unavailable", records, "access_denied"));
            if (hiveMissing && !storeFound) return Task.FromResult(new Collection("unavailable", records, "source_missing"));
            if (hiveError) return Task.FromResult(new Collection("unavailable", records, "source_error"));
            return Task.FromResult(new Collection("absent", records));
        }

        var limitation = records.Count >= amcacheLimit ? "record_limit" :
            hiveDenied ? "access_denied" :
            limited ? "query_limit" : null;
        return Task.FromResult(new Collection(limitation is null ? "collected" : "limited", records, limitation));
    }

    private static void CollectPcaLaunchEntries(
        List<Evidence> records,
        HashSet<string> seenPaths,
        int amcacheLimit,
        ref bool sourceFound,
        ref bool limited,
        CancellationToken token)
    {
        const int maxParsedLines = 256;
        const long maxTailBytes = 256 * 1024;
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var pcaPath = string.IsNullOrEmpty(winDir)
            ? @"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt"
            : Path.Combine(winDir, "appcompat", "pca", "PcaAppLaunchDic.txt");
        try
        {
            if (!File.Exists(pcaPath) || HasReparsePoint(pcaPath)) return;
            sourceFound = true;
            using var fs = new FileStream(pcaPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length <= 0) return;

            var tailWindow = new Queue<string>(maxParsedLines * 2);
            using (var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
            {
                if (fs.Length > maxTailBytes)
                {
                    // Skip ahead into the tail when the file is large (align to even offset if UTF-16 BOM detected).
                    reader.Peek();
                    var encoding = reader.CurrentEncoding;
                    var offset = fs.Length - maxTailBytes;
                    if (encoding.CodePage is 1200 or 1201) offset &= ~1L;
                    fs.Seek(offset, SeekOrigin.Begin);
                    reader.DiscardBufferedData();
                    reader.ReadLine(); // discard partial first line
                }

                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    token.ThrowIfCancellationRequested();
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    if (tailWindow.Count >= maxParsedLines * 2) tailWindow.Dequeue();
                    tailWindow.Enqueue(line);
                }
            }

            var now = DateTimeOffset.UtcNow;
            var parsed = new List<(string ExePath, string SafeName, string? CleanPath, DateTimeOffset? ObservedAt, bool IsSystem)>();
            foreach (var rawLine in tailWindow.Reverse())
            {
                token.ThrowIfCancellationRequested();
                var sep = rawLine.LastIndexOf('|');
                if (sep <= 2) continue;
                var exePath = rawLine[..sep].Trim();
                if (exePath.Length < 3 || exePath.Any(char.IsControl) ||
                    !(Path.IsPathFullyQualified(exePath) || exePath.Contains('\\')))
                    continue;
                var safeName = SafeName(Path.GetFileName(exePath));
                if (safeName is null) continue;

                var tsText = rawLine[(sep + 1)..].Trim();
                DateTimeOffset? parsedTime = null;
                if (DateTimeOffset.TryParseExact(tsText, ["yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss"],
                        CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dto) &&
                    dto <= now)
                {
                    parsedTime = dto;
                }

                var cleanPath = exePath.Length <= 512 ? exePath : null;
                var isSystem = (!string.IsNullOrEmpty(winDir) &&
                                exePath.StartsWith(winDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) ||
                               exePath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase);
                parsed.Add((exePath, safeName, cleanPath, parsedTime, isSystem));
                if (parsed.Count >= maxParsedLines) break;
            }

            // Prefer threat/suspicious & non-system paths first, preserving newest-first order within each tier.
            foreach (var item in parsed.OrderBy(p => FileHeuristics.GetArtifactPriorityTier(p.SafeName, p.ExePath)))
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= amcacheLimit) { limited = true; break; }
                if (!seenPaths.Add(item.CleanPath ?? item.ExePath)) continue;
                records.Add(new("amcache-history", "collected", "pca-app-launch")
                {
                    Name = item.SafeName,
                    FullPath = item.CleanPath,
                    ObservedAt = item.ObservedAt,
                    Provenance = "windows-pca-launch"
                });
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException or NotSupportedException)
        {
            limited = true;
        }
    }

    private static void CollectRadarHeapEntries(
        List<Evidence> records,
        int amcacheLimit,
        ref bool sourceFound,
        ref bool limited,
        CancellationToken token)
    {
        var localLimited = false;
        try
        {
            using var radarKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications");
            if (radarKey is null) return;
            sourceFound = true;
            var now = DateTimeOffset.UtcNow;
            foreach (var subkeyName in ArtifactNames(radarKey, false, token, () => localLimited = true))
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= amcacheLimit) { localLimited = true; break; }
                var safeName = SafeName(subkeyName);
                if (safeName is null) { localLimited = true; continue; }

                DateTimeOffset? fileTime = null;
                try
                {
                    using var appKey = radarKey.OpenSubKey(subkeyName);
                    if (appKey is not null)
                    {
                        var rawTime = appKey.GetValue("LastDetectionTime");
                        if (rawTime is byte[] { Length: >= 8 } bytes)
                        {
                            fileTime = ArtifactParsing.FileTime(bytes);
                        }
                        else if (rawTime is long ftLong && ftLong > 0)
                        {
                            var dto = new DateTimeOffset(DateTime.FromFileTimeUtc(ftLong));
                            if (dto <= now) fileTime = dto;
                        }
                        else if (rawTime is ulong ftUlong && ftUlong > 0 && ftUlong <= long.MaxValue)
                        {
                            var dto = new DateTimeOffset(DateTime.FromFileTimeUtc((long)ftUlong));
                            if (dto <= now) fileTime = dto;
                        }
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentOutOfRangeException) { }

                records.Add(new("amcache-history", "collected", "radar-heap-diagnosed")
                {
                    Name = safeName,
                    ObservedAt = fileTime,
                    Provenance = "windows-radar-heap"
                });
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            localLimited = true;
        }
        finally
        {
            if (localLimited) limited = true;
        }
    }

    private static void CollectMuiCacheEntries(
        List<Evidence> records,
        HashSet<string> seenPaths,
        int amcacheLimit,
        ref bool sourceFound,
        ref bool limited,
        CancellationToken token)
    {
        var localLimited = false;
        try
        {
            using var muiKey = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache");
            if (muiKey is null) return;
            sourceFound = true;
            foreach (var valueName in ArtifactNames(muiKey, true, token, () => localLimited = true))
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= amcacheLimit) { localLimited = true; break; }

                string? exePath = null;
                if (valueName.EndsWith(".FriendlyAppName", StringComparison.OrdinalIgnoreCase))
                    exePath = valueName[..^".FriendlyAppName".Length];
                else if (valueName.EndsWith(".ApplicationCompany", StringComparison.OrdinalIgnoreCase))
                    exePath = valueName[..^".ApplicationCompany".Length];

                if (exePath is null || exePath.Length < 3 || exePath.StartsWith('@') || exePath.Any(char.IsControl) ||
                    !(Path.IsPathFullyQualified(exePath) || exePath.Contains('\\')))
                    continue;

                var safeName = SafeName(Path.GetFileName(exePath));
                if (safeName is null) continue;
                var cleanPath = exePath.Length <= 512 ? exePath : null;
                if (!seenPaths.Add(cleanPath ?? exePath)) continue;

                records.Add(new("amcache-history", "collected", "muicache-entry")
                {
                    Name = safeName,
                    FullPath = cleanPath,
                    Provenance = "windows-muicache-registry"
                });
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            localLimited = true;
        }
        finally
        {
            if (localLimited) limited = true;
        }
    }

    // ── SHIMCACHE ─────────────────────────────────────────────────────────────
    // AppCompatCache (ShimCache) — contains full paths of executed EXEs.
    // Persisted in registry across reboots; goes back to last cache clear or Windows install.
    // Format: Windows 10/11 ("10ts" entries), Windows 8/8.1 (0x00000080 / 0x80000000)
    private static Task<Collection> ShimCacheEvidence(CancellationToken token)
    {
        var records = new List<Evidence>();
        var limited = false;

        byte[]? data;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache");
            if (key is null) return Task.FromResult(new Collection("unavailable", records, "source_missing"));
            data = key.GetValue("AppCompatCache") as byte[];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        { return Task.FromResult(new Collection("unavailable", records, "access_denied")); }

        if (data is null || data.Length < 52)
            return Task.FromResult(new Collection("unavailable", records, "source_missing"));

        var entries = ArtifactParsing.ShimCacheEntries(data, 256, out var parseLimited, out var unsupported, token);
        if (unsupported)
            return Task.FromResult(new Collection("limited", records, "unsupported_format"));
        limited |= parseLimited;

        foreach (var entry in entries)
        {
            token.ThrowIfCancellationRequested();
            if (records.Count >= 80) { limited = true; break; }
            var safeName = SafeName(Path.GetFileName(entry.Path));
            if (safeName is null) { limited = true; continue; }
            var fullPath = entry.Path.Length is >= 1 and <= 512 && !entry.Path.Any(char.IsControl) &&
                (Path.IsPathFullyQualified(entry.Path) || entry.Path.Contains('\\')) ? entry.Path : null;
            if (fullPath is null) limited = true;
            records.Add(new("shimcache-history", "collected", "execution-path")
            {
                Name = safeName,
                ObservedAt = entry.ModifiedAt,
                FullPath = fullPath,
                Provenance = "windows-shimcache-registry"
            });
        }

        return Task.FromResult(records.Count == 0
            ? new Collection(limited ? "limited" : "absent", records, limited ? "record_limit" : null)
            : new Collection(limited ? "limited" : "collected", records, limited ? "record_limit" : null));
    }

    // ── USERASSIST & FEATUREUSAGE APPSWITCHED ─────────────────────────────────
    // UserAssist registry: tracks GUI app launches — program name, run count, last run time.
    // FeatureUsage\AppSwitched: tracks window focus switches for executables (CLI/GUI).
    private static Task<Collection> UserAssistEvidence(CancellationToken token)
    {
        const int userAssistLimit = 100;
        var records = new List<Evidence>();
        var limited = false;
        var uaFound = false;
        var appSwitchedFound = false;

        try
        {
            using var ua = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (ua is not null)
            {
                uaFound = true;
                foreach (var guidName in ArtifactNames(ua, false, token, () => limited = true))
                {
                    if (records.Count >= userAssistLimit) { limited = true; break; }
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        using var guidKey = ua.OpenSubKey(guidName + @"\Count");
                        if (guidKey is null) continue;
                        foreach (var encoded in ArtifactNames(guidKey, true, token, () => limited = true))
                        {
                            if (records.Count >= userAssistLimit) { limited = true; break; }
                            token.ThrowIfCancellationRequested();
                            // Decode ROT13
                            var decoded = Rot13(encoded);
                            var trimmed = decoded.TrimEnd('\0');
                            // Extract executable basename
                            var exeName = ExtractExeName(trimmed);
                            if (exeName is null) continue;
                            var safeName = SafeName(exeName);
                            if (safeName is null) continue;
                            var fullPath = trimmed.Length is >= 3 and <= 512 && !trimmed.Any(char.IsControl) &&
                                trimmed.IndexOfAny(['\\', '/']) >= 0 ? trimmed : null;

                            // Read value: bytes 4..7 = run count, bytes 60..67 = last run FILETIME
                            var value = guidKey.GetValue(encoded) as byte[];
                            uint? runCount = null;
                            DateTimeOffset? lastRun = null;
                            if (value is { Length: >= 68 })
                            {
                                runCount = BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(4));
                                if (runCount == uint.MaxValue) runCount = null; // uninitialized
                                lastRun = ArtifactParsing.FileTime(value.AsSpan(60, 8));
                            }
                            records.Add(new("userassist-history", "collected", "gui-launch")
                            {
                                Name = safeName,
                                RunCount = runCount,
                                ObservedAt = lastRun,
                                FullPath = fullPath,
                                Provenance = "windows-userassist-registry"
                            });
                        }
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        if (records.Count < userAssistLimit)
        {
            try
            {
                using var appSwitched = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched");
                if (appSwitched is not null)
                {
                    appSwitchedFound = true;
                    foreach (var valueName in ArtifactNames(appSwitched, true, token, () => limited = true))
                    {
                        if (records.Count >= userAssistLimit) { limited = true; break; }
                        token.ThrowIfCancellationRequested();

                        var candidatePath = StripExecutableArguments(valueName);
                        if (candidatePath is null) continue;

                        var exeName = ExtractExeName(candidatePath);
                        if (exeName is null) continue;
                        var safeName = SafeName(exeName);
                        if (safeName is null) continue;

                        var cleanPath = candidatePath.Length is >= 3 and <= 512 && !candidatePath.Any(char.IsControl) &&
                            candidatePath.IndexOfAny(['\\', '/']) >= 0 ? candidatePath : null;

                        uint? runCount = null;
                        if (RegistryDword06(appSwitched, valueName) is uint dword && dword <= int.MaxValue)
                            runCount = dword;
                        else if (appSwitched.GetValue(valueName) is int rawInt && rawInt >= 0)
                            runCount = (uint)rawInt;

                        records.Add(new("userassist-history", "collected", "app-switched")
                        {
                            Name = safeName,
                            FullPath = cleanPath,
                            RunCount = runCount,
                            Provenance = "windows-feature-appswitched"
                        });
                    }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }
        }

        if (records.Count == 0 && !uaFound && !appSwitchedFound)
            return Task.FromResult(new Collection("unavailable", records, "source_missing"));

        return Task.FromResult(records.Count == 0
            ? new Collection("absent", records)
            : new Collection(limited ? "limited" : "collected", records, limited ? "record_limit" : null));
    }

    private static string? StripExecutableArguments(string rawValue)
    {
        var trimmed = rawValue.TrimEnd('\0').Trim();
        if (trimmed.Length == 0 || trimmed.Any(char.IsControl)) return null;

        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote <= 1) return null;
            trimmed = trimmed[1..endQuote];
        }
        else if (!trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            var exeIdx = trimmed.IndexOf(".exe ", StringComparison.OrdinalIgnoreCase);
            if (exeIdx < 0) exeIdx = trimmed.IndexOf(".exe\t", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0) trimmed = trimmed[..(exeIdx + 4)];
        }

        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? trimmed : null;
    }

    private static string Rot13(string input)
    {
        var result = new char[input.Length];
        for (var i = 0; i < input.Length; i++)
        {
            var c = input[i];
            result[i] = c switch
            {
                >= 'a' and <= 'z' => (char)((c - 'a' + 13) % 26 + 'a'),
                >= 'A' and <= 'Z' => (char)((c - 'A' + 13) % 26 + 'A'),
                _ => c
            };
        }
        return new string(result);
    }

    private static string? ExtractExeName(string decoded)
    {
        // UserAssist values are like "C:\Program Files\...\app.exe" or GUID\app.exe or just app.exe
        var trimmed = decoded.TrimEnd('\0');
        // Skip entries without .exe
        if (!trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        var slash = trimmed.LastIndexOfAny(['\\', '/']);
        return slash >= 0 ? trimmed[(slash + 1)..] : trimmed;
    }
}
