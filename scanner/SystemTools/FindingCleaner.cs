using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fosheptic.Scanner.Analysis;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record FindingCleanResult(bool Success, string Message, string NormalizedPath);

internal sealed record FindingTraceTarget(string? Path, string? Name, string? Source);

internal sealed record BatchTraceCleanResult(
    int CleanedItemsCount,
    int DeletedPrefetchCount,
    int DeletedRecentCount,
    int DeletedRegistryTraceCount,
    bool UsnJournalReset,
    IReadOnlyList<string> ClearedKeys,
    IReadOnlyList<string> Errors);

internal sealed record CleanedTraceEntry(
    string Key,
    string BaseName,
    string? Source,
    string? OriginalPath,
    DateTimeOffset CleanedAt);

internal static partial class FindingCleaner
{
    private const uint FoDelete = 0x0003;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private static readonly HashSet<string> ProtectedSystemBaseNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "csrss", "lsass", "explorer", "cmd", "powershell", "pwsh",
        "conhost", "services", "winlogon", "wininit", "smss", "dwm", "ntoskrnl",
        "spoolsv", "taskhostw", "dllhost", "rundll32", "regedit", "msiexec",
        "werfault", "searchindexer", "audiodg", "ctfmon", "smartscreen",
        "msmpeng", "securityhealthservice", "system", "idle", "fosheptic"
    };

    internal static string DefaultCleanedTracesPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FOSHEPTIC",
        "cleaned-traces.json");

    internal static bool CanSafelyClean(string? path) => CanSafelyClean(path, out _);

    internal static bool CanSafelyClean(string? path, out string reason)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            reason = "No target file path was provided.";
            return false;
        }

        var trimmed = path.Trim().Trim('"');
        if (trimmed.Any(char.IsControl))
        {
            reason = "Target path contains invalid control characters.";
            return false;
        }

        if (!Path.IsPathRooted(trimmed))
        {
            reason = "Only full rooted file paths can be cleaned.";
            return false;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(trimmed).Replace('/', '\\').TrimEnd('\\');
        }
        catch (Exception ex)
        {
            reason = $"Invalid file path: {ex.Message}";
            return false;
        }

        if (normalized.Length <= 3 || normalized.EndsWith(':'))
        {
            reason = "Drive roots cannot be deleted.";
            return false;
        }

        if (FileTrust.IsWindowsSystemDirectoryPath(normalized))
        {
            reason = "Protected Windows OS directory files cannot be deleted.";
            return false;
        }

        if (IsUnderProtectedWindowsPath(normalized))
        {
            reason = "Protected Windows system paths cannot be deleted.";
            return false;
        }

        var appBase = Path.GetFullPath(AppContext.BaseDirectory).Replace('/', '\\').TrimEnd('\\');
        if (!string.IsNullOrEmpty(appBase) &&
            (normalized.Equals(appBase, StringComparison.OrdinalIgnoreCase) ||
             normalized.StartsWith(appBase + "\\", StringComparison.OrdinalIgnoreCase)))
        {
            reason = "Fosheptic application files cannot be deleted.";
            return false;
        }

        if (!File.Exists(normalized) && !Directory.Exists(normalized))
        {
            reason = "Target path does not exist on disk.";
            return false;
        }

        if (HasReparsePointInChain(normalized))
        {
            reason = "Symbolic links and NTFS junctions are blocked for safety.";
            return false;
        }

        reason = "Safe to move to Windows Recycle Bin.";
        return true;
    }

    internal static FindingCleanResult MoveFindingToRecycleBin(string? path)
    {
        var raw = path?.Trim() ?? string.Empty;
        if (!CanSafelyClean(raw, out var reason))
            return new(false, reason, TryNormalize(raw));

        var normalized = Path.GetFullPath(raw.Trim('"')).Replace('/', '\\').TrimEnd('\\');

        if (!OperatingSystem.IsWindows())
            return new(false, "Recycle Bin deletion via SHFileOperationW is supported on Windows only.", normalized);

        var (code, aborted) = MoveToRecycleBinNative(normalized);
        if (code == 0 && !aborted)
            return new(true, $"Moved '{Path.GetFileName(normalized)}' to Windows Recycle Bin.", normalized);

        return new(false, $"Could not move '{Path.GetFileName(normalized)}' to Recycle Bin (code 0x{code:X}).", normalized);
    }

    internal static bool CanCleanTrace(string? path, string? name, string? source, FileClassification cls) =>
        CanCleanTrace(path, name, source, cls, out _);

    internal static bool CanCleanTrace(string? path, string? name, string? source, FileClassification cls, out string reason)
    {
        if (cls == FileClassification.WindowsOS)
        {
            reason = "Windows OS execution traces are protected and cannot be cleaned.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(path))
        {
            var trimmedPath = path.Trim().Trim('"');
            if (trimmedPath.Any(char.IsControl))
            {
                reason = "Trace path contains invalid control characters.";
                return false;
            }

            if (FileTrust.IsWindowsSystemDirectoryPath(trimmedPath) ||
                (Path.IsPathRooted(trimmedPath) && IsUnderProtectedWindowsPath(TryNormalize(trimmedPath))))
            {
                reason = "Protected Windows directory traces cannot be cleaned.";
                return false;
            }
        }

        var baseName = ExtractTraceBaseName(path, name);
        if (string.IsNullOrWhiteSpace(baseName) || baseName.Length < 2)
        {
            reason = "No valid executable or artifact name found for trace cleanup.";
            return false;
        }

        if (ProtectedSystemBaseNames.Contains(baseName))
        {
            reason = $"System binary trace '{baseName}' is protected.";
            return false;
        }

        reason = "Safe to clean matching Prefetch, Recent shortcut, and historical trace records.";
        return true;
    }

    internal static FindingCleanResult CleanTraceOrLog(string? path, string? name, string? source) =>
        CleanTraceOrLog(path, name, source, DefaultCleanedTracesPath, null, null);

    internal static FindingCleanResult CleanTraceOrLog(string? path, string? name, string? source, FileClassification cls)
    {
        if (!CanCleanTrace(path, name, source, cls, out var reason))
            return new(false, reason, TryNormalize(path ?? name ?? string.Empty));
        return CleanTraceOrLog(path, name, source, DefaultCleanedTracesPath, null, null);
    }

    internal static FindingCleanResult CleanTraceOrLog(
        string? path,
        string? name,
        string? source,
        string? cleanedTracesPathOverride,
        string? prefetchDirOverride,
        string? recentDirOverride)
    {
        if (!CanCleanTrace(path, name, source, FileClassification.UnsignedSoftware, out var reason))
            return new(false, reason, TryNormalize(path ?? name ?? string.Empty));

        var baseName = ExtractTraceBaseName(path, name)!;
        var tracesPath = string.IsNullOrWhiteSpace(cleanedTracesPathOverride) ? DefaultCleanedTracesPath : cleanedTracesPathOverride;

        var (recycledPrefetch, recycledRecent, skipped) = CleanPrefetchAndRecentFiles(
            baseName,
            prefetchDirOverride,
            recentDirOverride);

        var traceKey = BuildTraceKey(path, name, source);
        RecordCleanedTrace(tracesPath, new CleanedTraceEntry(traceKey, baseName, source, path, DateTimeOffset.UtcNow));

        var msg = $"Trace cleaned for '{baseName}': {recycledPrefetch} Prefetch, {recycledRecent} Recent shortcut(s) recycled{(skipped > 0 ? $", {skipped} skipped" : "")}; marked cleared in cleaned-traces.json.";
        return new(true, msg, traceKey);
    }

    internal static BatchTraceCleanResult CleanFindingTracesBatch(
        IEnumerable<FindingTraceTarget> targets,
        bool resetUsnJournalIfAdmin = false) =>
        CleanFindingTracesBatch(targets, resetUsnJournalIfAdmin, DefaultCleanedTracesPath, null, null, skipRegistryAndUsn: false);

    internal static BatchTraceCleanResult CleanFindingTracesBatch(
        IEnumerable<FindingTraceTarget> targets,
        bool resetUsnJournalIfAdmin,
        string? cleanedTracesPathOverride,
        string? prefetchDirOverride,
        string? recentDirOverride,
        bool skipRegistryAndUsn = false)
    {
        ArgumentNullException.ThrowIfNull(targets);

        var targetList = targets.ToList();
        var cleanedItems = 0;
        var deletedPrefetch = 0;
        var deletedRecent = 0;
        var deletedRegTraces = 0;
        var usnReset = false;
        var clearedKeys = new List<string>();
        var seenClearedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var errors = new List<string>();
        var sawUsnTarget = false;

        void AddClearedKey(string? k)
        {
            if (string.IsNullOrWhiteSpace(k)) return;
            var trimmed = k.Trim();
            if (seenClearedKeys.Add(trimmed))
                clearedKeys.Add(trimmed);
        }

        foreach (var target in targetList)
        {
            if (!CanCleanTrace(target.Path, target.Name, target.Source, FileClassification.UnsignedSoftware, out var reason))
            {
                errors.Add(reason);
                continue;
            }

            if (target.Source is not null && target.Source.Contains("usn", StringComparison.OrdinalIgnoreCase))
                sawUsnTarget = true;

            var baseName = ExtractTraceBaseName(target.Path, target.Name)!;
            var tracesPath = string.IsNullOrWhiteSpace(cleanedTracesPathOverride) ? DefaultCleanedTracesPath : cleanedTracesPathOverride;

            var (pfCount, lnkCount, skippedFiles) = CleanPrefetchAndRecentFiles(
                baseName,
                prefetchDirOverride,
                recentDirOverride);

            deletedPrefetch += pfCount;
            deletedRecent += lnkCount;
            if (skippedFiles > 0)
                errors.Add($"Skipped {skippedFiles} locked or protected trace file(s) for '{baseName}'.");

            if (!skipRegistryAndUsn)
                deletedRegTraces += CleanRegistryExecutionTraces(baseName, target.Path);

            var traceKey = BuildTraceKey(target.Path, target.Name, target.Source);
            RecordCleanedTrace(tracesPath, new CleanedTraceEntry(traceKey, baseName, target.Source, target.Path, DateTimeOffset.UtcNow));

            AddClearedKey(BuildClearedLogKey(target.Source, target.Name, target.Path));
            AddClearedKey(traceKey);
            if (!string.IsNullOrWhiteSpace(target.Path))
                AddClearedKey(target.Path);
            if (!string.IsNullOrWhiteSpace(target.Name))
                AddClearedKey(target.Name);

            cleanedItems++;
        }

        if (!skipRegistryAndUsn && resetUsnJournalIfAdmin && sawUsnTarget)
        {
            if (TryResetNtfsUsnJournal("C:", out var usnMsg))
                usnReset = true;
            else if (!string.IsNullOrWhiteSpace(usnMsg))
                errors.Add(usnMsg);
        }

        return new BatchTraceCleanResult(
            cleanedItems,
            deletedPrefetch,
            deletedRecent,
            deletedRegTraces,
            usnReset,
            clearedKeys,
            errors);
    }

    internal static bool TryResetNtfsUsnJournal(string driveLetter, out string message)
    {
        if (!OperatingSystem.IsWindows())
        {
            message = "NTFS USN journal reset is supported on Windows only.";
            return false;
        }

        var trimmed = (driveLetter ?? string.Empty).Trim().TrimEnd('\\', '/');
        if (trimmed.Length == 1 && char.IsAsciiLetter(trimmed[0]))
            trimmed += ":";

        if (trimmed.Length != 2 || !char.IsAsciiLetter(trimmed[0]) || trimmed[1] != ':')
        {
            message = "Invalid drive letter for USN journal reset.";
            return false;
        }

        var systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var fsutilPath = Path.Combine(systemDir, "fsutil.exe");
        if (!File.Exists(fsutilPath))
        {
            message = "fsutil.exe not found in System32.";
            return false;
        }

        try
        {
            var psi = new ProcessStartInfo(fsutilPath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = systemDir
            };
            psi.ArgumentList.Add("usn");
            psi.ArgumentList.Add("deletejournal");
            psi.ArgumentList.Add("/d");
            psi.ArgumentList.Add(char.ToUpperInvariant(trimmed[0]) + ":");

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                message = "Failed to launch fsutil.exe.";
                return false;
            }

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            if (!proc.WaitForExit(8000))
            {
                try { proc.Kill(); } catch { }
                message = "fsutil.exe timed out.";
                return false;
            }

            if (proc.ExitCode == 0)
            {
                message = $"NTFS USN journal deleted on {char.ToUpperInvariant(trimmed[0])}:.";
                return true;
            }

            var detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
            message = string.IsNullOrWhiteSpace(detail)
                ? $"fsutil.exe exited with code {proc.ExitCode} (Administrator privileges required)."
                : detail.Trim();
            return false;
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            message = ex.Message;
            return false;
        }
    }

    internal static string BuildClearedLogKey(string? source, string? name, string? fullPath, string? value = null) =>
        $"{source?.Trim().ToLowerInvariant() ?? ""}|{name?.Trim().ToLowerInvariant() ?? ""}|{fullPath?.Trim().Replace('/', '\\').ToLowerInvariant() ?? ""}|{value?.Trim().ToLowerInvariant() ?? ""}";

    private static (int PrefetchCount, int RecentCount, int SkippedCount) CleanPrefetchAndRecentFiles(
        string baseName,
        string? prefetchDirOverride,
        string? recentDirOverride)
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
        var prefetchDir = string.IsNullOrWhiteSpace(prefetchDirOverride)
            ? Path.Combine(winDir, "Prefetch")
            : prefetchDirOverride;

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var recentDir = string.IsNullOrWhiteSpace(recentDirOverride)
            ? (string.IsNullOrWhiteSpace(appData) ? string.Empty : Path.Combine(appData, "Microsoft", "Windows", "Recent"))
            : recentDirOverride;

        var recycledPrefetch = 0;
        var recycledRecent = 0;
        var skipped = 0;

        if (!string.IsNullOrWhiteSpace(prefetchDir) && Directory.Exists(prefetchDir) && !HasReparsePointInChain(prefetchDir))
        {
            var pfRegex = new Regex(
                $"^{Regex.Escape(baseName)}(?:\\.[A-Za-z0-9]{{1,8}})?-[0-9A-Fa-f]{{8}}\\.pf$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

            try
            {
                foreach (var file in Directory.EnumerateFiles(prefetchDir, "*.pf"))
                {
                    if (!pfRegex.IsMatch(Path.GetFileName(file)))
                        continue;

                    if (HasReparsePointInChain(file))
                    {
                        skipped++;
                        continue;
                    }

                    if (OperatingSystem.IsWindows())
                    {
                        var (code, aborted) = MoveToRecycleBinNative(file);
                        if (code == 0 && !aborted) recycledPrefetch++;
                        else skipped++;
                    }
                }
            }
            catch
            {
                skipped++;
            }
        }

        if (!string.IsNullOrWhiteSpace(recentDir) && Directory.Exists(recentDir) && !HasReparsePointInChain(recentDir))
        {
            var lnkRegex = new Regex(
                $"^{Regex.Escape(baseName)}(?:\\.[A-Za-z0-9]{{1,8}})?\\.lnk$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

            try
            {
                foreach (var file in Directory.EnumerateFiles(recentDir, "*.lnk"))
                {
                    if (!lnkRegex.IsMatch(Path.GetFileName(file)))
                        continue;

                    if (HasReparsePointInChain(file))
                    {
                        skipped++;
                        continue;
                    }

                    if (OperatingSystem.IsWindows())
                    {
                        var (code, aborted) = MoveToRecycleBinNative(file);
                        if (code == 0 && !aborted) recycledRecent++;
                        else skipped++;
                    }
                }
            }
            catch
            {
                skipped++;
            }
        }

        return (recycledPrefetch, recycledRecent, skipped);
    }

    private static int CleanRegistryExecutionTraces(string baseName, string? targetPath)
    {
        if (!OperatingSystem.IsWindows())
            return 0;

        var removed = 0;
        var normPath = string.IsNullOrWhiteSpace(targetPath)
            ? string.Empty
            : targetPath.Trim().Replace('/', '\\');
        var pathWithoutDrive = normPath.Length >= 3 && normPath[1] == ':' ? normPath[2..] : normPath;
        var exeMatch = "\\" + baseName + ".exe";

        bool MatchesExecutionEntry(string valueName)
        {
            if (string.IsNullOrWhiteSpace(valueName)) return false;
            var normVal = valueName.Replace('/', '\\');

            if (!string.IsNullOrEmpty(normPath) &&
                (normVal.Contains(normPath, StringComparison.OrdinalIgnoreCase) ||
                 (!string.IsNullOrEmpty(pathWithoutDrive) && normVal.EndsWith(pathWithoutDrive, StringComparison.OrdinalIgnoreCase))))
            {
                return true;
            }

            return normVal.EndsWith(exeMatch, StringComparison.OrdinalIgnoreCase) ||
                   normVal.Contains(exeMatch + ".", StringComparison.OrdinalIgnoreCase);
        }

        // 1. BAM / DAM UserSettings (HKLM - requires elevation; skips gracefully if non-admin)
        string[] bamRoots =
        [
            @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
            @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"
        ];
        foreach (var bamRootPath in bamRoots)
        {
            try
            {
                using var bamRoot = Registry.LocalMachine.OpenSubKey(bamRootPath);
                if (bamRoot is null) continue;
                foreach (var sid in bamRoot.GetSubKeyNames())
                {
                    try
                    {
                        using var sidKey = bamRoot.OpenSubKey(sid, writable: true);
                        if (sidKey is null) continue;
                        foreach (var valName in sidKey.GetValueNames())
                        {
                            if (!MatchesExecutionEntry(valName)) continue;
                            try
                            {
                                sidKey.DeleteValue(valName, throwOnMissingValue: false);
                                removed++;
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 2. HKCU MuiCache
        try
        {
            const string muiPath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
            using var muiKey = Registry.CurrentUser.OpenSubKey(muiPath, writable: true);
            if (muiKey is not null)
            {
                foreach (var valName in muiKey.GetValueNames())
                {
                    if (!MatchesExecutionEntry(valName)) continue;
                    try
                    {
                        muiKey.DeleteValue(valName, throwOnMissingValue: false);
                        removed++;
                    }
                    catch { }
                }
            }
        }
        catch { }

        return removed;
    }

    internal static bool IsTraceCleaned(string? path, string? name, string? source, string? cleanedTracesPathOverride = null)
    {
        var key = BuildTraceKey(path, name, source);
        if (string.IsNullOrEmpty(key)) return false;
        var entries = LoadCleanedTraces(cleanedTracesPathOverride);
        return entries.Any(e => string.Equals(e.Key, key, StringComparison.OrdinalIgnoreCase));
    }

    internal static List<CleanedTraceEntry> LoadCleanedTraces(string? cleanedTracesPathOverride = null)
    {
        var path = string.IsNullOrWhiteSpace(cleanedTracesPathOverride) ? DefaultCleanedTracesPath : cleanedTracesPathOverride;
        if (!File.Exists(path)) return [];
        try
        {
            using var stream = File.OpenRead(path);
            return JsonSerializer.Deserialize<List<CleanedTraceEntry>>(stream, JsonOptions) ?? [];
        }
        catch
        {
            return [];
        }
    }

    internal static string? ExtractTraceBaseName(string? path, string? name)
    {
        var candidate = !string.IsNullOrWhiteSpace(name)
            ? name.Trim()
            : (!string.IsNullOrWhiteSpace(path) ? Path.GetFileName(path.Trim().Trim('"')) : string.Empty);

        if (string.IsNullOrWhiteSpace(candidate))
            return null;

        // Strip Prefetch hash suffix if caller passed e.g. TOOL.EXE-1A2B3C4D.pf
        var pfMatch = PrefetchNameRegex().Match(candidate);
        if (pfMatch.Success)
            candidate = pfMatch.Groups[1].Value;

        if (candidate.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            candidate = candidate[..^4];

        var stem = Path.GetFileNameWithoutExtension(candidate);
        if (string.IsNullOrWhiteSpace(stem))
            stem = candidate;

        stem = stem.Trim();
        if (stem.Length < 2 || stem.Any(c => char.IsControl(c) || c is '*' or '?' or '\\' or '/' or ':'))
            return null;

        return stem;
    }

    internal static string BuildTraceKey(string? path, string? name, string? source)
    {
        var baseName = ExtractTraceBaseName(path, name) ?? name?.Trim() ?? string.Empty;
        var normPath = string.IsNullOrWhiteSpace(path) ? string.Empty : path.Trim().Replace('/', '\\').ToLowerInvariant();
        var normSrc = source?.Trim().ToLowerInvariant() ?? string.Empty;
        return $"{normSrc}|{baseName.ToLowerInvariant()}|{normPath}";
    }

    private static void RecordCleanedTrace(string filePath, CleanedTraceEntry entry)
    {
        var list = LoadCleanedTraces(filePath);
        list.RemoveAll(e => string.Equals(e.Key, entry.Key, StringComparison.OrdinalIgnoreCase));
        list.Add(entry);

        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(list, JsonOptions);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, filePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
        }
    }

    [GeneratedRegex(@"^(.+?)-[0-9A-Fa-f]{8}\.pf$", RegexOptions.CultureInvariant)]
    private static partial Regex PrefetchNameRegex();

    internal static bool IsUnderProtectedWindowsPath(string normalizedPath)
    {
        var norm = normalizedPath.Replace('/', '\\').TrimEnd('\\');

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
        winDir = Path.GetFullPath(winDir).Replace('/', '\\').TrimEnd('\\');

        if (norm.Equals(winDir, StringComparison.OrdinalIgnoreCase) ||
            norm.StartsWith(winDir + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (norm.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) &&
            (norm.Length == 10 || norm[10] == '\\'))
        {
            return true;
        }

        string[] programRoots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            @"C:\Program Files",
            @"C:\Program Files (x86)"
        ];

        foreach (var root in programRoots)
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            var cleanRoot = root.Replace('/', '\\').TrimEnd('\\');
            if (norm.Equals(cleanRoot, StringComparison.OrdinalIgnoreCase))
                return true;

            if (norm.StartsWith(cleanRoot + "\\Windows", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool HasReparsePointInChain(string normalizedPath)
    {
        try
        {
            if ((File.GetAttributes(normalizedPath) & FileAttributes.ReparsePoint) != 0)
                return true;

            var current = Path.GetDirectoryName(normalizedPath);
            while (!string.IsNullOrEmpty(current) && current.Length > 3)
            {
                if (Directory.Exists(current) &&
                    (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
                current = Path.GetDirectoryName(current);
            }
            return false;
        }
        catch
        {
            return true;
        }
    }

    private static string TryNormalize(string raw)
    {
        try
        {
            return string.IsNullOrWhiteSpace(raw) ? string.Empty : Path.GetFullPath(raw.Trim('"'));
        }
        catch
        {
            return raw;
        }
    }

    private static (int ResultCode, bool Aborted) MoveToRecycleBinNative(string fullPath)
    {
        var fromPtr = Marshal.StringToHGlobalUni(fullPath + "\0");
        try
        {
            var op = new ShFileOpStructW
            {
                hwnd = IntPtr.Zero,
                wFunc = FoDelete,
                pFrom = fromPtr,
                pTo = IntPtr.Zero,
                fFlags = FofAllowUndo | FofNoConfirmation | FofSilent | FofNoErrorUi,
                fAnyOperationsAborted = false,
                hNameMappings = IntPtr.Zero,
                lpszProgressTitle = IntPtr.Zero
            };
            var code = SHFileOperationW(ref op);
            return (code, op.fAnyOperationsAborted);
        }
        finally
        {
            Marshal.FreeHGlobal(fromPtr);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShFileOpStructW
    {
        internal IntPtr hwnd;
        internal uint wFunc;
        internal IntPtr pFrom;
        internal IntPtr pTo;
        internal ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        internal bool fAnyOperationsAborted;
        internal IntPtr hNameMappings;
        internal IntPtr lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHFileOperationW(ref ShFileOpStructW lpFileOp);
}
